# vpn-gateway — фактический состав образа (runtime probe)

**Источник:** `docker compose -f vpn-gateway/docker-compose.yml build --pull` (успех, 2026-11-30) +
`docker run --rm --entrypoint /bin/sh vpn-gateway-vpn-gateway:latest -c '…'`.
**Образ:** `vpn-gateway-vpn-gateway:latest`, 256 MB. **Build-лог:** `/tmp/kb/build_vpngw.log`.

## 1. Базовые образы / слои

| Слой | Значение (fact) |
| --- | --- |
| Stage 1 | `docker.io/library/golang:bookworm` @ digest `sha256:ce59b41415e2524ae99926fe1f37ce48ba8c194dcbd2a56a65436cdcefa2bd34` |
| Stage 2 | `ubuntu:24.04` → `Ubuntu 24.04.5 LTS` (`VERSION_ID=24.04`) |
| Python runtime | `Python 3.12.3` (системный, без venv) |
| Пакетов dpkg в финальном образе | 172 |

## 2. Бинарники: наличие (проверено `command -v`)

| Бинарник | Путь | Статус |
| --- | --- | --- |
| `sysctl` | `/usr/sbin/sysctl` | ✅ **ЕСТЬ** (пакет `procps 2:4.0.4-4ubuntu3.3` — тянется транзитивно) |
| `ip` | `/usr/sbin/ip` | ✅ `iproute2 6.1.0-1ubuntu6.4` (`ip utility, iproute2-6.1.0, libbpf 1.3.0`) |
| `iptables` | `/usr/sbin/iptables` | ✅ `iptables v1.8.10 (nf_tables)` — backend **nftables**, не legacy |
| `nft` | `/usr/sbin/nft` | ✅ `nftables v1.0.9 (Old Doc Yak #3)` |
| `dnsmasq` | `/usr/sbin/dnsmasq` | ✅ `Dnsmasq version 2.91` |
| `tcpdump` | `/usr/bin/tcpdump` | ✅ `4.99.4` / `libpcap 1.10.4 (TPACKET_V3)` |
| `curl` | `/usr/bin/curl` | ✅ `curl 8.5.0-2ubuntu10.16` |
| `awg`, `awg-quick` | `/usr/bin/awg`, `/usr/bin/awg-quick` | ✅ `amneziawg-tools v3.1.20260812` |
| `amneziawg-go` | `/usr/local/bin/amneziawg-go` | ✅ 5 258 601 байт, Go-модуль `github.com/amnezia-vpn/amneziawg-go/v3` |
| `vpnctl` | `/usr/local/bin/vpnctl` | ✅ symlink на `/app/vpnctl.py` |
| `python3` | `/usr/bin/python3` | ✅ 3.12.3 |

## 3. Python-стек (apt, а не pip)

```text
fastapi   0.101.0     (python3-fastapi 0.101.0-3)
uvicorn   0.27.1      (python3-uvicorn 0.27.1-1)
httpx     0.26.0      (python3-httpx 0.26.0-2)
pydantic  1.10.14     ← ⚠️ PYDANTIC v1, не v2
```

**Следствие для код-ревью:** в `/app/vpn_daemon.py` нельзя использовать v2-API
(`model_validate`, `field_validator`, `ConfigDict`, `BaseModel.model_dump`) — только v1
(`.dict()`, `.parse_obj()`, `@validator`, `class Config`). Проверено импортом в контейнере.

## 4. apt-версии (dpkg -l, точные)

```text
ca-certificates   20260816ubuntu0.24.04.2
curl              8.5.0-2ubuntu10.16
dnsmasq(-base)    2.91-0ubuntu0.24.04.2
iproute2          6.1.0-1ubuntu6.4
iptables          1.8.10-3ubuntu2
iputils-ping      3:20240117-1ubuntu0.1
libnftables1      1.0.9-1ubuntu0.1
nftables          1.0.9-1ubuntu0.1
procps            2:4.0.4-4ubuntu3.3
tcpdump           4.99.4-3ubuntu4.24.04.1
```

## 5. Собранные из исходников бинарники — зафиксированные ревизии сборки

Dockerfile клонирует `--depth 1` без тега (инвентарь D13). Фактические HEAD на момент сборки 2026-11-30:

| Репозиторий | HEAD commit | Дата коммита | Комментарий |
| --- | --- | --- | --- |
| `amnezia-vpn/amneziawg-go` | `08fe3d33bbb1` | 2026-11-16 | `fix: reject jmin > jmax instead of underflowing the junk packet size` |
| `amnezia-vpn/amneziawg-tools` | `ee0f0a9aa34f` | 2026-08-12 | `feat: add awg 3.1 params` |

Версия tools определяется и самим бинарником: `amneziawg-tools v3.1.20260812`.

## 6. Уточнение D18 (`sysctl` в entrypoint)

- Бинарник **присутствует** (инвентарь предполагал отсутствие `procps`) → вывод D18 о «нет sysctl» **не подтвердился**.
- Но запись запрещена на уровне монтирования: в непривилегированном контейнере
  `sysctl -w net.ipv4.ip_forward=1` → `sysctl: setting key "net.ipv4.ip_forward", ignoring: Read-only file system`.
  `entrypoint.sh:12-15` глушил это через `|| true` → **фактический риск подтверждён, но с другой причиной**.
- **ИСПРАВЛЕНО (2026-11-30, VG-01) и уточнено (DOC-01):** утверждение «`net.ipv4.ip_forward` и
  `net.ipv4.conf.all.src_valid_mark` — не-namespaced, их нельзя задать через compose `sysctls:`»
  **опровергнуто пробой**. Через `docker run --sysctl …` (он же блок `sysctls:` в compose) применяются
  **все четыре** ключа, значение читается внутри контейнера как `1`:

  ```text
  docker run --rm --sysctl net.ipv4.ip_forward=1                        --entrypoint sh ubuntu:24.04 -c 'sysctl -n net.ipv4.ip_forward'                        # 1
  docker run --rm --sysctl net.ipv4.conf.all.src_valid_mark=1           --entrypoint sh ubuntu:24.04 -c 'sysctl -n net.ipv4.conf.all.src_valid_mark'          # 1
  docker run --rm --sysctl net.ipv6.conf.all.disable_ipv6=1             --entrypoint sh ubuntu:24.04 -c 'sysctl -n net.ipv6.conf.all.disable_ipv6'            # 1
  docker run --rm --sysctl net.netfilter.nf_conntrack_max=65536         --entrypoint sh ubuntu:24.04 -c '…'                                                   # Error response from daemon: permission denied
  ```

- Значит: `net.ipv4.ip_forward`, `net.ipv4.conf.all.src_valid_mark`, `net.ipv6.conf.all.disable_ipv6`,
  `net.ipv6.conf.default.disable_ipv6` — задаются в `vpn-gateway/docker-compose.yml` (блок `sysctls:`),
  а `entrypoint.sh` теперь только **проверяет** значения (fail-fast при `ip_forward`/`src_valid_mark`,
  WARN при IPv6) и не пытается их записывать.
- Действительно недоступен из контейнера только не-namespaced `net.netfilter.*`
  (`nf_conntrack_max`) — его настраивают на хосте через `/etc/sysctl.d/` (X-07).

## 7. Прочее

- `/app/` в образе: только `vpn_daemon.py` (15 761 B) и `vpnctl.py` (1 547 B).
- `WG_QUICK_USERSPACE_IMPLEMENTATION=amneziawg-go` задаётся в `Dockerfile:24-26`.
- Хост-ядро сообщает о нативной поддержке AmneziaWG: `amneziawg-go` печатает баннер
  «Running amneziawg-go is not required because this kernel has first class support for AmneziaWG» —
  баннер безвреден, userspace-демон всё равно запускается (проверено с `--device /dev/net/tun`).
