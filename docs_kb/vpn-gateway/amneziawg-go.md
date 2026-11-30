# amneziawg-go — userspace-демон AmneziaWG

**Версия/ревизия:** `github.com/amnezia-vpn/amneziawg-go/v3`, собран из HEAD `08fe3d33bbb1` (2026-11-16),
тег не зафиксирован. **Источник:** `docker run --rm --entrypoint /bin/sh --device /dev/net/tun --cap-add NET_ADMIN vpn-gateway-vpn-gateway:latest -c 'amneziawg-go …'`.

## 1. CLI-контракт (ровно один, из usage-вывода)

```text
Usage: amneziawg-go [-f/--foreground] INTERFACE-NAME
```

- Флагов конфигурации **нет**: имя интерфейса — единственный позиционный аргумент.
- Параметры туннеля (junk-пакеты, обфускация) приходят **не** из CLI, а из IPC-конфигурации,
  которую передаёт `awg setconf` / `awg-quick` (см. `awg-tools.md`).
- Без `-f` демон демонизируется (fork) — именно поэтому `awg-quick up` возвращает управление.
- Запуск требует `/dev/net/tun`; без него:
  `ERROR: … Failed to create TUN device: CreateTUN("<arg>") failed; /dev/net/tun does not exist`
  (ошибка выводится на ту же строку, что и переданный аргумент — не путать с валидацией имени).
- Баннер ядра: если ядро поддерживает AmneziaWG нативно, печатается предупреждение
  «Running amneziawg-go is not required…», выход при этом **не** происходит.

## 2. Как это связано с нашим рантом

| Факт | Источник |
| --- | --- |
| `WG_QUICK_USERSPACE_IMPLEMENTATION=amneziawg-go` | `vpn-gateway/Dockerfile:24-26` |
| `awg-quick up <profile>` поднимает `wg0` и поднимает `amneziawg-go` как userspace-реализацию | `vpn-gateway/app/vpn_daemon.py:123,128` |
| `/dev/net/tun` проброшен в контейнер | `vpn-gateway/docker-compose.yml:18-19` |
| `cap_add: NET_ADMIN, NET_RAW, NET_BIND_SERVICE, SETUID, SETGID` | `vpn-gateway/docker-compose.yml:10-15` |
| `security_opt: no-new-privileges:false` (осознанно, т.к. `awg-quick` вызывает `setpriv`/`su`) | `vpn-gateway/docker-compose.yml:16-17` |

## 3. AmneziaWG-параметры (обфускация), читаемые через `awg show`

Полный список полей `awg show <interface>` (вывод бинарника, v3.1.20260812):

```text
jc | jmin | jmax | s1 | s2 | s3 | s4 | h1 | h2 | h3 | h4 |
i1 | i2 | i3 | i4 | i5 | header-protection-key | content-padding-addition |
rekey-after-time | rekey-timeout | reject-after-time | keepalive-timeout |
max_handshake_attempts | random-trailers | disable-cookies
```

Общие поля WireGuard: `public-key private-key listen-port fwmark peers preshared-keys endpoints
allowed-ips latest-handshakes transfer persistent-keepalive dump`.

**Изменение апстрима от 2026-11-16 (`08fe3d33bbb1`):** `jmin > jmax` теперь **отвергается**
(раньше — underflow размера junk-пакета). Проверить профили: `Jmin` обязателен `< Jmax`.

## 4. Подводные камни

1. Версия не пиннится (D13): пересборка образа может сменить поведение обфускации. Для воспроизводимости
   нужен `ARG AWGGO_REF=08fe3d33bbb1` + `git checkout`.
2. `amneziawg-go` не имеет `--version`; идентификация только по Go-модулю/ревизии сборки.
3. Демон общается с `awg` через Unix-сокет `/var/run/amnezia-wg-<iface>.sock` (путь создаётся
   userspace-демоном); при ручном `awg show wg0` без работающего демона — `Operation not supported`.
4. MTU: профиль задаёт `VPN_MTU=1280` (`docker-compose.yml:23`), `awg-quick` авто-рассчитывает MTU,
   если `MTU=` не указан в `[Interface]`.
