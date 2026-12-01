# testssl.sh 3.3dev — состояние в образе scanner: **РАБОТАЕТ** (исправлено в Batch 3A, SC-01)

> Ниже раздел «🔴 Факт отказа» описывает состояние **до** фикса (снимок 2026-11-30) — оставлен
> как доказательная база. Актуальное состояние — в разделе «Состояние после пересборки».

## Состояние после пересборки (образ от 2026-12-01, проверено в контейнере)

| Пункт | Факт |
| --- | --- |
| `hexdump` | ✅ `/usr/bin/hexdump` — пакет `bsdextrautils 2.39.3-9ubuntu6.6` установлен в Dockerfile (строка с `SC-01`) |
| `/opt/tools/bin/testssl --help` | ✅ **rc=0** (было 244) |
| `/opt/tools/bin/testssl --version` | ✅ печатает `testssl.sh version 3.3dev` |
| Пин версии | ✅ `ARG TESTSSL_REF=f14f6610b86fa76735ec935a9b9d165e1eec51ee`; сборка делает `git fetch --depth 1 origin $TESTSSL_REF` + `checkout --detach` и сверяет `rev-parse HEAD` с рефом |
| Коммит в образе | `f14f6610b86fa76735ec935a9b9d165e1eec51ee`, `2026-11-25 16:16:28 +0100` |

## Что установлено

| Пункт | Факт |
| --- | --- |
| Расположение | `/opt/tools/testssl/testssl.sh` (git clone `--depth 1`, **без пина версии**) |
| Обёртки | `/opt/tools/bin/testssl` (script `exec /opt/tools/testssl/testssl.sh "$@"`), `/opt/tools/bin/testssl.sh` → symlink на него |
| Версия в коде | `declare -r VERSION="3.3dev"` (строка 125) |
| Коммит | `f14f6610b86fa76735ec935a9b9d165e1eec51ee`, дата `Wed Nov 25 16:16:28 2026 +0100` |
| Синтаксис | `bash -n /opt/tools/testssl/testssl.sh` → OK |

## 🔴 Факт отказа (проверено в образе)

```sh
$ /opt/tools/bin/testssl --help
Fatal error: You need to install hexdump for this program to work
$ echo $?
244
```

- `hexdump` — **отсутствует** (`command -v hexdump` пусто).
- `od` — **есть** (`/usr/bin/od`), но testssl требует именно `hexdump` (используется, напр., в строке 2625:
  `hexdump -v -e '16/1 "%02X"'`).
- `openssl` CLI — **есть** (`/usr/bin/openssl`), т.е. проблема только в `hexdump`.
- `hexdump` в Ubuntu 24.04 входит в пакет **`bsdextrautils`**; в Dockerfile он не установлен, а
  `apt-get` списки удалены (`rm -rf /var/lib/apt/lists/*`), поэтому `apt-cache policy bsdextrautils`
  даёт `Candidate: (none)`.

## Что это значит для кода

- Любой вызов `testssl` из обёртки гарантированно падает с **exit 244** и сообщением про `hexdump` —
  это не ошибка цели сканирования и не таймаут.
- В `wrappers/executor.py`/`tools/*` нельзя трактовать ненулевой exit testssl как «TLS-проблема хоста».
- Диагностика в отчёте: «инструмент недоступен в образе», а не «цель не отвечает».

## Как было починено (сделано в Batch 3A)

1. ✅ В `scanner/Dockerfile` в базовый `apt-get install` добавлен `bsdextrautils`.
2. ✅ testssl запиннен на коммит (`ARG TESTSSL_REF` + `git checkout --detach` + проверка `rev-parse`)
   вместо плавающего `--depth 1`.
3. ⚠️ Проверка запуска (`testssl --help`) в блоке «Bulletproof Tool verification» — остаётся
   желательной: сейчас блок проверяет только доступность бинарников.
