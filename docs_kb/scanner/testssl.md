# testssl.sh 3.3dev — состояние в образе scanner: **СЛОМАН**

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

## Как починить (для последующего этапа, сейчас код не трогаем)

1. В `scanner/Dockerfile` в базовый `apt-get install` добавить `bsdextrautils`.
2. Запиннить testssl на тег/коммит (`--branch` или `--commit` вместо плавающего `--depth 1`), иначе
   поведение инструмента меняется при каждой пересборке.
3. Добавить в блок «Bulletproof Tool verification» реальную проверку запуска (`testssl --help`),
   а не только `command -v`.
