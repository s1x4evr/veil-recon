# gobuster 3.8.2 — флаги (снято с `gobuster -h` / `gobuster dir -h` в образе scanner)

Бинарник: `/opt/tools/bin/gobuster`.
`gobuster --version` → `gobuster version 3.8.2` (Revision `e8410cad6cacf08b82e2f610055f636f0be61c40`, 2025-09-04).

## Команды

`dir` · `vhost` · `dns` · `fuzz` (keyword `FUZZ` в URL/заголовках/теле) · `tftp` · `s3` · `gcs` · `help|h`

## dir — HTTP

| Флаг | Значение |
| --- | --- |
| `--url, -u` | целевой URL |
| `--wordlist, -w` | путь к словарю (`-` = stdin) |
| `--extensions, -x` / `--extensions-file, -X` | расширения |
| `--add-slash, -f` | добавлять `/` к каждому запросу |
| `--method, -m` | HTTP-метод (default `GET`) |
| `--delay, -d` | пауза на поток (`1500ms`) |
| `--threads, -t` | default **10** |
| `--wordlist-offset, --wo` | возобновление с позиции словаря |
| `--status-codes, -s` | позитивные коды (перекрывают `-b`), поддерживает диапазоны `200,300-400,404` |
| `--status-codes-blacklist, -b` | негативные коды (перекрывают `-s`), default `"404"` |
| `--exclude-length, --xl` | исключить по длине тела (игнорирует статус), диапазоны |
| `--discover-backup, --db` | искать бэкап-расширения |
| `--pattern, -p` / `--discover-pattern, --pd` | файлы паттернов |
| `--expanded, -e` | печатать полные URL |
| `--no-status, -n` / `--hide-length, --hl` | скрывать статус / длину |

## dir — auth / TLS / сеть

`--username, -U` · `--password, -P` · `--cookies, -c` · `--headers, -H` (многократно) · `--no-canonicalize-headers, --nch` · `--useragent, -a` (default `gobuster/3.8.2`) · `--random-agent, --rua` · `--proxy` (`http(s)://` или `socks5://`) · `--timeout, --to` (default **10s**) · `--no-tls-validation, -k` · `--retry` + `--retry-attempts, --ra` (default **3**) · `--client-cert-pem, --ccp` / `--ccpk` / `--ccp12` / `--ccp12p` · `--tls-renegotiation` · `--interface, --iface` / `--local-ip` (взаимно исключаются) · `--follow-redirect, -r`

## dir — вывод/диагностика

`--output, -o` · `--quiet, -q` (без баннера) · `--no-progress, --np` · `--no-error, --ne` · `--no-color, --nc` · `--debug` · `--force` (продолжать, если pre-checks упали — опасно) · `--help, -h`

## Факты

- Словари: `/opt/tools/wordlists/seclists/Discovery/Web-Content/{common.txt,big.txt,common_directories.txt,raft-*.txt}`; `/usr/share/wordlists` в образе **нет**.
- `--force` — единственный способ обойти провал pre-check (например при блокировке/фильтре), но он отключает защиту от «всё 200» — в отчётах помечать явно.
- У `dir` нет встроенного JSON-вывода: только текст в `-o` (парсить regex'ом или использовать `ffuf -json`).
- ⚠️ В `--method` help-текст gobuster содержит баг подписи («the password to the p12 file») — сам флаг работает как метод.
