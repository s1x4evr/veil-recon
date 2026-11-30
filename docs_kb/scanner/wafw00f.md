# wafw00f 2.4.2 — флаги (снято с `wafw00f -h` в образе scanner)

Установка: pip в `/opt/venv` (`wafw00f==2.4.2`), bin `/opt/venv/bin/wafw00f` + symlink `/opt/tools/bin/wafw00f`.

## Флаги

| Флаг | Значение |
| --- | --- |
| `url1 [url2 …]` | позиции: один или несколько URL (`wafw00f http://victim/`) |
| `-h, --help` | справка |
| `-v, --verbose` | многоразовое увеличение детальности |
| `-a, --findall` | искать **все** совпадения сигнатур, не останавливаться на первом |
| `-r, --noredirect` | не следовать 3xx |
| `-t TEST, --test=TEST` | проверить одну конкретную WAF (имена с пробелами кавычить: `"AireeCDN (Airee)"`) |
| `-o OUTPUT, --output=OUTPUT` | писать в файл; формат по расширению (csv/json/txt); `-` = stdout |
| `-f FORMAT, --format=FORMAT` | принудительный формат: `csv`, `json`, `text` |
| `-i INPUT, --input-file=INPUT` | список целей из файла (csv/json/txt; для csv/json нужна колонка/элемент `url`) |
| `-l, --list` | список всех детектируемых WAF |
| `-p PROXY, --proxy=PROXY` | `http://host:8080`, `socks5://host:1080`, `http://user:pass@host:8080` |
| `-V, --version` | версия |
| `-H HEADERS, --headers=HEADERS` | текстовый файл с заголовками (полная замена дефолтного набора) |
| `-T TIMEOUT, --timeout=TIMEOUT` | таймаут запросов |
| `--no-colors` | без ANSI |

## Факты из рантайм-проверки

- `wafw00f -V` **ничего не печатает** в этой сборке (stdout пуст) — версию брать из `pip freeze` (`2.4.2`).
- Вывод по умолчанию — человекочитаемый текст с ANSI; для парсинга обязателен `-o - -f json`
  (или `-o <file>.json`).
- Цели передаются **позиционно**, не флагом; для списка — `-i file`.
- ⚠️ `-H` принимает только **файл**, а не строку заголовка.
