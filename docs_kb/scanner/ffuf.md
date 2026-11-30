# ffuf 2.3.0 — флаги (снято с `ffuf -h` в образе scanner)

Бинарник: `/opt/tools/bin/ffuf`. `ffuf -V` → `ffuf version: 2.3.0`.
Ключевое слово — `FUZZ` в URL/заголовках/теле.

## HTTP

| Флаг | Значение |
| --- | --- |
| `-u` | целевой URL |
| `-H` | `Name: Value` (многократно) |
| `-X` | метод |
| `-b` | cookie-строка |
| `-d` | POST-данные |
| `-http2` | HTTP/2 |
| `-ignore-body` | не забирать тело |
| `-r` | следовать редиректам |
| `-raw` | не кодировать URI |
| `-recursion` / `-recursion-depth` (default **0**) / `-recursion-strategy` (`default`\|`greedy`) | рекурсия (работает только если URL заканчивается на `FUZZ`) |
| `-replay-proxy` | повтор матчей через прокси |
| `-sni` | TLS SNI (не поддерживает `FUZZ`) |
| `-timeout` | сек, default **10** |
| `-x` | прокси (`http://…` / `socks5://…`) |
| `-cc` / `-ck` | клиентский сертификат / ключ (нужны оба) |
| `-preflight` / `-preflight-var` / `-preflight-error` (`abort`\|`ignore`, default `abort`) / `-preflight-mode` (`per-request`\|`per-thread`, default `per-request`) | raw-запрос перед каждым fuzz-запросом |
| `-postflight` / `-postflight-var` | raw-запрос после каждого fuzz-запроса |

## GENERAL

| Флаг | Значение |
| --- | --- |
| `-ac` | автокалибровка фильтров |
| `-acc` / `-acs` / `-ach` / `-ack` | кастомные строки/стратегии калибровки, per-host, keyword (default `FUZZ`) |
| `-t` | потоки, default **40** |
| `-p` | задержка, `0.1` или `0.1-2.0` |
| `-rate` | rps (default **0** = без лимита) |
| `-maxtime` / `-maxtime-job` | секунды на процесс / на job |
| `-s` | silent |
| `-v` | verbose (полный URL + редирект) |
| `-c` | цвет |
| `-json` | newline-delimited JSON |
| `-noninteractive` | без интерактивной консоли |
| `-sa` | стоп на всех ошибках (имплицирует `-sf -se`) |
| `-sf` | стоп при >95% ответов 403 |
| `-se` | стоп на spurious-ошибках |
| `-config` | конфиг-файл |
| `-scraperfile` / `-scrapers` (default `all`) | скраперы |
| `-search` | поиск FFUFHASH в истории |
| `-V` | версия |

## MATCHER / FILTER

- Match: `-mc` (default `200-299,301,302,307,401,403,405,500`) · `-ml` · `-mmode` (`and`\|`or`, default `or`) · `-mr` · `-ms` · `-mt` (`>100`/`<100`) · `-mw`
- Filter: `-fc` · `-fl` · `-fmode` (`and`\|`or`) · `-fr` · `-fs` · `-ft` · `-fw`

## INPUT

| Флаг | Значение |
| --- | --- |
| `-w` | словарь, опционально `путь:KEYWORD` |
| `-D` | режим DirSearch (с `-e`) |
| `-e` | список расширений |
| `-enc` | энкодеры keyword'ов (`FUZZ:urlencode b64encode`) |
| `-ic` | игнорировать комментарии словаря |
| `-input-cmd` + `-input-num` (default **100**) + `-input-shell` | генератор входа командой (перекрывает `-w`) |
| `-mode` | `clusterbomb` (default) \| `pitchfork` \| `sniper` |
| `-request` + `-request-proto` (default `https`) | raw-запрос из файла |

## OUTPUT

`-o` · `-of` (`json` default, `ejson`, `html`, `md`, `csv`, `ecsv`, `all`) · `-od` (каталог матчей) · `-or` (не создавать файл без результатов) · `-audit-log` · `-debug-log`

## Факты

- `-noninteractive` обязателен в не-TTY (иначе ffuf ждёт ввод).
- Дефолтный matcher включает `401,403,405,500` — без `-ac`/`-fs` это даёт шум; для «только интересное» использовать `-ac` или `-mc all -fs <len>`.
- JSON-вывод — `-json` (stdout) или `-o file -of json`.
