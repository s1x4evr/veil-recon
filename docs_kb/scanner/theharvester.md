# theHarvester 4.11.1 — флаги (снято с `theHarvester -h` в образе scanner)

Установка: `git clone --branch 4.11.1` → `pip install /opt/tools/theHarvester`;
bin: `/opt/tools/bin/theHarvester` → symlink на `/opt/venv/bin/theHarvester`.
pip: `theHarvester @ file:///opt/tools/theHarvester`.

## Флаги

| Флаг | Значение |
| --- | --- |
| `-d, --domain` | **обязательный** — компания/домен |
| `-l, --limit` | лимит результатов поиска, default **500** |
| `-S, --start` | начинать с результата X, default **0** |
| `-p, --proxies` | использовать прокси из `proxies.yaml` |
| `-s, --shodan` | запросы к Shodan по найденным хостам |
| `--screenshot <dir>` | скриншоты разрешённых доменов (указать каталог) |
| `-e, --dns-server` | DNS-сервер для lookup |
| `-t, --take-over` | проверка subdomain takeover |
| `-r, --dns-resolve [DNS_RESOLVE]` | резолв поддоменов (список резолверов; default False) |
| `-n, --dns-lookup` | DNS-lookup, default False |
| `-c, --dns-brute` | DNS-брутфорс домена |
| `-f, --filename` | сохранить результаты в **XML и JSON** |
| `-w, --wordlist` | словарь для скана API-эндпоинтов |
| `-a, --api-scan` | скан API-эндпоинтов |
| `-q, --quiet` | подавить предупреждения об отсутствующих API-ключах и чтение api-keys-файла |
| `-b, --source` | источник(и) |

## Источники `-b` (полный список из help)

`baidu, bevigil, bitbucket, brave, bufferoverun, builtwith, censys, certspotter, chaos, commoncrawl,
criminalip, crtsh, dehashed, dnsdumpster, duckduckgo, dymo, fofa, fullhunt, github-code, gitlab,
hackertarget, haveibeenpwned, hudsonrock, hunter, hunterhow, intelx, leakix, leaklookup, mojeek,
netlas, onyphe, otx, pentesttools, projectdiscovery, rapiddns, robtex, rocketreach, securityscorecard,
securityTrails, sherlockeye, shodan, shodanInternetDB, subdomaincenter, subdomainfinderc99, thc,
threatcrowd, tomba, urlscan, venacus, virustotal, waybackarchive, whoisxml, windvane, yahoo, zoomeye`

## Факты из рантайм-проверки

- Первый запуск создаёт `/root/.theHarvester/proxies.yaml` (в рантайме uid=1001 → `/home/scanner/.theHarvester/`).
- Баннер занимает ~11 строк до `usage:` — при парсинге `--help` учитывать.
- `-f FILENAME` пишет **два** файла (`<name>.xml` и `<name>.json`) — обёртка должна ожидать оба.
- ⚠️ Без `-q` вывод пестрит предупреждениями об отсутствующих ключах; с `-q` — молча использует только
  безключевые источники.
- ⚠️ `--screenshot` требует Playwright/браузер — в образе scanner браузеров нет (см. `runtime.md` §2).
