# subfinder v2.17.0 — флаги (снято с `subfinder -h` в образе scanner)

Бинарник: `/opt/tools/bin/subfinder`. Пасивный перебор поддоменов.

## INPUT

| Флаг | Значение |
| --- | --- |
| `-d, -domain string[]` | домены (можно несколько) |
| `-dL, -list string` | файл со списком доменов |

## SOURCE

| Флаг | Значение |
| --- | --- |
| `-s, -sources string[]` | конкретные источники (`-s crtsh,github`) |
| `-ls, -list-sources` | список всех источников (`-oJ` → JSON) |
| `-recursive` | только рекурсивно-совместимые источники |
| `-all` | все источники (медленно) |
| `-es, -exclude-sources string[]` | исключить источники |

## FILTER / RATE / OUTPUT

| Флаг | Значение |
| --- | --- |
| `-m, -match`, `-f, -filter` | match/filter по поддомену (файл или CSV) |
| `-match-regex`, `-filter-regex` | regex-версии match/filter |
| `-rl, -rate-limit int` | глобальный rps |
| `-rls value` | лимиты по провайдерам `key=value` (`-rls hackertarget=10/m`) |
| `-t int` | одновременные домены + DNS-запросы (default **10**) |
| `-o, -output string` | файл вывода |
| `-oJ, -json` | JSONL |
| `-oD, -output-dir string` | каталог вывода (только с `-dL`) |
| `-cs, -collect-sources` | источники в выводе (только `-json`) |
| `-oI, -ip` | IP хоста (только вместе с `-active`) |
| `-ei, -exclude-ip` | исключить IP из выдачи |
| `-mr, -max-results int` | лимит результатов на источник (0 = без лимита) |

## CONFIGURATION

| Флаг | Значение |
| --- | --- |
| `-config` | default `/root/.config/subfinder/config.yaml` (в рантайме uid=1001 → `/home/scanner/.config/…`) |
| `-pc, -provider-config` | default `/root/.config/subfinder/provider-config.yaml` |
| `-r string[]`, `-rL` | резолверы (CSV / файл) |
| `-nW, -active` | только активные поддомены |
| `-proxy string` | http-прокси |

## DEBUG / OPTIMIZATION

| Флаг | Значение |
| --- | --- |
| `-silent`, `-v`, `-nc, -no-color`, `-stats`, `-version` | режимы вывода |
| `-timeout int` | секунды, default **30** |
| `-max-time int` | минуты ожидания результатов, default **10** |
| `-rsr, -response-size-read int` | максимум байт тела пассивного ответа (0 = без лимита) |
| `-up, -update` / `-duc, -disable-update-check` | самообновление / отключение проверки обновлений |

## Факты из рантайм-проверки

- Работает **без API-ключей**: `subfinder -d example.com -silent -timeout 5` → результаты (crtsh и др.), `exit=0`.
- ⚠️ `-duc` стоит передавать всегда: без него subfinder лезет в сеть за проверкой обновлений.
- ⚠️ `-oI/--ip` валиден только вместе с `-active` — иначе флаг молча игнорируется.
- ⚠️ `-nW/--active` включает активный DNS-проверкой трафик (выход за пределы пассивной разведки).
