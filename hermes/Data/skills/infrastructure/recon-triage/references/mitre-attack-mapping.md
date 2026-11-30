# MITRE ATT&CK Mapping Reference (DFIR, Malware Cards & EASM)

Используется на этапе агрегации отчётов об инцидентах (`report-template-incident.md`), карточек ВПО и привязки observed TTPs к таксономии MITRE ATT&CK (Enterprise + PRE).

## 1. Матрица тактик и техник для DFIR / анализа ВПО и C2

| Тактика MITRE ATT&CK | Техника (ID и название) | Наблюдаемые артефакты / Доказательства в расследовании |
| :--- | :--- | :--- |
| **Reconnaissance (`TA0043`)** | `T1595` Active Scanning<br>`T1590` Gather Victim Network Info | Массовые DNS-запросы (`NXDOMAIN` / fast-flux), сканирование портов с внешнего узла в логах детектора |
| **Resource Development (`TA0042`)** | `T1583.001` Acquire Infrastructure: Domains<br>`T1583.003` Virtual Private Server<br>`T1584.005` Compromise Infrastructure: Botnet<br>`T1588.002` Obtain Capabilities: Tool | Свежая регистрация тайпсквот-доменов (`rdap`/`whois`), аренда VPS в абузоустойчивом ASN (`bgpview`), взломанные роутеры/сайты под релеи, коммерческие C2 (Cobalt Strike, Sliver) |
| **Initial Access (`TA0001`)** | `T1566.001` Spearphishing Attachment<br>`T1566.002` Spearphishing Link<br>`T1190` Exploit Public-Facing Application | Вредоносные архивы/LNK/документы во вложениях, фишинговые веб-формы сбора учётных данных, эксплуатация уязвимых веб-сервисов/VPN |
| **Execution (`TA0002`)** | `T1059.001` PowerShell<br>`T1059.005` Visual Basic<br>`T1204.002` Malicious File | Запуск скриптов/загрузчиков через PowerShell, VBA-макросы, LNK/HTA-файлы |
| **Persistence (`TA0003`)** | `T1053.005` Scheduled Task<br>`T1547.001` Registry Run Keys / Startup Folder<br>`T1505.003` Web Shell | Закрепление через планировщик задач, автозагрузку, веб-шеллы на скомпрометированных веб-серверах |
| **Defense Evasion (`TA0005`)** | `T1027` Obfuscated Files or Information<br>`T1036` Masquerading<br>`T1562` Impair Defenses | Обфускация JS/счётчиков, маскировка под легитимные госсервисы/системные демоны, экраны AntiBot Cloud против аналитических ботов |
| **Command & Control (`TA0011`)** | `T1071.001` Application Layer Protocol: Web Protocols<br>`T1071.004` DNS Tunneling<br>`T1095` Non-Application Layer Protocol<br>`T1102.002` Web Service: Bidirectional Communication<br>`T1219` Remote Access Software<br>`T1568.002` Dynamic Resolution: DGA<br>`T1572` Protocol Tunneling<br>`T1573` Encrypted Channel | HTTP/HTTPS C2 (`jarm`, кастомные 404), DNS-туннели с высокой энтропией, сырые TCP-порты RAT (`6666`/`7777`/`2404`), C2 через Telegram/Discord/облака, легитимные RMM (AnyDesk/SimpleHelp/MeshAgent), DGA-домены, туннели Chisel/Ngrok |
| **Exfiltration (`TA0010`)** | `T1041` Exfiltration Over C2 Channel<br>`T1048.003` Exfiltration Over Unencrypted Non-C2 Protocol<br>`T1567.002` Exfiltration to Cloud Storage | Отправка собранных учётных данных/форм в Telegram-вебхуки или C2, выгрузка данных через Rclone / SMTP (Blat) |

---

## 2. Маппинг инструментов внешнего аудита (EASM / `network-surface-recon`)

| Этап аудита | Тактика / Техника MITRE ATT&CK | Инструменты `scanner 1.30.0` |
| :--- | :--- | :--- |
| Пассивная разведка периметра | `TA0043` (`T1596`, `T1590`, `T1593`) | `whois`, `rdap`, `bgpview`, `robtex_ip`, `crtsh`, `shodan_ctl`, `subfinder`, `dns`, `dnsx`, `doh_dns` |
| Поиск утечек идентичности | `TA0043` (`T1589.001`, `T1589.002`) | `theharvester`, `email_harvest`, `email_breach_check` |
| Активное сканирование портов | `TA0007` Discovery (`T1046` Network Service Discovery) | `naabu`, `nmap`, `service_fingerprint` (в окне `06_awg_swe_no_WARP.conf`) |
| Аудит конфигураций и уязвимостей | `TA0043` (`T1595.002` Vulnerability Scanning) | `httpx`, `testssl`, `nuclei_audit`, `enrich_cve`, `shodan_cve` |

## 3. Правило заполнения таблицы в отчёте
В отчёте об инциденте и карточке ВПО каждая строка таблицы MITRE ATT&CK обязана содержать:
`Тактика (ID) | Техника (ID + название) | Сырой артефакт / Доказательство | Уровень уверенности (CONFIRMED / SUSPICIOUS / ASSUMED)`.
