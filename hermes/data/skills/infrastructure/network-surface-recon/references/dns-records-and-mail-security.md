# DNS Records, Mail Security & Subdomain Takeover Reference (`scanner 1.30.0`)

## 1. Аудит почтовой безопасности (Email Security Assessment)

Все DNS-запросы в ходе внешнего аудита выполняются через `scanner` MCP (`doh_dns`, `dns`, `dnsx`, `bulk_dns`).

### 1.1 SPF (Sender Policy Framework) — `TXT` на корневом домене (`v=spf1 ...`)
Запрос: `doh_dns(domain="<domain>", record_type="TXT")` или `dns(target="<domain>", record_type="TXT")`.
- **Механика квалификатора `all`:**
  - `-all` (**HardFail**): эталонный строгий режим; письма с неавторизованных IP отклоняются.
  - `~all` (**SoftFail**): мягкий режим; письма принимаются с пометкой подозрительных (фиксировать как `HARDENING DEFECT` при отсутствии `DMARC p=reject`).
  - `?all` (**Neutral**): защита от подделки отправителя отсутствует.
  - `+all` (**Pass**): **КРИТИЧЕСКАЯ УЯЗВИМОСТЬ** — разрешает отправку писем от имени домена с любого IP в мире.
- **Лимит DNS-запросов (RFC 7208):** максимум **10** механизмов, вызывающих DNS-резолвинг (`include`, `a`, `mx`, `ptr`, `exists`, `redirect`). Превышение приводит к `PermError` и игнорированию SPF.

### 1.2 DMARC (Domain-based Message Authentication) — `TXT` на `_dmarc.<domain>`
Запрос: `doh_dns(domain="_dmarc.<domain>", record_type="TXT")` или `dns(target="_dmarc.<domain>", record_type="TXT")`.
- **Политика основного домена (`p=`):**
  - `p=none`: режим только мониторинга; защита от спуфинга отсутствует (`HARDENING DEFECT`).
  - `p=quarantine`: отправка не прошедших проверку писем в спам/карантин.
  - `p=reject`: строгая блокировка поддельных писем (эталон).
- **Дополнительные теги:**
  - `sp=`: политика для поддоменов (при отсутствии наследует значение `p=`; явное `sp=none` открывает спуфинг с поддоменов).
  - `pct=100`: доля писем, к которым применяется политика (значение `<100` снижает защиту).
  - `rua=mailto:...`: адрес получения агрегированных XML-отчётов.

### 1.3 DKIM (DomainKeys Identified Mail) — `TXT` на `<selector>._domainkey.<domain>`
- Если селектор известен (из заголовков писем или типовых имён `default`, `mail`, `dkim`, `google`, `selector1`, `selector2`, `yandex`), проверить запись через `dns(target="<selector>._domainkey.<domain>", record_type="TXT")`.
- **Критерии оценки:** наличие публичного ключа `p=...` (пустое `p=` означает отозванный ключ) и длина RSA-ключа (`<1024` бит — криптографически слабый ключ, рекомендовано `2048` бит).

### 1.4 MTA-STS и TLS-RPT (защита транспорта SMTP от downgrade-атак)
- **MTA-STS (`_mta-sts.<domain> TXT`):** наличие записи `v=STSv1; id=...` и доступность политики по `https://mta-sts.<domain>/.well-known/mta-sts.txt` (`mode: enforce` принуждает отправляющие MTA использовать проверенный TLS вместо отката в открытый текст).
- **TLS-RPT (`_smtp._tls.<domain> TXT`):** наличие записи `v=TLSRPTv1; rua=mailto:...` для получения отчётов об ошибках согласования TLS.

---

## 2. Матрица выявления Subdomain Takeover (`WSTG-CONF-10`)

Возникает, когда поддомен имеет активную запись `CNAME` на внешний облачный сервис, где целевой бакет/приложение уже удалены владельцем.

1. Собрать `CNAME`-записи поддоменов через `dnsx(domain="<sub.domain>")` или `dns(target="<sub.domain>", record_type="CNAME")`.
2. Если `CNAME` указывает на облачную платформу, проверить ответ по HTTP/HTTPS через `curl(url="https://<sub.domain>")` или `browser_fetch(url="https://<sub.domain>")`:

| Провайдер / Сервис | Типовой CNAME-таргет | Характерная сигнатура незанятого ресурса |
| :--- | :--- | :--- |
| **GitHub Pages** | `<user>.github.io` | `There isn't a GitHub Pages site here.` |
| **AWS S3** | `*.s3.amazonaws.com` | `The specified bucket does not exist` (`NoSuchBucket`) |
| **Heroku** | `*.herokuapp.com` | `No such app` / `herokucdn.com/error-pages/no-such-app.html` |
| **Azure App / Traffic Manager** | `*.azurewebsites.net`, `*.trafficmanager.net` | `404 Web Site not found.` |
| **Fastly** | `*.fastly.net` | `Fastly error: unknown domain` |
| **Zendesk** | `*.zendesk.com` | `Help Center Closed` |
| **Shopify** | `*.myshopify.com` | `Sorry, this shop is currently unavailable.` |
| **Ghost** | `*.ghost.io` | `The thing you were looking for is no longer here` |
| **WordPress.com** | `*.wordpress.com` | `Do you want to register` |

---

## 3. Проверка передачи зон (`AXFR`) и полноты DNS-профиля
- **OPSEC-правило:** не выполнять `dig AXFR` напрямую с хоста Hermes (`VPS IP rule`).
- Используй `dnsx(domain="<domain>")` (в ответе проверяй поле `axfr` и набор `NS`/`SOA` записей) и `dns(target="<domain>", record_type="NS")`.
- **Норма:** передача зоны (`AXFR`) запрещена (`Transfer failed` / `Refused` / отсутствие данных).
- **Уязвимость:** отдача полной DNS-зоны внешнему клиенту раскрывает внутренние имена серверов и топологию сети (`CONFIRMED` / `info-disclosure`).
