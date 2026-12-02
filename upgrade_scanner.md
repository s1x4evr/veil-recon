# Technical Spec & Статус модернизации контейнера `scanner` (`hermes-infra`)

**Статус документа:** Актуализирован на `2026-11-30`. Этапы 0, 1, 2, 4 и контур security-hardening **реализованы и верифицированы** (`70` MCP-инструментов, `51/51` `pytest`, E2E-прогон на `scanme.nmap.org`); Этап 3 (боевой Cron + алертинг) готов к включению.

## 1. Архитектурный контекст
- **Инфраструктура:** Изолированный Docker-стек (`hermes-infra`), связывающий ИИ-оркестратор Hermes (Telegram-бот «домашний Васян», 6 скиллов + `ORCHESTRATION-MAP.md`) с контейнером `scanner` по протоколу FastMCP (`http://scanner:8081/mcp`) поверх локального REST API (`http://127.0.0.1:8080`, `ScannerAPI/2.0`).
- **Инструментарий:** 70 типизированных MCP-инструментов для разведки, веб/TLS-аудита, DFIR/CTI, криминалистики артефактов (`exiftool`, `gitleaks`), управления EASM-инвентарём (`asset_*`, `get_runbook`) и управления VPN-шлюзом (`gateway_*`).
- **Ресурсы и ограничения:** Живые API-квоты защищены локальным счётчиком с возвратом при сбоях и SQLite TTL-кэшем (Censys: 100/мес, Shodan: 100/мес, VirusTotal: 500/день, AbuseIPDB: 1000/день, URLScan: 1000/день, OTX: 2000/день).
- **Стратегическое решение:** Отказ от громоздких монолитных фреймворков в пользу легковесных модульных обёрток, YAML-контрактов ранбуков и дельта-ориентированного EASM поверх SQLite.

---

## 2. Статус выполнения работ по этапам

### [x] Этап 0: Код-ревью и закрытие накопившихся долгов (Выполнено)
1. **Финализация `usql`:**
   - Синхронизирована сигнатура `@mcp.tool() def usql` в `scanner_mcp/server.py` (позиционный `args: list[str]` и именованные параметры `driver, host, port, user, password, database, query`).
   - Проверена валидация в `tools/usql.py` (очистка NBSP, SSRF-защита через `check_target`, маскирование паролей в ошибках и сериализации `JobManager`).
2. **Фикс парсинга в `tools/doh_dns.py`:**
   - Устранена коллизия подстрок при анализе DMARC (`tags.get("p")` vs `tags.get("sp")`), добавлена склейка многострочных TXT/DKIM-чанков.
3. **Аудит общих паттернов, безопасности и джоб:**
   - Унифицированы таймауты, обработка ошибок, ротация `audit.jsonl` (32 МБ) и автоочистка файлов джоб (`JOB_RETENTION_SECONDS=3600`).
   - Закрыты security-гейты (C1–C10): IP-пиннинг (IPv4/IPv6), строгие allowlist-границы `exiftool`/`gitleaks` без `/tmp` и симлинков, `gitleaks --redact`, одноразовые токены `CNF-...` для `nmap` и `gateway_switch`/`gateway_rotate`, восстановление checkpointed-портов в `naabu_status`. Верифицировано `51/51` тестами `pytest`.

---

### [x] Этап 1 (P0): Слой персистентности, Asset Lifecycle и Diffing (`SQLite`) (Выполнено)
Реализован модуль `wrappers/storage.py` на базе локальной SQLite `/opt/data/scanner/assets.db` (режим `WAL`, `busy_timeout=5000`):

1. **Модель данных (4 таблицы):**
   - `assets`: `target`, `asset_type` (`domain`/`subdomain`/`ip`/`url`/`dns_record`), `ownership` (`verified`/`observed`/`ignored`), `lifecycle` (`active`/`superseded`/`archived`), `notes`, `first_seen`, `last_seen`.
   - `snapshots`: нормализованные срезы (`asset_id`, `source_tool`, `data_hash`, `payload_json`, `created_at`) с защитой от записи ошибок (`status == "error"`) и сохранением существующих метаданных актива (`preserve_existing=True`).
   - `events`: типизированная дельта (`new_asset`, `port_opened`, `port_closed`, `dns_changed`, `tls_changed`, `policy_weakened`, `http_changed`, `state_changed`) с подавлением для `ignored`/`superseded`/`archived`.
   - `api_cache`: SQLite TTL-кэш внешних OSINT API.
2. **MCP-инструменты:**
   - `asset_manage` (`upsert`, `get`, `list`, `set_ownership`, `set_lifecycle`, `ack`).
   - `asset_snapshot` (сохранение по JSON или `job_id` завершённой задачи + автоматический расчёт дельты).
   - `asset_diff` (компактная выдача неподтверждённых событий изменений).

---

### [x] Этап 2 (P0–P1): Тонкие декларативные YAML-ранбуки (`configs/runbooks/`) (Выполнено)
- Реализованы YAML-контракты и инструмент `get_runbook(name=None)` (с защитой от Path Traversal):
  - `domain-baseline.yaml` — первичный пассивный и активный аудит домена с сохранением базового снапшота.
  - `delta-watch.yaml` — инкрементальный прогон: сбор лёгкого периметра → `asset_diff` → точечная эскалация дорогих проверок только по дельте.
  - `ip-triage.yaml` — стандартизированный разбор подозрительного IP (BGP/ASN, репутация, порты, PTR).
- Все три ранбука интегрированы в скиллы (`profile-1-easm-audit.md`, `profile-2-dfir-ioc.md`, `ORCHESTRATION-MAP.md`).

---

### [ ] Этап 3 (P1): Непрерывный EASM-мониторинг (Cron + Алертинг) (Готово к включению)
Все технические предпосылки (`asset_diff`, `delta-watch`, `preserve_existing`, выделенное L3-окно — профиль без WARP из `gateway_profiles()`) готовы; осталось выполнить операционный ввод:
- Заархивировать тестовые записи в `assets.db` и зарегистрировать боевые цели с `ownership="verified"`.
- Включить периодический запуск `delta-watch` через планировщик (cron) Hermes с уведомлением в Telegram только при наличии неподтверждённых событий `high`/`critical` (новый субдомен, открытие чувствительных портов, смена TLS, ослабление SPF/DMARC).

---

### [x] Этап 4 (P1–P2): TTL-кэширование API и стандартизация Policy Engine (Выполнено)
- Внедрён SQLite TTL-кэш (`api_cache`) с настройкой `cache_ttl` в `configs/policy.yaml` для `virustotal`, `censys_view`, `abuseipdb_check`, `shodan_ip` (и поддержкой `--no-cache`); расширение `cache_ttl` на `censys_search`, `otx`, `urlscan`, `crtsh` вынесено в `ROADMAP.md` (`PR-1`).
- Все инструменты приведены к единому жизненному циклу `validate() -> execute()` под управлением `wrappers/executor.py`, а документация 6 скиллов и `ORCHESTRATION-MAP.md` полностью синхронизирована с кодом.