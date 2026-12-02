# Дорожная карта развития и технический бэклог (`scanner` & контур безопасности)

Документ фиксирует статус модернизации платформы `scanner` и скилл-контура Hermes по состоянию на **2026-11-30**, оставшиеся операционные задачи и бэклог улучшений (PR).

---

## 1. Статус выполненных этапов

- [x] **Этап 0 (Стабильность и рефакторинг):** Устранена ошибка удаления собственного `execution.lock`, введены динамические TTL для блокировок (`effective_timeout + 15s`), исправлен парсинг DMARC (`p=` vs `sp=`) и склейка TXT-чанков в `doh_dns`, добавлена нормализация NBSP и маскирование паролей в `usql`, унифицирован эндпоинт `GET /jobs/<uuid>`.
- [x] **Этап 1 (SQLite-персистентность и Diffing):** Реализован модуль `wrappers/storage.py` (`WAL`-режим, `/opt/data/scanner/assets.db`) и MCP-инструменты `asset_manage`, `asset_snapshot`, `asset_diff` с поддержкой 5 типов (`domain`/`subdomain`/`ip`/`url`/`dns_record`), `ownership` (`verified`/`observed`/`ignored`), `lifecycle` (`active`/`superseded`/`archived`) и защитой `preserve_existing=True` от перезаписи метаданных существующего актива при новых снимках.
- [x] **Этап 2 (Декларативные ранбуки):** Добавлены YAML-контракты (`configs/runbooks/domain-baseline.yaml`, `delta-watch.yaml`, `ip-triage.yaml`) и инструмент `get_runbook` с валидацией имён против Path Traversal.
- [x] **Этап 4 (TTL-кэширование API и квоты):** Внедрена таблица `api_cache`, включён `cache_ttl` в `policy.yaml` для `virustotal` (24ч), `shodan_ip` (24ч), `censys_view` (7д) и `abuseipdb_check` (12ч) с флагом `--no-cache`, реализован автоматический возврат квот (`refund`) при сбоях апстрима и суточный сброс по UTC.
- [x] **Этап 5 (Hardening, Security Gates и `pytest`):** Внедрены и верифицированы IP-пиннинг (IPv4/IPv6), строгие файловые allowlist-границы (`exiftool`/`gitleaks`, без `/tmp` и симлинков), одноразовые SQLite-токены `CNF-...` для `nmap` и `gateway_switch`/`gateway_rotate`, восстановление checkpointed-портов в `naabu_status`, редактирование секретов `gitleaks --redact` и очистка устаревших файлов джоб. В образ установлен `pytest 9.2.0` (`/opt/venv/bin/python3`), пройдены **51/51** тестов в `tests/test_security_gates.py`.
- [x] **Этап 6 (Синхронизация скиллов Hermes и E2E-верификация):** Полностью синхронизированы все 6 скиллов (`/opt/data/skills/infrastructure/`) и `ORCHESTRATION-MAP.md` (`70/70` AST-совпадение, `543` вызова без ошибок сигнатур, `0` битых ссылок), уточнена модель foreground-очереди и выделенное L3-окно (профиль без WARP, имя — из `gateway_profiles()`), проведён успешный end-to-end прогон на `scanme.nmap.org`.

---

## 2. Незавершённые операционные задачи (Что осталось сделать)

### 2.1. Ввод EASM-мониторинга в промышленную эксплуатацию (Этап 3)
* **Архивация тестовых записей в `assets.db`:** Перевести учебные/тестовые активы (`scanme.nmap.org` `id=7`, а также старые `example.com` / `_dmarc.example.com`, если присутствуют) в `lifecycle="archived"` или `ownership="ignored"` перед включением боевого алертинга.
* **Регистрация реальных целей (`verified`):** Прогнать ранбук `domain-baseline` для целевых доменов и IP-блоков инфраструктуры с присвоением статуса `ownership="verified"`.
* **Настройка расписания в Hermes (Cron):** Поставить регулярную задачу (интервал 6–12 часов) на исполнение ранбука `delta-watch` для всех активов `ownership="verified"` с отправкой алертов в Telegram только при наличии неподтверждённых событий (`high`/`critical`: `port_opened` на чувствительных портах, `new_asset`, `policy_weakened`, `tls_changed`) и тихим завершением при нулевой дельте.

### 2.2. Дополнение покрытия тестами (опционально)
* Базовый регрессионный набор (`51` тест в `tests/test_security_gates.py`) уже покрывает `wrappers/storage.py` (снимки, дельту, `ack`, `preserve_existing`, `api_cache`), `runbook.py` и все security-ворота.
* При расширении EASM-логики стоит добавить точечные unit-тесты на CLI-обёртки `tools/asset_snapshot.py` (резолвинг `job_id` фоновых джоб) и `tools/asset_diff.py`.

---

## 3. Бэклог улучшений и будущие Pull Requests (PR)

### PR-1: Расширение `cache_ttl` на остальные OSINT-инструменты
* **Проблема:** В `configs/policy.yaml` параметр `cache_ttl` активирован для 4 API (`virustotal`, `censys_view`, `abuseipdb_check`, `shodan_ip`), хотя хуки кэширования в коде уже есть у `otx` и `censys_search`, а `urlscan` и `crtsh` пока не кэшируются.
* **Решение:** Включить `cache_ttl` в `configs/policy.yaml` для `censys_search` (7д) и `otx` (12ч), а также подключить `get_cached_response` / `set_cached_response` в `tools/urlscan.py` (24ч для `search`) и `tools/crtsh.py` (6ч).

### PR-2: Интеграция `asset_snapshot` в агрегаторы (`enrich_domain`, `enrich_ip`)
* **Проблема:** При вызове `enrich_domain` или `enrich_ip` данные собираются параллельно из нескольких источников, но автоматически не сохраняются в `assets.db`, если агент явно не вызвал `asset_snapshot`.
* **Решение:** Добавить опциональный параметр `save_snapshot: bool = False` в `enrich_domain` и `enrich_ip` (и соответствующие MCP-обёртки), чтобы одной командой обогащать цель и фиксировать её состояние в истории.

### PR-3: Автоматическая ротация и вакуумирование `assets.db`
* **Проблема:** При длительном ежедневном мониторинге (`delta-watch`) таблица `snapshots` будет накапливать исторические срезы JSON, а подтверждённые события (`acknowledged = 1`) останутся в `events`.
* **Решение:** Добавить периодическую задачу обслуживания БД (retention policy: хранить последние $N=30$ снапшотов на пару `(asset_id, source_tool)`, удалять `acknowledged`-события старше 90 дней и выполнять `PRAGMA optimize` / инкрементальный `VACUUM`).

### PR-4: Экспорт отчётов и дельты в Markdown / JSON
* **Проблема:** При проведении базового аудита или разборе инцидента оператору удобно получать сводный артефакт по активу (текущие открытые порты, субдомены, история изменений).
* **Решение:** Добавить действие `export` в `asset_manage` (или отдельный инструмент `asset_report`), формирующее компактный Markdown-отчёт по выбранному активу на основе последнего снапшота каждого инструмента и журнала `events`.

### PR-5: Мягкий таймаут и сохранение