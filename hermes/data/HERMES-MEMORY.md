# Hermes — Persistent Memory (экспорт)

> Актуализировано: 2026-12-16 (контур veil-recon v1.0.0).
> Рабочий справочник межсессионной памяти — факты, применяемые в **каждой** сессии, независимо от задачи.

---

## 1. Личность и профиль пользователя (USER.md)

**Стиль и язык**
- Русский язык. Технически подкован (разработка, серверы, Docker, автоматизация).
- Важны **причины**, не поверхностные решения.
- Стиль: подробно, объяснять «почему», разбирать архитектуру и цепочку компонентов; без маркетинга.

**Подход к решениям**
- Open source + самонастройка, Docker, разделение ответственности, автоматизация, безопасный запуск, конфиг файлами.
- Критерии: безопасность, диагностируемость, отказоустойчивость, расширяемость.

**Код**
- Изучать архитектуру, не переписывать без нужды, сохранять стиль.
- Ошибки: причина → проверка → затем менять.

**Проекты**
- Hermes на VPS (`veil-recon`): безопасная интеграция инструментов, Docker-изоляция, «агент с границами действий».
- VPN: контейнерный шлюз (AmneziaWG + WARP / bare L3), разделение docker-сетей; учитывать маршруты, bridge, DNS, TUN.

**Помощь**
- Вывод + причина + команды проверки + варианты + риски.
- Сравнивать по сложности/надёжности/безопасности/поддержке; не скрывать компромиссы.
- Не гадать без проверки; запрашивать файлы, логи, вывод.

---

## 2. Рабочая память агента (MEMORY.md)

### 2.1. Инструментарий Scanner (FastMCP, :8081)
- Скилл `network-surface-recon` (`v2.6.0`); реестр `references/scanner-tool-catalog.md`: **79** `@mcp.tool()` (73 в `tools/registry.py`, **28** в `NO_SLOT_TOOLS`).
- **Вызов:** предпочитать именованные параметры; `subfinder / naabu / nmap / gobuster / nuclei_audit` — через `args=[...]`.
- **Лимиты:** `bulk_ip ≤ 50`, `bulk_dns ≤ 100`, `web_search ≤ 30`.
- **Честные статусы и деградация:** `status: "partial"` + `degraded: true` при мягком таймауте (`soft_timeout`) или частичном сбое источников (`enrich_domain`, `nmap_status`, `testssl_status`). Пустой или `degraded`-ответ **не** трактуется как «чисто».
- **Ошибки валидации MCP:** возвращаются единым JSON-конвертом (`code: "validation_error" | "payload_too_large"`).
- **Офлайн- и криминалистические инструменты:** `exploit_search` (Exploit-DB, NO_SLOT, без сети), `pcap_triage` (`tshark`), `exiftool`, `gitleaks` (`--redact`, строгий allowlist каталогов без `/tmp` и симлинков), `browser_fetch(screenshot=True)` (PNG в `osint-uploads`).
- **Секреты и ключи:** OSINT API-ключи живут строго в `scanner/.env`; в `hermes/data/.env` — только ключи LLM и Telegram. Все вызовы MCP пишутся в `mcp_audit.jsonl` с редакцией секретов.

### 2.2. EASM, граф фактов, ранбуки и Workflow-движок
- **EASM (`assets.db`):** `asset_manage` (`upsert`, `get`, `list`, `set_ownership`, `set_lifecycle`, `ack`, `maintain`, `export`, `health`), `asset_snapshot`, `asset_diff`; `enrich_domain`/`enrich_ip` поддерживают `save_snapshot=True`.
- **Граф фактов (`fact_graph.db`):** `graph_upsert`, `graph_query`, `graph_diff`; авто-ингест результатов `dnsx`, `naabu`, `httpx` (в том числе из шагов workflow).
- **TTL-кэш (`api_cache`, обход `--no-cache`):** `virustotal`, `shodan_ip`, `abuseipdb_check`, `censys_view`, `censys_search`, `otx`, `urlscan` (`search`), `crtsh`.
- **Ранбуки (`get_runbook`, 6 текстовых YAML):** `domain-baseline`, `delta-watch`, `ip-triage`, `quick-triage`, `perimeter`, `deep-dfir`.
- **Workflow Engine (3 исполняемых YAML-пайплайна):** `workflow_list`, `workflow_run`, `workflow_status` (`domain_triage`, `cluster_recheck`, `deep_web_audit`).

### 2.3. Сетевая изоляция и Egress / VPN
- **Инкапсуляция `hermes`:** только `internal: true` сети (`hermes-scanner`, `hermes-egress`); прямого egress и внешнего DNS нет. Выход наружу — только через `hermes-egress-proxy` (tinyproxy `:3128`, allowlist: `api.telegram.org`, `openrouter.ai`, `anymodel.org`). Прямого доступа к `searxng` и `browser` у `hermes` нет.
- **Шлюз `vpn-gateway` (`172.30.0.2`):** управление через `gateway_status`, `gateway_profiles`, `gateway_check`; мутации (`gateway_switch`, `gateway_rotate`) и агрессивные профили `nmap` требуют одноразового токена подтверждения `CNF-...`.
- **Окно без WARP:** имена `.conf`-профилей не хардкодятся — запрашиваются через `gateway_profiles()`. Перед активным порт-сканом (`naabu`/`nmap`) переключиться на bare L3-профиль (`warp=off`), после завершения обязательно вернуть базовый WARP-профиль (`warp=on`).

### 2.4. Security-аудиты и профили recon
- **Security-аудиты деплоя:** SSRF → path-containment → MCP-boundary → prompt-injection. Разделение уровней: info-disclosure ≠ reachability ≠ cred-access ≠ host-compromise. Вердикты: `confirmed` / `blocked` / `potential` / `not-testable`.
- **Профили в `recon-triage`:**
  - «audit target `<d/ip>`» → Профиль 1 EASM, отчёт по `references/report-template-audit.md`.
  - «investigate ioc `<d/ip>`» → Профиль 2 DFIR/C2, отчёт по `references/report-template-incident.md` (пассив-first).
- **Триггер «самопрезентация»:** ответ = ровно текст `/opt/data/cache/ai_work/hermes-presentation.md`.

### 2.5. Деплой и документация
- Деплой = **Docker Compose** (инициализация сетей через `bootstrap-networks.sh`, установка через `install.sh`).
- Архитектурные справочники хранятся в `/opt/data/infra-docs/` (read-only); рабочие рецепты — в skill references.