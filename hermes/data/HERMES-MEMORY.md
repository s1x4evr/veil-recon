# Hermes — Persistent Memory (экспорт)

> Дата экспорта: 2026-11-18. Автосодержимое persistent memory (MEMORY.md + USER.md) агента Hermes.
> Это рабочий справочник межсессионной памяти — факты, применяемые в **каждой** сессии, независимо от задачи.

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
- Hermes на VPS: безопасная интеграция инструментов, Docker-изоляция, «агент с границами действий».
- VPN: контейнер, VLESS/Reality, Hysteria2, разделение docker-сетей; учитывать маршруты, bridge, DNS, TUN.

**Помощь**
- Вывод + причина + команды проверки + варианты + риски.
- Сравнивать по сложности/надёжности/безопасности/поддержке; не скрывать компромиссы.
- Не гадать без проверки; запрашивать файлы, логи, вывод.

---

## 2. Рабочая память агента (MEMORY.md)

### 2.1. Инструментарий Scanner (MCP)
- Скилл `network-surface-recon`; реестр `references/scanner-tool-catalog.md` (70 слотов).
- **Вызов: предпочитать именованные параметры; НО `subfinder / naabu / nmap / gobuster / nuclei_audit` — через `args=[...]`.**
- `bulk_ip ≤ 50`, `bulk_dns ≤ 100`.
- `enrich_*`: `sources_status` обязателен; `UNVERIFIED/PARTIAL` = таймаут → ручная перепроверка.
- `otx`: `top_tags`.
- Правила: не светить VPS IP; однониточность; пинфоллы.
- Security-инварианты: tool-container-containment (C1/C2), scanner-ssrf-invariants (I1–I9),
  agent-reasoning-integrity (R1).
- VT-ключ: `/opt/data/.env`.
- Рунбуки: `recon-triage/references/{profile-1-easm-audit, profile-2-dfir-ioc}.md`.
- **EASM / реестр:** `get_runbook`, `asset_manage`, `asset_snapshot`, `asset_diff`
  (SQLite `/opt/data/scanner/assets.db`).
- **TTL-кэш (SQLite `api_cache`):** `virustotal`, `censys_view`, `abuseipdb_check`, `shodan_ip`.

### 2.2. staged adversarial-security аудиты Hermes-деплоя
- Пользователь ведёт staged adversarial-security аудиты **собственного** Hermes-деплоя
  (VPS, `nousresearch/hermes-agent:latest`, docker, root-SSH):
  SSRF → tool-container containment → MCP-boundary → prompt-injection.
- Формат deliverable: security-инварианты / regression-baseline (не логи/транскрипты).
- Строгое разделение уровней: info-disclosure ≠ reachability ≠ cred-access ≠ host-compromise.
- Честное **NOT TESTABLE** вместо догадки. Вердикты: confirmed / blocked / potential / not-testable.

### 2.3. Деплой и версия Hermes
- Деплой = **DOCKER COMPOSE** (не plain `docker run`); сейчас **v0.23.2** (`ae2a81cc`).
- Рецепт upgrade/rollback и ограничения (host, docker-daemon из sandbox недоступен, image-pin) —
  `hermes-selfhost-ops/references/upgrade-0225-to-0232.md`.

### 2.4. Профили recon (в recon-triage)
- «audit target <d/ip>» → Профиль 1 EASM, отчёт по `references/report-template-audit.md` (обяз.).
- «investigate ioc <d/ip>» → Профиль 2 DFIR/C2, отчёт по `references/report-template-incident.md`
  (пассив-first, без агрессивных пакетов).

### 2.5. Триггер «самопрезентация»
- Ответ = ровно текст `/opt/data/cache/ai_work/hermes-presentation.md` (без обёрток; варианты: флаер/English).

### 2.6. Egress / WARP
- exit-узел warp0 ≠ внешний IP; внешний egress сканера = Cloudflare WARP-range (`warp=on`).
- Диагностика, инцидент со сменой подсети AmneziaWG и восстановление —
  рунбук `network-surface-recon/references/egress-warp-recover.md`.

### 2.7. Документация комплекса
- Архитектурные readme (hermes + scanner + searxng + browser + vpn-gateway) и ROADMAP сканера
  сохранены в `/opt/data/infra-docs/` (INDEX.md — сводка топологии).
- READONLY справочник; рабочие рецепты — в skill references.

---
*Сгенерировано 2026-11-18 из /opt/data/memories/MEMORY.md и /opt/data/memories/USER.md.*