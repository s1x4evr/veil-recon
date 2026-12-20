# EASM-верификация: плейбук ручной проверки полного цикла (Batch 19 / PR-8)

Короткая пошаговая процедура верификации EASM-цепочки
`target.example.com` → `delta-watch` → `degraded`-гейт → `asset_diff` →
`asset_manage(action="export")` на внешнем контролируемом стенде.

**Инварианты (не ослаблять ни на шаге):**

- SSRF/VPN-гейты: все сетевые вызовы идут только через инструменты `scanner`
  (`wrappers/validation.py`, gateway-профили). Никаких «ручных» `curl`/`nmap`
  мимо MCP/API ради обхода гейтов — даже «для проверки».
- Число `@mcp.tool()` = 76; плейбук не добавляет инструментов.
- Проверки выполняются на **своих** активах (`ownership="verified"`) или на
  заведомо контролируемых тестовых доменах.

---

## 0. Предусловия

```bash
# Контейнер жив, API отвечает
docker exec scanner curl -s http://127.0.0.1:8080/health

# Шлюз в ожидаемом профиле (L3-окно — профиль без WARP для check_ports)
# (через MCP: gateway_profiles() / gateway_status())
```

В `assets.db` есть хотя бы один актив `ownership="verified"`:

```
asset_manage(action="list", options='{"lifecycle": "active"}')
```

Ожидаемо: `target.example.com` (или другой целевой домен) со статусом `verified`.

---

## 1. Базовый снимок (`domain-baseline`)

Запустите ранбук `domain-baseline` для целевого домена
(`get_runbook(name="domain-baseline")` → исполнение блоков ранбука).

**Критерий успеха:**

- Каждый инструмент вернул `status="success"` (допустим `partial`
  с `degraded: true` — это штатно после Batch 16, не провал).
- Снапшоты записаны: `asset_manage(action="get", target="target.example.com")`
  показывает свежие `snapshots` по `dnsx`/`httpx`/`naabu` и др.

---

## 2. Цикл `delta-watch` (основная проверка)

Дождитесь автоматического cron-цикла (`4018cfeedcfa`, интервал 12ч) или
запустите ранбук `delta-watch` вручную.

**Критерии успеха:**

- Тик завершился без `DEGRADED` **или** честно пометил `degraded: true`
  с причинами (нездоровый шлюз/сбой шага) — «тихий» `DEGRADED` недопустим.
- `negative_answer_rule`: `NXDOMAIN`/`NODATA` от `doh_dns` трактуются как
  достоверный негативный ответ, а не деградация.
- При нулевой дельте — тихое завершение, без Telegram-алертов.

---

## 3. `degraded`-гейт (негативная проверка)

Искусственно сломайте один источник (например, остановите egress-прокси в
тестовом окне или temporarily отключите профиль шлюза) и запустите
`delta-watch` ещё раз.

**Критерий успеха:**

- Тик помечен `DEGRADED`, алерты «дельта 0 / чисто» **не** отправлены.
- После восстановления источника следующий цикл снова зелёный.

---

## 4. `asset_diff` (детект изменений)

Внесите контролируемую дельту (например, новая TXT-запись на подконтрольном
домене) и дождитесь следующего цикла:

```
asset_diff(target="target.example.com")
```

**Критерии успеха:**

- Событие `new_asset`/`dns_changed` (или ожидаемый тип) появилось
  со статусом `acknowledged=0`.
- Partial-результаты (Batch 16) **не** порождают ложных диффов
  «порт закрылся / субдомен пропал».

Подтвердите событие после разбора:
`asset_manage(action="ack", target=..., event_ids=[...])`.

---

## 5. `asset_manage(action="export")` (отчёт для аудита)

```
asset_manage(action="export", target="target.example.com",
             options='{"format": "markdown", "events_limit": 50}')
```

**Критерии успеха:**

- Markdown-отчёт содержит карточку актива, последний снапшот на каждый
  `source_tool`, журнал `events`; секреты (если попадут) — `[REDACTED]`.
- JSON-вариант (`"format": "json"`) парсится и содержит те же секции.

---

## 6. Health-срез (Batch 19, финальная сверка состояния)

```
asset_manage(action="health")
```

**Критерии успеха:**

- `assets_db.assets` > 0, `warnings` пуст (или понятны записи);
- `quotas.services.*.remaining` неотрицательны и правдоподобны;
- `jobs.stale` = 0 (зависшие джобы — сигнал разбираться, а не игнорировать);
- `assets_db.last_maintenance` / `fact_graph_db.last_maintenance` свежее
  24ч (авто-обслуживание работает; при необходимости —
  `asset_manage(action="maintain")`, который вернёт тот же срез в `health`).

---

## 7. Фиксация результата

- Все шаги PASS → в ROADMAP §2.1 «боевая верификация» считается пройденной
  после N последовательных зелёных автоматических циклов (рекомендация: 3).
- Любой FAIL → зафиксировать шаг, `tool`, `status`, `degraded_reasons` и
  строку `mcp_audit.jsonl` (`logs/mcp_audit.jsonl`) по `job_id` вызова.
