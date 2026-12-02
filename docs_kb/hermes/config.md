# hermes — разбор `hermes/data/config.yaml`

Файл: `hermes/data/config.yaml` (345 строк, `_config_version: 54`).
Каталог — `data/` (раскладка `Data/` vs `./data` из старого замера исправлена). Секреты живут в
`hermes/data/.env` (в репозиторий не коммитятся, шаблон — `data/.env.example`), см. `runtime.md` §5.

## 1. Модель и маршрутизация

| Ключ | Значение |
| --- | --- |
| `model.default` | `deepseek/deepseek-v4.1-flash` |
| `model.provider` | `openrouter` |
| `model.base_url` | `https://openrouter.ai/api/v1` |
| `model.api_mode` | `chat_completions` |
| `provider_routing.sort` | `price` |
| `provider_routing.order` | `baidu`, `alibaba`, `novita`, `deepinfra` |
| `provider_routing.only` | `baidu`, `alibaba`, `novita`, `deepinfra` |
| `data_collection` | **`deny`** (запрет логирования промптов провайдерами) |
| `fallback_providers` | `custom` → `ag/gemini-3-flash-agent`, `base_url: https://anymodel.org/v1`, `key_env: ANYMODEL_API_KEY` |
| `database.journal_mode` | `wal` |

## 2. Агент и guardrails

| Ключ | Значение |
| --- | --- |
| `agent.max_turns` | 100 |
| `agent.reasoning_effort` | `medium` |
| `agent.verbose` | `false` |
| `agent.personalities.helpful` | OSINT/EASM/DFIR-персона с жёсткими правилами (см. §6) |
| `tool_loop_guardrails.warn_after` | `exact_failure: 2`, `same_tool_failure: 3`, `idempotent_no_progress: 2` |
| `tool_loop_guardrails.hard_stop_after` | `exact_failure: 4`, `same_tool_failure: 5`, `idempotent_no_progress: 4` |
| `tool_loop_guardrails.hard_stop_enabled` | `true` |
| `compression` | `enabled: true`, `threshold: 0.5`, `target_ratio: 0.15`, `protect_first_n: 2`, `protect_last_n: 12`, `idle_compact_after_seconds: 300` |
| `prompt_caching` | `enabled: true`, `cache_ttl: 5m` |
| `code_execution` | `timeout: 300`, `max_tool_calls: 30` |
| `command_allowlist` | `execute_code` |
| `memory` | `memory_char_limit: 3000`, `user_char_limit: 1000`, `nudge_interval: 15`, `flush_min_turns: 6` |
| `session_reset` | `mode: idle`, `idle_minutes: 180` |
| `telemetry.shared_metrics.enabled` | `false` |
| `stt` | `enabled: true`, `language: ru` |
| `plugins.enabled` | `hermes-session-reset-policy` |

## 3. Terminal / browser

```yaml
terminal:
  backend: local          # ⚠️ тулзы ищутся в образе hermes, а не в контейнере-песочнице
  cwd: .
  timeout: 300
  home_mode: auto
  container_cpu: 1
  container_memory: 5120
  container_disk: 51200
  container_persistent: true
  docker_mount_cwd_to_workspace: false
  lifetime_seconds: 600
browser:
  inactivity_timeout: 60
```

🔴 `backend: local` + ссылки персоны на `tshark`/`tcpdump` → эти бинарники **отсутствуют** в образе
(`runtime.md` §2). Коммент в `timeout: 300` («для офлайн-разбора больших pcap (tshark/python)»)
описывает недоступную возможность.

## 4. MCP

```yaml
mcp_servers:
  scanner:
    url: http://scanner:8081/mcp
    timeout: 240
    enabled: true
```

⚠️ Таймаут клиента — **240 с**. Асинхронные задачи scanner (`naabu`, `nmap`, `subfinder`, `nuclei_audit`,
`gobuster`, `ffuf`, `testssl`) живут в очереди `api/jobs.py` (`MAX_QUEUE_SIZE=8`, retention `3600 с`),
поэтому MCP-вызов должен быть только «запуск + опрос статуса», а не ожидание результата скана.

## 5. Auxiliary-слоты (18 штук)

| Слот | Модель | timeout |
| --- | --- | --- |
| `vision` | `google/gemma-4-26b-a4b-it:free` (+fallback `openai/gpt-6-luna`) | 120 |
| `web_extract` | `google/gemini-2.5-flash-lite` | 360 |
| `compression` | `google/gemini-2.5-flash-lite` (+fallback `nvidia/nemotron-3-ultra-550b-a55b:free`) | 300 |
| `skills_hub` | `nvidia/nemotron-3.5-lightning:free` | 30 |
| `approval` | `google/gemini-2.5-flash-lite` (помечен «только платный, не free») | 30 |
| `mcp` (роутинг тулов) | `nvidia/nemotron-3.5-lightning:free` | 30 |
| `title_generation` | `nvidia/nemotron-3.5-lightning:free`, `language: ru` | 30 |
| `memory_query_rewrite` | `upstage/solar-mini4` | 20 |
| `tts_audio_tags` | `nvidia/nemotron-3.5-lightning:free` | 30 |
| `triage_specifier` | `upstage/solar-mini4` | 120 |
| `kanban_decomposer` | `nvidia/nemotron-3-ultra-550b-a55b:free` | 180 |
| `profile_describer` | `nvidia/nemotron-3.5-lightning:free` | 60 |
| `goal_judge` | `upstage/solar-mini4` | 60 |
| `curator` | `nvidia/nemotron-3-ultra-550b-a55b:free` (+fallback `upstage/solar-mini4`) | 600 |
| `monitor` | `google/gemini-2.5-flash-lite` | 60 |
| `background_review` | `google/gemini-2.5-flash-lite`, `max_input_tokens: 40000` | 120 |
| `moa_reference` | `nvidia/nemotron-3-ultra-550b-a55b:free` (+fallback `upstage/solar-mini4`) | 900 |
| `moa_aggregator` | `upstage/solar-mini4` | 900 |

## 6. Правила персоны, важные для ревью кода

Из `agent.personalities.helpful` (цитаты по смыслу):

- Внешние проверки целей — **только** через MCP `scanner`; прямой выход с хоста Hermes
  (`curl`, `dig`, `nmap` в локальном `terminal`) к целям запрещён.
- Общий каталог обмена — именованный external volume `osint-uploads`: в контейнерах Hermes и
  `scanner` он смонтирован в `/opt/data/uploads`. `exiftool` принимает пути только внутри
  `/opt/data/uploads`, `/opt/data/scanner`, `/opt/tools`; `gitleaks` — внутри `/opt/data/uploads`,
  `/opt/data/scanner/repos`, `/opt/scanner`. Символьные ссылки и `/tmp` отвергаются валидацией.
- Вызовы scanner MCP — строго последовательно, без параллельных сканов; асинхронные задачи:
  запуск → опрос `*_status`/`job_status` → следующий шаг.
- Перед активным сканированием портов / не-HTTP сервисами / повторным JARM — переключение шлюза
  на профиль без WARP (имя — из `gateway_profiles()`, в промпте не зафиксировано) через
  `gateway_switch`, проверка `warp=off` (`browser_fetch https://1.1.1.1/cdn-cgi/trace`),
  возврат на базовый WARP-профиль (активный до переключения).
- Gated-профили nmap (`os`, `aggressive`, `vuln`, `vulners`, `full-ports`, `ids-audit`)
  и мутации шлюза — через одноразовый токен `CNF-...`.
- Перед платными API (`censys_view`, `censys_search`, `virustotal`, `urlscan`) — проверка остатка
  квот через `api_limits`; не доверять единичному «чистому» ответу агрегатора.

## 7. Прочие находки

- Блок `security:` **закомментирован** → действуют дефолты: `redact_secrets: true`,
  tirith — «когда бинарник доступен» (в образе его нет).
- `platforms.telegram.enabled: true`, но `home_channel` заполнен плейсхолдерами:
  `chat_id: 'chat_id'`, `name: name`, `user_id: 'user_id'` — конфиг не боевой.
- `platform_toolsets`: `cli → [hermes-cli]`, `telegram → [hermes-telegram]`.
- Блок `fallback_model:` закомментирован; активен только `fallback_providers` (anymodel).
