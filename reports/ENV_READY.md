# ENV READY — Этап 0 (среда разработки/отладки)

Хост: WSL2 (kernel `6.18.58.1-microsoft-standard-WSL2`) · cwd: `~/scanner/work` · git HEAD до коммита: `89d4bc5`

Эталон `~/scanner/2026_11_30` — только чтение (`dr-xr-xr-x`); записей/изменений в нём не выполнялось.
Рабочее дерево: `~/scanner/work/2026_11_30/…` (git-копия эталона, 185 файлов).

## 1. Системные инструменты

| Инструмент | Версия | Статус | Примечание |
|---|---|---|---|
| docker | 29.10.1 (build c48360f) | ✅ | демон отвечает (`docker info` ok) |
| docker compose | v5.8.1 (plugin) | ✅ | |
| git | 2.53.0 | ✅ | |
| python3 (host) | 3.14.4 | ✅ | pip 25.1.1, pipx, pytest 9.0.2 |
| python (в контейнере `scanner`) | 3.12 (ubuntu:24.04) | ✅ | учтено в `scanner/ruff.toml` → `target-version = "py312"` |
| ruff | 0.17.6 | ✅ | `~/.local/bin/ruff` (pipx) |
| pyright | 1.1.414 | ✅ | симлинк `~/.local/bin/pyright` → `~/.pi-lens/tools/node_modules/.bin/pyright` (второй экземпляр не ставился) |
| shellcheck | 0.11.0 | ✅ | |
| hadolint | 2.15.1 | ✅ | |
| yamllint | 1.37.1 | ✅ | установлен: `sudo apt-get install -y yamllint` |
| jq | 1.8.1 | ✅ | |
| rg (ripgrep) | 16.0.0 | ✅ | |
| node / npm | v26.13.1 / 11.20.0 | ✅ | |
| uv | — | ➖ не требуется (pip/pipx есть) |

`~/.local/bin` уже в `PATH` (`~/.bashrc:125`, `~/.profile:30`) — симлинк pyright подхватывается без правок.

## 2. Pi: пакеты и MCP

Pi `@earendil-works/pi-coding-agent@1.7.0`, пакеты (`~/.pi/agent/settings.json` → `~/.pi/agent/npm`):

| Пакет | Версия | Статус |
|---|---|---|
| pi-lens | 4.5.3 | ✅ |
| pi-mcp-adapter | 7.0.1 | ✅ |
| pi-interactive-shell | 0.18.0 | ✅ |
| pi-powerline-footer | 0.22.0 | ✅ |
| @maolon/pi-simple-compact | 0.2.1 | ✅ |
| pi-web-access | 0.48.0 | ✅ установлен (`pi install npm:pi-web-access`); tools появятся в новой сессии |
| pi-lsp-extension | — | ➖ не ставится намеренно: LSP уже даёт `pi-lens` |

MCP `context7`: подключён, 3 инструмента (`resolve-library-id`, `query-docs`, `read_context7_mcp`).

pi-web-access: zero-config (Exa без ключа), цепочка fallback; отдельно поддерживает **self-hosted SearXNG endpoint** — на Этапе 2 можно направить поиск на локальный `searxng/`.

pi-lens проверен на коде: `effective_config` для `scanner/api/server.py` → LSP `python` + `python-jedi`, раннеры `pyright`, `ruff-lint`, `tree-sitter`, `opengrep`, `typos`.
`lens_diagnostics source=lsp` → 1 warning (`ast-grep: unchecked-numeric-parse-python`, `scanner/api/server.py:20`).

## 3. Добавленные конфиги линтеров

| Файл | Назначение |
|---|---|
| `.yamllint` (корень репо) | `extends: default`, `line-length: 160` (warning, `allow-non-breakable-words`), `comments-indentation`/`document-start` отключены, `indentation: consistent`, `truthy.check-keys: false` |
| `2026_11_30/scanner/ruff.toml` | `target-version = "py312"`, `line-length = 120`, `[lint] select = ["E4","E7","E9","F","B","PLW1510"]`, `ignore = []`, per-file-ignores: `tests/* = ["B017"]` |

`PLW1510` **не** заглушён — 10 мест остаются видимыми (разбор на Этапе 3B). Исходный код `scanner/` не тронут, автофиксы (`--fix`) не запускались.

## 4. Замер базовой линии (до правок кода)

| Линтер | До конфига | После конфига | Состав |
|---|---|---|---|
| ruff (`scanner/`) | 195 | **13** | 10× `PLW1510` (ожидаем, Этап 3B), 3× `B904` |
| yamllint (все YAML) | — | **17** | 7× `new-line-at-end-of-file` (error), 9× `line-length` в `hermes/Data/config.yaml`, 1× `missing starting space in comment` |
| shellcheck (все `*.sh`) | — | **7** | SC2034 ×3, SC1090, SC2016, SC2129 |
| hadolint (все `Dockerfile*`) | — | **12** | DL3008 ×4, DL3025 ×2, DL3003 ×2, DL3066, DL3015, DL3013, DL3007, DL3002 |

## 5. Итог

Все требуемые инструменты доступны и проверены на реальных файлах проекта. Конфиги линтеров заведены, базовая линия зафиксирована. Готово к Этапу 1.
