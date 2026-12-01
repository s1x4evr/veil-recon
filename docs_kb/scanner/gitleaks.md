# gitleaks 8.30.1 — подкоманды и флаги (снято с `gitleaks -h` / `gitleaks detect -h`)

Бинарник: `/opt/tools/bin/gitleaks`. `gitleaks version` → `8.30.1`.

## Подкоманды верхнего уровня

`dir` (скан каталогов/файлов) · `git` (скан git-репозитория) · `stdin` · `detect` (легаси-алиас, скрыт в списке) · `version` · `completion` · `help`

⚠️ В 8.30.x основной путь — `gitleaks dir` / `gitleaks git`; `detect` по-прежнему принимается, но
в `gitleaks -h` его нет в списке — новый код писать на `dir`/`git`.

## Глобальные флаги (одинаковы для detect/dir/git/stdin)

| Флаг | Значение |
| --- | --- |
| `-c, --config <path>` | приоритет: `--config` → env `GITLEAKS_CONFIG` → env `GITLEAKS_CONFIG_TOML` (содержимое) → `<target>/.gitleaks.toml` → дефолтный конфиг |
| `-b, --baseline-path` | baseline для игнора известных находок |
| `-i, --gitleaks-ignore-path` | путь к `.gitleaksignore` (default `.`) |
| `--enable-rule strings` | включить только правила по id |
| `--exit-code int` | код возврата при находках (default **1**) |
| `--ignore-gitleaks-allow` | игнорировать комментарии `gitleaks:allow` |
| `-l, --log-level` | `trace,debug,info,warn,error,fatal` (default `info`) |
| `--max-archive-depth int` | вложенность архивов (default **0** = архивы не вскрываются) |
| `--max-decode-depth int` | рекурсивное декодирование (default **5**) |
| `--max-target-megabytes int` | файлы больше — пропуск |
| `--redact uint[=100]` | redact секретов; процент 0..100 (default 100%) |
| `-f, --report-format` | `json`, `csv`, `junit`, `sarif`, `template` |
| `-r, --report-path` | файл отчёта (`-` = stdout) |
| `--report-template` | шаблон (имплицирует `--report-format=template`) |
| `--timeout int` | секунды (default **0** = без таймаута) |
| `-v, --verbose` | подробный вывод |
| `--no-banner` / `--no-color` | вывод |
| `--diagnostics` / `--diagnostics-dir` | `http` или `cpu,mem,trace` |

## `gitleaks detect` (легаси)

| Флаг | Значение |
| --- | --- |
| `-s, --source` | путь к источнику (default `.`) |
| `--no-git` | сканировать как обычную директорию (`--log-opts` тогда игнорируется) |
| `--log-opts` | опции `git log` |
| `--pipe` | чтение из stdin |
| `--follow-symlinks` | **сканировать файлы, на которые указывают symlink'ы** |
| `--platform` | `github` \| `gitlab` (для генерации ссылок) |

## `detect` на не-git цели: ложный негатив (проверено в образе 2026-12-01)

```text
$ gitleaks detect --source <не-git каталог с ghp_-токеном>
INF 0 commits scanned.
INF scanned ~0 bytes (0) in 175ms
INF no leaks found            # rc=0 — секрет не найден, хотя файл с секретом есть

$ gitleaks detect --source <тот же каталог> --no-git
WRN leaks found: 1

$ gitleaks dir <тот же каталог>
WRN leaks found: 1
```

⚠️ `detect` не удалён, а **скрыт** из `gitleaks -h`; его дефолтный путь — git-история. На не-git
c цели он даёт «0 commits scanned / no leaks found» с rc=0, то есть **молча ничего не находит**.

Как поступает обёртка `scanner/tools/gitleaks.py` (проверено тестом
`test_batch4_gitleaks_dir_mode_on_non_git_tree_strips_raw_secret`): цель определяется по наличию
`.git` (`git`/`dir`), при сбое git-режима — автоматический откат на `dir`; в команде всегда
`--redact`, а сырое совпадение дополнительно вырезается на парсинге, если `--redact` не применился.

## Факты / риски для ревью

- ⚠️ `--follow-symlinks` ломает контур allowlist-ов (`validate_path_within` без symlink'ов): если обёртка
  передаёт этот флаг — это дыра. Проверять отсутствие.
- ⚠️ `--redact` по умолчанию **не** включён: в JSON-отчёте поле `Secret` содержит сырые секреты →
  их нельзя логировать (правило hygiene в AGENTS.md).
- `--exit-code 1` по умолчанию: обёртка не должна трактовать exit 1 как сбой инструмента.
- `--max-archive-depth 0` по умолчанию: вложенные архивы не сканируются — ожидаемо «пусто», а не ошибка.
- Пути allowlist для gitleaks в этом проекте: `/opt/data/uploads`, `/opt/data/scanner/repos`, `/opt/scanner`.
