#!/usr/bin/env python3
"""Проверка и точечное обновление версий тулзов в scanner/Dockerfile.

Источник правды — `scanner/Dockerfile`: скрипт парсит все
`ARG <TOOL>_VERSION=...`, `ARG TESTSSL_REF=...` и `--branch <ver>`
у theHarvester, спрашивает GitHub API о последних релизах и печатает
таблицу `tool | current | latest | level | release_url`.

Режимы:
  (без аргументов)          — таблица обновлений;
  --json                    — машиночитаемый JSON;
  --apply httpx,naabu       — точечная правка только указанных строк версий
                              в Dockerfile (MAJOR — только с --allow-major).

Только stdlib. GITHUB_TOKEN (env, опционально) уходит в
`Authorization: Bearer ...` и снимает лимит 60 req/h.
"""

from __future__ import annotations

import argparse
import http.client
import json
import os
import re
import sys
import urllib.error
from dataclasses import dataclass
from pathlib import Path

API_ROOT = "https://api.github.com"
API_HOST = "api.github.com"
USER_AGENT = "scanner-check-updates"
HTTP_TIMEOUT = 20

DEFAULT_DOCKERFILE = Path(__file__).resolve().parent.parent / "scanner" / "Dockerfile"


@dataclass(frozen=True)
class ToolSpec:
    """Описание одного инструмента: ключ --apply, ARG в Dockerfile, репозиторий."""

    key: str  # имя для --apply (httpx, nuclei-templates, theharvester, testssl, ...)
    repo: str
    arg: str | None = None  # имя ARG; None — special case (theHarvester --branch)
    kind: str = "release"  # release | commit (testssl без тегов) | branch (theHarvester)


TOOLS: tuple[ToolSpec, ...] = (
    ToolSpec("findomain", "Findomain/Findomain", "FINDOMAIN_VERSION"),
    ToolSpec("subfinder", "projectdiscovery/subfinder", "SUBFINDER_VERSION"),
    ToolSpec("httpx", "projectdiscovery/httpx", "HTTPX_VERSION"),
    ToolSpec("dnsx", "projectdiscovery/dnsx", "DNSX_VERSION"),
    ToolSpec("naabu", "projectdiscovery/naabu", "NAABU_VERSION"),
    ToolSpec("katana", "projectdiscovery/katana", "KATANA_VERSION"),
    ToolSpec("gobuster", "OJ/gobuster", "GOBUSTER_VERSION"),
    ToolSpec("nuclei", "projectdiscovery/nuclei", "NUCLEI_VERSION"),
    ToolSpec("nuclei-templates", "projectdiscovery/nuclei-templates", "NUCLEI_TEMPLATES_VERSION"),
    ToolSpec("usql", "xo/usql", "USQL_VERSION"),
    ToolSpec("jarm", "hdm/jarm-go", "JARM_GO_VERSION"),
    ToolSpec("ffuf", "ffuf/ffuf", "FFUF_VERSION"),
    ToolSpec("gitleaks", "gitleaks/gitleaks", "GITLEAKS_VERSION"),
    ToolSpec("theharvester", "laramies/theHarvester", None, kind="branch"),
    # SC-18: у testssl.sh нет тегов — актуален HEAD ветки 3.3dev (полный SHA).
    ToolSpec("testssl", "drwetter/testssl.sh", "TESTSSL_REF", kind="commit"),
)

TESTSSL_BRANCH = "3.3dev"


def parse_dockerfile(text: str) -> dict[str, str]:
    """Извлекает текущие значения версий: ARG-и + theHarvester --branch.

    Возвращает {'FINDOMAIN_VERSION': '10.0.1', ..., 'theHarvester': '4.11.1'}.
    """
    values = dict(re.findall(r"(?m)^ARG\s+([A-Z0-9_]+)\s*=\s*(\S+)\s*$", text))
    # theHarvester: единственный числовой `--branch <ver>` (nuclei-templates
    # использует `--branch "${NUCLEI_TEMPLATES_VERSION}"` — не совпадёт).
    m = re.search(r"(?m)^\s*--branch\s+([0-9][0-9A-Za-z.\-]*)\s*\\?\s*$", text)
    if m:
        values["theHarvester"] = m.group(1)
    return values


def gh_get(path: str, token: str | None) -> dict:
    """GET по пути на api.github.com. Хост — захардкоженная константа,
    пользовательский ввод в схему/хост попасть не может (нет SSRF/file:)."""
    headers = {"User-Agent": USER_AGENT, "Accept": "application/vnd.github+json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if not path.startswith("/"):
        raise ValueError(f"bad GitHub API path: {path!r}")
    conn = http.client.HTTPSConnection(API_HOST, timeout=HTTP_TIMEOUT)
    try:
        conn.request("GET", path, headers=headers)
        resp = conn.getresponse()
        body = resp.read().decode("utf-8")
        if resp.status != 200:
            raise urllib.error.HTTPError(API_HOST, resp.status, resp.reason, {}, None)  # type: ignore[arg-type]
        try:
            payload = json.loads(body)
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise ValueError(f"malformed JSON from GitHub API: {exc}") from exc
        if not isinstance(payload, dict):
            raise TypeError(f"unexpected GitHub API response: {type(payload).__name__}")
        return payload
    finally:
        conn.close()


def fetch_latest(spec: ToolSpec, token: str | None) -> dict:
    """Возвращает {'latest': str, 'release_url': str} или бросает исключение."""
    if spec.kind == "commit":
        data = gh_get(f"/repos/{spec.repo}/commits/{TESTSSL_BRANCH}", token)
        return {"latest": data["sha"], "release_url": data.get("html_url", "")}
    data = gh_get(f"/repos/{spec.repo}/releases/latest", token)
    return {"latest": data["tag_name"], "release_url": data.get("html_url", "")}


def parse_version(value: str) -> tuple[int, ...] | None:
    parts = re.findall(r"\d+", value.lstrip("vV"))
    if not parts:
        return None
    return tuple(int(p) for p in parts)


def classify(current: str, latest: str, kind: str) -> str:
    """ok / patch / minor / MAJOR / commit / unknown."""
    if kind == "commit":
        return "ok" if current == latest else "commit"
    cur, lat = parse_version(current), parse_version(latest)
    if cur is None or lat is None:
        return "unknown"
    width = max(len(cur), len(lat))
    cur += (0,) * (width - len(cur))
    lat += (0,) * (width - len(lat))
    if cur == lat:
        return "ok"
    if cur[0] != lat[0]:
        return "MAJOR"
    if cur[1] != lat[1]:
        return "minor"
    return "patch"


def format_latest(old_value: str, latest_tag: str) -> str:
    """Сохраняет стиль префикса `v` из Dockerfile (v1.12.0 -> с v, 2.3.0 -> без v)."""
    bare = re.sub(r"^[vV]", "", latest_tag)
    return f"v{bare}" if old_value[:1] in ("v", "V") else bare


def check_all(token: str | None) -> list[dict]:
    dockerfile = DEFAULT_DOCKERFILE
    if not dockerfile.is_file():
        print(f"error: Dockerfile not found: {dockerfile}", file=sys.stderr)
        sys.exit(2)
    current_map = parse_dockerfile(dockerfile.read_text(encoding="utf-8"))

    results: list[dict] = []
    for spec in TOOLS:
        current = current_map.get(spec.arg or "theHarvester")
        row: dict = {
            "tool": spec.key,
            "arg": spec.arg,
            "repo": spec.repo,
            "current": current,
            "latest": None,
            "level": "error",
            "release_url": None,
            "error": None,
        }
        if current is None:
            row["error"] = "version not found in Dockerfile"
            results.append(row)
            continue
        try:
            info = fetch_latest(spec, token)
        except (urllib.error.URLError, urllib.error.HTTPError, OSError, KeyError, ValueError, TypeError) as exc:
            row["error"] = str(exc)
            results.append(row)
            continue
        row["latest"] = info["latest"]
        row["release_url"] = info["release_url"]
        row["level"] = classify(current, info["latest"], spec.kind)
        results.append(row)
    return results


def _colorize(level: str, use_color: bool) -> str:
    if not use_color:
        return level
    if level == "MAJOR":
        return f"\033[1;31m{level}\033[0m"
    if level == "error":
        return "\033[1;33merror\033[0m"
    if level == "commit":
        return f"\033[36m{level}\033[0m"
    return level


def print_table(rows: list[dict]) -> None:
    use_color = sys.stdout.isatty()
    header = ("tool", "current", "latest", "level", "release_url")
    keys = ("tool", "current", "latest", "level", "release_url")
    widths = [max(len(header[i]), *(len(str(r[k])) for r in rows)) for i, k in enumerate(keys)]

    def fmt(cells: list[str]) -> str:
        return "  ".join(c.ljust(w) for c, w in zip(cells, widths, strict=True))

    print(fmt(list(header)))
    print(fmt(["-" * w for w in widths]))
    for row in rows:
        cells = [row["tool"], str(row["current"] or "-"), str(row["latest"] or "-"),
                 _colorize(row["level"], use_color), str(row["release_url"] or "-")]
        line = fmt(cells)
        if row["error"]:
            line += f"   !! {row['error']}"
        print(line)


def apply_updates(requested: list[str], allow_major: bool, token: str | None,
                  dockerfile_path: Path = DEFAULT_DOCKERFILE) -> int:
    """Точечная правка строк версий в Dockerfile. Возвращает exit code."""
    known = {t.key: t for t in TOOLS}
    aliases = {"nuclei_templates": "nuclei-templates", "the_harvester": "theharvester",
               "theharvester.sh": "theharvester", "jarm_go": "jarm"}
    keys: list[str] = []
    for raw in requested:
        key = aliases.get(raw.strip().lower(), raw.strip().lower())
        if key not in known:
            print(f"error: unknown tool '{raw}' (known: {', '.join(sorted(known))})",
                  file=sys.stderr)
            return 2
        keys.append(key)

    if not dockerfile_path.is_file():
        print(f"error: Dockerfile not found: {dockerfile_path}", file=sys.stderr)
        return 2
    dockerfile = dockerfile_path
    text = dockerfile.read_text(encoding="utf-8")
    current_map = parse_dockerfile(text)
    changed = 0

    for key in keys:
        spec = known[key]
        arg = spec.arg or "theHarvester"
        current = current_map.get(arg)
        if current is None:
            print(f"warn: {key}: версия не найдена в Dockerfile — пропуск")
            continue
        try:
            info = fetch_latest(spec, token)
        except (urllib.error.URLError, urllib.error.HTTPError, OSError, KeyError, ValueError, TypeError) as exc:
            print(f"error: {key}: GitHub API: {exc} — пропуск")
            continue
        level = classify(current, info["latest"], spec.kind)
        if level == "ok":
            print(f"{key}: уже актуален ({current}) — без изменений")
            continue
        if level == "MAJOR" and not allow_major:
            print(f"warn: {key}: {current} -> {info['latest']} — MAJOR, пропуск "
                  f"(повторите с --allow-major)")
            continue

        new_value = format_latest(current, info["latest"]) if spec.kind != "commit" else info["latest"]
        if spec.arg is None:  # theHarvester: строка `--branch <ver>`
            pattern = rf"(?m)(--branch\s+){re.escape(current)}(\s*\\?\s*$)"
            replacement = rf"\g<1>{new_value}\g<2>"
        else:
            pattern = rf"(?m)^(ARG\s+{re.escape(spec.arg)}=){re.escape(current)}(\s*)$"
            replacement = rf"\g<1>{new_value}\g<2>"
        text, n = re.subn(pattern, replacement, text, count=1)
        if n != 1:
            print(f"error: {key}: не удалось найти строку версии в Dockerfile — пропуск")
            continue
        print(f"{key}: {current} -> {new_value} ({level})")
        changed += 1

    if changed:
        dockerfile.write_text(text, encoding="utf-8")
        print(f"обновлено: {changed}; файл записан: {dockerfile}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(__doc__ or "").splitlines()[0] if __doc__ else "check scanner tool updates"
    )
    parser.add_argument("--json", action="store_true", help="машиночитаемый JSON-вывод")
    parser.add_argument("--apply", metavar="TOOLS",
                        help="обновить только указанные тулзы (через запятую, например httpx,naabu)")
    parser.add_argument("--allow-major", action="store_true",
                        help="разрешить MAJOR-обновления в режиме --apply")
    parser.add_argument("--dockerfile", type=Path, default=DEFAULT_DOCKERFILE,
                        help=f"путь к Dockerfile (по умолчанию: {DEFAULT_DOCKERFILE})")
    args = parser.parse_args(argv)

    token = os.environ.get("GITHUB_TOKEN") or None

    if args.apply:
        requested = [t for t in args.apply.split(",") if t.strip()]
        if not requested:
            parser.error("--apply требует список тулзов через запятую")
        return apply_updates(requested, args.allow_major, token, args.dockerfile)

    rows = check_all(token)
    if args.json:
        json.dump(rows, sys.stdout, indent=2, ensure_ascii=False)
        sys.stdout.write("\n")
    else:
        print_table(rows)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
