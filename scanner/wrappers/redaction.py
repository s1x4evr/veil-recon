#!/usr/bin/env python3
"""Batch 8: единый helper маскирования секретов перед записью в логи и ответы.

Покрывает: CNF-токены подтверждения, Bearer/Basic и Authorization/Cookie/
Set-Cookie заголовки, key=value-пары с секретными именами (api_key, token,
password, ...), а также точные значения провайдерских ключей из окружения
(VIRUSTOTAL_API_KEY, CENSYS_API_TOKEN, ABUSEIPDB_API_KEY, OTX_API_KEY и др.).

Применяется к MCP-audit-логу (scanner_mcp/audit.py) и может переиспользоваться
в других helper'ах для ответов. Redaction идемпотентен.
"""

from __future__ import annotations

import os
import re
from typing import Any

REDACTED = "[REDACTED]"

# Точные значения этих env-переменных маскируются как строки, сколько бы
# видов секретов ни протёк в аргументы/ответы.
PROVIDER_SECRET_ENV_VARS = (
    "VIRUSTOTAL_API_KEY",
    "CENSYS_API_TOKEN",
    "CENSYS_API_SECRET",
    "ABUSEIPDB_API_KEY",
    "OTX_API_KEY",
    "URLSCAN_API_KEY",
    "ABUSE_CH_API_KEY",
    "SHODAN_API_KEY",
    "VPN_API_TOKEN",
)

# Одноразовые операторские токены подтверждения (wrappers/confirmation.py).
_CNF_TOKEN_RE = re.compile(r"CNF-[0-9A-Fa-f]{32}")

# Authorization: Bearer <jwt|token> / Basic <b64>.
_BEARER_RE = re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=\-]{8,}")
_BASIC_RE = re.compile(r"(?i)\bbasic\s+[A-Za-z0-9+/=]{8,}")

# Имена ключей с секретной семантикой (включая составные: confirm_token,
# csrftoken, api_key, x-api-key, session_id, ...).
_SECRET_KEY = (
    r"(?:[a-z0-9_-]*)?"
    r"(?:token|secret|pass(?:word|wd|phrase)?|api[-_]?key|apikey|cookie|"
    r"set-cookie|(?:proxy-)?authorization|x-api-key|access[-_]?key|"
    r"session[-_]?id|credential)"
)

# name[:=]"value" — с учётом JSON-формы ("token": "value").
_SECRET_KV_RE = re.compile(rf"(?i)\b({_SECRET_KEY})(\"?\s*[:=]\s*\"?)([^\s\",;}}]{{4,}})")

# Ключ словаря с секретной семантикой целиком (Cookie, api_key, ...): в
# структурированных записях имя и значение разнесены по строкам, поэтому
# redact_text их не связывает — redact_obj маскирует значение по имени ключа.
_SECRET_KEY_NAME_RE = re.compile(rf"(?i)^{_SECRET_KEY}$")


def provider_secret_values() -> list[str]:
    """Значения провайдерских ключей окружения, пригодные для точечной маскировки."""
    values = []
    for name in PROVIDER_SECRET_ENV_VARS:
        value = os.environ.get(name, "")
        if len(value) >= 8:
            values.append(value)
    return values


def redact_text(text: str) -> str:
    """Маскирует известные классы секретов в произвольной строке."""
    if not isinstance(text, str) or not text:
        return text

    # 1. Точные значения ключей окружения (самый надёжный сигнал).
    for secret in provider_secret_values():
        text = text.replace(secret, REDACTED)

    # 2. CNF-токены, Bearer/Basic-схемы.
    text = _CNF_TOKEN_RE.sub(REDACTED, text)
    text = _BEARER_RE.sub(lambda m: f"Bearer {REDACTED}", text)
    text = _BASIC_RE.sub(lambda m: f"Basic {REDACTED}", text)

    # 3. Любые key=value/JSON-пары с секретным именем.
    text = _SECRET_KV_RE.sub(
        lambda m: f"{m.group(1)}{m.group(2)}{REDACTED}",
        text,
    )
    return text


# Batch 20A (P0.1): маркер маскирования позиционных секретов (пароль usql).
ARG_MASK = "******"


def sanitize_args(tool: str, args):
    """Mask sensitive credentials before persisting or logging arguments.

    usql принимает пароль ПЯТЫМ позиционным аргументом (args[4]) — голый
    секрет без ключа `password=` проходит мимо redact_text() (key=value
    маскирование его не видит), поэтому маскируется до записи в audit-лог.
    """
    if tool == "usql" and isinstance(args, (list, tuple)) and len(args) > 4:
        sanitized = list(args)
        if sanitized[4]:
            sanitized[4] = ARG_MASK
        return sanitized
    return args


def redact_obj(obj) -> Any:
    """Рекурсивно применяет redact_text к строкам внутри dict/list/tuple."""
    if isinstance(obj, str):
        return redact_text(obj)
    if isinstance(obj, dict):
        redacted: dict = {}
        for k, v in obj.items():
            if isinstance(k, str) and isinstance(v, str) and _SECRET_KEY_NAME_RE.fullmatch(k):
                redacted[k] = REDACTED
            else:
                redacted[k] = redact_obj(v)
        return redacted
    if isinstance(obj, (list, tuple)):
        return [redact_obj(v) for v in obj]
    return obj
