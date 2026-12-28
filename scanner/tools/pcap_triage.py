#!/usr/bin/env python3
"""Batch 13A: offline triage of .pcap/.pcapng/.cap captures via tshark.

Read-only: tshark runs against a caller-supplied capture file that must live
inside /opt/data/uploads (no symlinks, no /tmp, strict extension, 50 MB cap).
No capture interfaces are touched — dumpcap is never invoked with elevated
privileges. All credential-looking header values are redacted before they
reach the response or the audit log.
"""

from __future__ import annotations

import contextlib
import ipaddress
import os
import re
from subprocess import run
import shutil
import time

from wrappers.archive import SUPPORTED_ARCHIVE_SUFFIXES, is_supported_archive, safe_unpack_context
from wrappers.redaction import REDACTED, redact_obj, redact_text
from wrappers.validation import ValidationError, validate_path_within

DEFAULT_TIMEOUT = 60
ALLOWED_CAPTURE_DIR = "/opt/data/uploads"
ALLOWED_EXTENSIONS = {".pcap", ".pcapng", ".cap"}
MAX_CAPTURE_BYTES = 50 * 1024 * 1024  # 50 MB

MAX_CONVERSATIONS = 20
MAX_DNS_NAMES = 100
MAX_HTTP_REQUESTS = 50
MAX_TLS_SNI = 100
MAX_EXTERNAL_IPS = 500
MAX_PROTOCOLS = 100

TSHARK_BINARY = os.environ.get("TSHARK_BIN", "tshark")


def validate(args: list) -> list:
    """Usage: pcap_triage <capture_path>"""
    if not isinstance(args, list) or len(args) != 1:
        raise ValidationError("Usage: pcap_triage <capture_path>")

    raw_path = str(args[0]).strip()
    if not raw_path:
        raise ValidationError("Capture path cannot be empty")

    # Строгий путь: только /opt/data/uploads, без симлинков и выхода за каталог.
    resolved = validate_path_within(raw_path, [ALLOWED_CAPTURE_DIR])

    ext = os.path.splitext(resolved)[1].lower()
    # PR-11: архивы (.zip/.tar/.tar.gz/.tgz) тоже разрешены — pcap-файлы
    # ищутся внутри безопасной распаковки (safe_unpack_context) в execute().
    if ext not in ALLOWED_EXTENSIONS and not is_supported_archive(resolved):
        raise ValidationError(
            f"Capture file must have one of these extensions: {sorted(ALLOWED_EXTENSIONS)} "
            f"or be an archive {sorted(SUPPORTED_ARCHIVE_SUFFIXES)}"
        )

    if not os.path.isfile(resolved):
        raise ValidationError(f"Capture file not found: {resolved}")

    try:
        size = os.path.getsize(resolved)
    except OSError as exc:
        raise ValidationError(f"Cannot stat capture file: {exc}") from exc
    if size > MAX_CAPTURE_BYTES:
        raise ValidationError(f"Capture file exceeds the {MAX_CAPTURE_BYTES // (1024 * 1024)} MB limit ({size} bytes)")

    return [resolved]


def _remaining_budget(deadline: float, stage: str) -> int:
    """Batch 20B (P2.4): остаток единого дедлайна пайплайна для следующего этапа.

    Раньше каждый из последовательных вызовов _run_tshark получал полный
    effective_timeout (до 7×60s суммарно). Теперь этапы делят один бюджет;
    если время вышло — явная ошибка таймаута вместо запуска следующего этапа.
    """
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        # TimeoutError, а не ValidationError: исчерпание бюджета — это таймаут,
        # а не ошибка входных данных (иначе executor замапит его в 400/validation_error).
        raise TimeoutError(f"pcap_triage: total timeout budget exhausted before stage '{stage}'")
    return max(1, int(remaining))


def _run_tshark(binary: str, capture_path: str, timeout: int, args: list[str], stage: str = "") -> str:
    """Запуск tshark только на чтение файла (-r); сеть не трогается.

    При rc != 0 сообщение об ошибке содержит имя этапа (stage), rc и фрагмент
    stderr — ValidationError пробрасывается(executor) во внешний status: error.
    """
    command = [binary, "-n", "-r", capture_path, *args]
    result = run(
        command,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    if result.returncode != 0:
        stderr = (result.stderr or "").strip()
        stage_label = f"stage '{stage}' " if stage else ""
        raise ValidationError(f"tshark {stage_label}failed (rc={result.returncode}): {stderr[:300]}".replace("  ", " "))
    return result.stdout or ""


def _public_ip(value: str) -> bool:
    """Только публичные IPv4/IPv6 без RFC1918/loopback/link-local/CGNAT."""
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        return False
    return (
        addr.is_global
        and not addr.is_private
        and not addr.is_loopback
        and not addr.is_link_local
        and not addr.is_multicast
        and not addr.is_reserved
        and not addr.is_unspecified
    )


def parse_packet_count(out: str) -> int:
    for line in out.splitlines():
        if "bytes on wire" in line:
            parts = line.strip().split()
            for idx, part in enumerate(parts):
                if part == "packets" and idx > 0:
                    digits = "".join(ch for ch in parts[idx - 1] if ch.isdigit())
                    if digits:
                        return int(digits)
            # Формат «N packets captured on wire...»
            digits = "".join(ch for ch in parts[0] if ch.isdigit())
            if digits:
                return int(digits)
    return 0


_IPV4_TOKEN_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")


def _looks_like_ip(token: str) -> bool:
    """IP-подобный токен в строке conversations-таблицы (IPv4 или IPv6)."""
    token = token.strip("[]")
    if _IPV4_TOKEN_RE.match(token):
        return True
    # IPv6: только hex-группы с двоеточиями (не «порт», не счётчик).
    return ":" in token and re.fullmatch(r"[0-9a-fA-F:]+", token) is not None and token.count(":") >= 2


# io,phs TShark 4.2.2: "<отступы><protocol> frames:<N> bytes:<N>".
PHS_LINE_RE = re.compile(r"^\s*(\S+)\s+frames:(\d+)\s+bytes:(\d+)\s*$")


def parse_phs(out: str) -> tuple[int, list[dict]]:
    """Разбор `tshark -q -z io,phs`: packet_count и карта протоколов.

    packet_count = сумма frames по строкам верхнего уровня (без ведущих
    пробелов) — обычно единственный корневой "Frame". protocols — все
    вложенные уровни: [{"protocol", "frames", "bytes"}, ...].
    """
    packet_count = 0
    protocols: list[dict] = []
    for raw in out.splitlines():
        m = PHS_LINE_RE.match(raw)
        if not m:
            continue
        name, frames, nbytes = m.group(1), int(m.group(2)), int(m.group(3))
        protocols.append({"protocol": name, "frames": frames, "bytes": nbytes})
        if not raw[:1].isspace():  # верхний уровень — считаем пакеты
            packet_count += frames
    return packet_count, protocols[:MAX_PROTOCOLS]


def count_frames(out: str) -> int:
    """Фоллбэк: подсчёт строк `tshark -T fields -e frame.number`."""
    return len([line for line in out.splitlines() if line.strip()])


_SIZE_UNITS = {"bytes": 1, "kb": 1000, "mb": 1000**2, "gb": 1000**3}
_NUM_RE = re.compile(r"\d+(?:\.\d+)?")


def _size_to_bytes(value: float, unit: str) -> int:
    """SI-кратность, как в выводе tshark: 1 kB = 1000 bytes."""
    return int(value * _SIZE_UNITS.get(unit.lower(), 1))


def parse_conversations(out: str) -> list[dict]:
    """Разбор `tshark -q -z conv,ip` (TShark 4.2.2).

    Строка содержит ТРИ пары столбцов: A->B ("<-"), B->A ("->"), Total;
    каждая пара — "<frames> <size> <unit>", например:
      «10.0.0.2 <-> 93.184.216.34  0 0 bytes  1 162 bytes  1 162 bytes  ...»
    Берём ТРЕТЬЮ пару (Total), единицы bytes/kB/MB/GB конвертируются в байты.
    Legacy-формат «ip <-> ip <frames> <bytes> <rate>» тоже поддержан
    (сумма групп). Устойчив к однонаправленным потокам (0 0 bytes в первом
    направлении) и к заголовкам/summary-строкам.
    """
    conversations: list[dict] = []
    seen: set[frozenset] = set()
    for line in out.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("=") or "Filter" in stripped:
            continue
        tokens = [t for t in re.split(r"[\t ]+", stripped) if t]
        ips = [t.strip("[]") for t in tokens if _looks_like_ip(t)]
        if len(ips) < 2 or ips[0] == ips[1]:
            continue
        key = frozenset((ips[0], ips[1]))
        if key in seen:
            continue
        seen.add(key)

        # От последнего IP-токена: повторяющиеся триплеты "<count> <size> <unit>".
        last_ip_idx = max(i for i, t in enumerate(tokens) if _looks_like_ip(t))
        idx = last_ip_idx + 1
        # Группы: (packets, bytes, has_unit). Total = третья группа, но только
        # если у первых трёх реально есть юнит (conv,ip 4.2.2); иначе хвост
        # вида "duration rate" legacy-вывода мог бы стать ложной "Total".
        groups: list[tuple[int, int, bool]] = []
        while idx + 1 < len(tokens):
            count_t, size_t = tokens[idx], tokens[idx + 1]
            if not (_NUM_RE.fullmatch(count_t) and _NUM_RE.fullmatch(size_t)):
                break
            unit_t = tokens[idx + 2].lower() if idx + 2 < len(tokens) else ""
            if unit_t in _SIZE_UNITS:
                groups.append((int(float(count_t)), _size_to_bytes(float(size_t), unit_t), True))
                idx += 3
            else:
                groups.append((int(float(count_t)), _size_to_bytes(float(size_t), "bytes"), False))
                idx += 2
        if len(groups) >= 3 and all(g[2] for g in groups[:3]):
            packets, total_bytes = groups[2][0], groups[2][1]  # Total
        elif groups:
            packets = sum(g[0] for g in groups)
            total_bytes = sum(g[1] for g in groups)
        else:
            packets, total_bytes = 0, 0
        conversations.append(
            {
                "addr_a": ips[0],
                "addr_b": ips[1],
                "packets": packets,
                "bytes": total_bytes,
            }
        )
    return conversations[:MAX_CONVERSATIONS]


def parse_dns_queries(out: str) -> list[str]:
    names: list[str] = []
    seen: set[str] = set()
    for line in out.splitlines():
        name = line.strip().lower().rstrip(".")
        if name and name not in seen:
            seen.add(name)
            names.append(name)
    return names[:MAX_DNS_NAMES]


def _first_value(value: str) -> str:
    """Первое значение мультизначного поля tshark (';' — разделитель значений)."""
    for part in (value or "").split(";"):
        if part.strip():
            return part.strip()
    return ""


def _split_values(value: str) -> list[str]:
    """Мультизначные поля tshark (-E occurrence не используем) разбираем в Python."""
    return [v.strip() for v in (value or "").split(";") if v.strip()]


def parse_http_requests(out: str) -> list[dict]:
    """HTTP-запросы: колонки host | method | uri | user_agent (separator=|).

    Порядок колонок обязан совпадать с -e флагами вызова tshark в execute();
    значения мультизначных полей (http.*) разбираются по ';' здесь.
    """
    requests: list[dict] = []
    seen: set[tuple[str, str, str, str]] = set()
    for line in out.splitlines():
        parts = [p.strip() for p in line.split("|")]
        if len(parts) < 3:
            continue
        host = _first_value(parts[0])
        method = _first_value(parts[1])
        uri = _first_value(parts[2])
        user_agent = _first_value(parts[3]) if len(parts) > 3 else ""
        if not (host or uri):
            continue
        key = (host, method, uri, user_agent)
        if key in seen:
            continue
        seen.add(key)
        requests.append(
            {"host": host, "method": method, "uri": redact_text(uri), "user_agent": redact_text(user_agent)}
        )
    return requests[:MAX_HTTP_REQUESTS]


def parse_tls_sni(out: str) -> list[str]:
    snis: list[str] = []
    seen: set[str] = set()
    for line in out.splitlines():
        sni = line.strip().lower()
        if sni and sni not in seen:
            seen.add(sni)
            snis.append(sni)
    return snis[:MAX_TLS_SNI]


def collect_ips(*outputs: str) -> list[str]:
    """Уникальные публичные IPv4/IPv6 из любых потоков tshark."""
    ips: list[str] = []
    seen: set[str] = set()
    for out in outputs:
        for token in out.replace(",", " ").replace("\t", " ").split():
            candidate = token.strip().strip("[]")
            if ":" not in candidate and "." not in candidate:
                continue
            if candidate in seen:
                continue
            if _public_ip(candidate):
                seen.add(candidate)
                ips.append(candidate)
    return ips[:MAX_EXTERNAL_IPS]


def parse_cleartext_records(out: str) -> list[dict]:
    """Разбор cleartext-выгрузки: колонки ftp.command | ftp.arg | http.line | method | uri.

    Мультизначные поля (http.request.line) tshark склеивает через ';'.
    """
    records: list[dict] = []
    for line in out.splitlines():
        if not line.strip():
            continue
        parts = [p.strip() for p in line.split("|")]
        rec = {
            "ftp_command": parts[0] if len(parts) > 0 else "",
            "ftp_argument": parts[1] if len(parts) > 1 else "",
            "http_lines": _split_values(parts[2]) if len(parts) > 2 else [],
            "method": parts[3] if len(parts) > 3 else "",
            "uri": parts[4] if len(parts) > 4 else "",
        }
        if any(str(v).strip() for v in rec.values()):
            records.append(rec)
    return records


def detect_cleartext_indicators(records: list[dict]) -> dict:
    """Детекция открытого трафика по разобранным записям (значения не возвращаются)."""
    basic_auth = False
    ftp_credentials = False
    sensitive_post = False

    for rec in records:
        for line in rec["http_lines"]:
            low = line.lower()
            if "authorization: basic" in low:
                basic_auth = True
            if ("text/html" in low or "content-type" in low) and (
                "password" in low or "passwd" in low or "token" in low
            ):
                sensitive_post = True
        if rec["ftp_command"].upper() in {"USER", "PASS"}:
            ftp_credentials = True

    return {
        "http_basic_auth": basic_auth,
        "ftp_credentials": ftp_credentials,
        "sensitive_post_fields": sensitive_post,
    }


def build_cleartext_samples(records: list[dict], limit: int = 10) -> list[str]:
    """Примеры cleartext-строк: значения FTP USER/PASS заменяются на REDACTED
    до redact_text (голый пароль без имени поля redact_text не маскирует)."""
    samples: list[str] = []
    for rec in records[:limit]:
        chunks: list[str] = []
        if rec["method"] or rec["uri"]:
            chunks.append(f"{rec['method']} {rec['uri']}".strip())
        chunks.extend(rec["http_lines"])
        if rec["ftp_command"]:
            arg = rec["ftp_argument"]
            if rec["ftp_command"].upper() in {"USER", "PASS"}:
                arg = REDACTED
            chunks.append(f"{rec['ftp_command']} {arg}".strip())
        samples.extend(redact_text(chunk)[:200] for chunk in chunks if chunk)
    return samples[:limit]


def execute(args: list, timeout: int = DEFAULT_TIMEOUT) -> dict:
    capture_path = args[0] if args and isinstance(args[0], str) and args[0] else validate(list(args))[0]

    # PR-11: если вход — поддерживаемый архив, безопасно распаковываем его во
    # временный каталог (ExitStack гарантирует удаление в любом случае) и
    # берём первый (sorted) pcap-файл с допустимым расширением.
    with contextlib.ExitStack() as stack:
        if is_supported_archive(capture_path):
            unpacked_dir = stack.enter_context(safe_unpack_context(capture_path))
            candidates = sorted(
                p for p in unpacked_dir.rglob("*") if p.is_file() and p.suffix.lower() in ALLOWED_EXTENSIONS
            )
            if not candidates:
                raise ValidationError(
                    f"No capture files with extensions {sorted(ALLOWED_EXTENSIONS)} found inside the archive"
                )
            capture_path = str(candidates[0])

        binary = shutil.which(TSHARK_BINARY) or "/usr/bin/tshark"
        if not os.path.exists(binary):
            raise ValidationError("tshark binary is unavailable in this environment")

        effective_timeout = max(1, min(int(timeout), 120))
        # Batch 20B (P2.4): единый дедлайн на весь пайплайн — все этапы делят
        # один бюджет, а не получают полный effective_timeout каждый.
        deadline = time.monotonic() + effective_timeout

        # TShark 4.2.2: -E occurrence не поддерживается — мультизначные поля
        # разбираются в Python (_split_values/_first_value по ';' во всех вызовах).
        # io,stat,0 на 1-пакетном файле печатает пустую таблицу (Duration: 0.000),
        # поэтому packet_count берём из io,phs (сумма frames верхнего уровня),
        # с фоллбэком на подсчёт frame.number.
        phs_out = _run_tshark(
            binary,
            capture_path,
            _remaining_budget(deadline, "packet_count"),
            ["-q", "-z", "io,phs"],
            stage="packet_count",
        )
        packet_count, protocols = parse_phs(phs_out)
        if packet_count <= 0:
            frame_out = _run_tshark(
                binary,
                capture_path,
                _remaining_budget(deadline, "frame_count"),
                ["-T", "fields", "-E", "header=n", "-e", "frame.number"],
                stage="frame_count",
            )
            packet_count = count_frames(frame_out)

        conv_out = _run_tshark(
            binary,
            capture_path,
            _remaining_budget(deadline, "conversations"),
            ["-q", "-z", "conv,ip"],
            stage="conversations",
        )
        conversations = parse_conversations(conv_out)

        dns_out = _run_tshark(
            binary,
            capture_path,
            _remaining_budget(deadline, "dns_queries"),
            ["-Y", "dns.flags.response == 0", "-T", "fields", "-E", "header=n", "-e", "dns.qry.name"],
            stage="dns_queries",
        )
        dns_queries = parse_dns_queries(dns_out)

        http_out = _run_tshark(
            binary,
            capture_path,
            _remaining_budget(deadline, "http_requests"),
            [
                "-Y",
                "http.request",
                "-T",
                "fields",
                "-E",
                "header=n",
                "-E",
                "separator=|",
                "-e",
                "http.host",
                "-e",
                "http.request.method",
                "-e",
                "http.request.uri",
                "-e",
                "http.user_agent",
            ],
            stage="http_requests",
        )
        http_requests = parse_http_requests(http_out)

        sni_out = _run_tshark(
            binary,
            capture_path,
            _remaining_budget(deadline, "tls_sni"),
            [
                "-Y",
                "tls.handshake.type == 1",
                "-T",
                "fields",
                "-E",
                "header=n",
                "-e",
                "tls.handshake.extensions_server_name",
            ],
            stage="tls_sni",
        )
        tls_sni = parse_tls_sni(sni_out)

        ip_out = _run_tshark(
            binary,
            capture_path,
            _remaining_budget(deadline, "external_ips"),
            ["-T", "fields", "-E", "header=n", "-e", "ip.src", "-e", "ip.dst", "-e", "ipv6.src", "-e", "ipv6.dst"],
            stage="external_ips",
        )
        external_ips = collect_ips(ip_out, dns_out)

        # Cleartext-индикаторы: только счётчики + маскированные примеры; сырые
        # значения паролей/токенов в ответ и аудит не попадают (wrappers/redaction.py).
        cleartext_out = _run_tshark(
            binary,
            capture_path,
            _remaining_budget(deadline, "cleartext"),
            [
                "-Y",
                # TShark 4.2.2: только валидные поля/фильтры; строковые литералы
                # обязательно в кавычках (несуществующие поля удалены в Batch 13A.2).
                'ftp.request.command == "USER" || ftp.request.command == "PASS" '
                '|| http.authorization || http.request.method == "POST"',
                "-T",
                "fields",
                "-E",
                "header=n",
                "-E",
                "separator=|",
                "-e",
                "ftp.request.command",
                "-e",
                "ftp.request.arg",
                "-e",
                "http.request.line",
                "-e",
                "http.request.method",
                "-e",
                "http.request.uri",
            ],
            stage="cleartext",
        )
        cleartext_records = parse_cleartext_records(cleartext_out)
        indicators = detect_cleartext_indicators(cleartext_records)
        cleartext_samples = build_cleartext_samples(cleartext_records)

        result = {
            "status": "success",
            "capture": capture_path,
            "packet_count": packet_count,
            # [{"protocol": ..., "frames": int, "bytes": int}, ...] из io,phs (TShark 4.2.2).
            "protocols": protocols,
            "top_conversations": conversations,
            "dns_queries": dns_queries,
            "http_requests": http_requests,
            "tls_sni": tls_sni,
            "external_ips": external_ips,
            "cleartext_indicators": indicators,
            "cleartext_samples_redacted": cleartext_samples,
        }

        # Финальная страховка: redact_text по ВСЕМУ результату (http_requests,
        # cleartext_indicators/samples, uri/query-параметры) — сырой base64 или
        # пароль не должны попасть ни в одно поле ответа.
        return redact_obj(result)
