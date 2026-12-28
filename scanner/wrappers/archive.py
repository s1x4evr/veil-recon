#!/usr/bin/env python3
"""PR-11: Safe Archive Unpacker for osint-uploads.

Extracts only the supported archive formats (`.zip`, `.tar`, `.tar.gz`,
`.tgz`) into a caller-supplied destination directory while enforcing a
strict security policy *before* anything reaches the disk:

- absolute member paths, `..` path components and NUL bytes are rejected;
- every target path must resolve inside the destination directory
  (zip-slip / tar-slip guard via `os.path.commonpath`);
- symlinks, hardlinks, FIFO and device nodes are rejected (tar member
  type flags, zip `external_attr` mode);
- file-count, uncompressed-size and compression-ratio limits guard
  against zip bombs. Streamed copies count the bytes *actually* written
  (64 KB chunks) — the archive header `file_size` is never trusted alone.

All rejections raise `ArchiveSecurityError`, a subclass of
`ValidationError`, so the executor/API automatically map them to
`400 validation_error` without any contract change.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
import os
import shutil
import stat
import tarfile
import tempfile
import zipfile
from pathlib import Path

from wrappers.validation import ValidationError

MAX_ARCHIVE_FILES = 1000
MAX_EXTRACTED_BYTES = 100 * 1024 * 1024  # 100 MiB
MAX_COMPRESSION_RATIO = 100.0
SUPPORTED_ARCHIVE_SUFFIXES = (".zip", ".tar", ".tar.gz", ".tgz")

# Ratio check only makes sense for meaningfully large payloads: on small
# text files a >100x ratio is normal (compressible boilerplate), not a bomb.
_RATIO_MIN_UNCOMPRESSED = 1024 * 1024

_CHUNK_SIZE = 64 * 1024  # streamed copy chunk; byte counter is authoritative


class ArchiveSecurityError(ValidationError):
    """Archive rejected by the safe-unpacker policy (maps to 400 validation_error)."""


def is_supported_archive(path: str | Path) -> bool:
    """True only for supported archive suffixes (lowercased), NOT by magic bytes.

    Suffix-only check keeps OOXML containers (.docx/.xlsx are zip internally)
    out of the unpacker path.
    """
    return str(path).lower().endswith(SUPPORTED_ARCHIVE_SUFFIXES)


def _check_member_name(name: str, dest_resolved: str) -> Path:
    """Validate a single member path and return its resolved target inside dest."""
    if "\x00" in name:
        raise ArchiveSecurityError("Archive member contains a NUL byte in its name")

    if os.path.isabs(name):
        raise ArchiveSecurityError(f"Archive member has an absolute path: {name!r}")

    # Нормализация tar './' префиксов и проверка каждого компонента на '..'
    # (zip-slip). lstrip по набору символов здесь недопустим — он срезал бы
    # ведущ '..' в '../../evil.txt'.
    normalized = name.replace("\\", "/")
    parts = [p for p in normalized.split("/") if p not in ("", ".")]
    if ".." in parts:
        raise ArchiveSecurityError(f"Archive member escapes via '..': {name!r}")

    target = Path(os.path.realpath(os.path.join(dest_resolved, *parts)))
    dest_path = str(target)
    try:
        contained = os.path.commonpath([dest_path, dest_resolved]) == dest_resolved
    except ValueError:
        contained = False
    if not contained:
        raise ArchiveSecurityError(f"Archive member resolves outside destination: {name!r}")

    return target


def _check_ratio(uncompressed_size: int, compressed_size: int, max_ratio: float) -> None:
    """Zip-bomb ratio guard; skipped for tiny payloads to avoid false positives."""
    if uncompressed_size <= _RATIO_MIN_UNCOMPRESSED or compressed_size <= 0:
        return
    if uncompressed_size / compressed_size > max_ratio:
        raise ArchiveSecurityError(
            f"Compression ratio exceeds {max_ratio}x ({uncompressed_size}/{compressed_size}) — possible zip bomb"
        )


def _copy_stream(
    src,
    target: Path,
    *,
    max_bytes: int,
    written_so_far: int,
) -> int:
    """Streamed copy in 64 KB chunks; aborts as soon as max_bytes is exceeded.

    Counts bytes actually written — never trusts the archive header size.
    Returns the total bytes written so far including this member.
    """
    written = written_so_far
    target.parent.mkdir(parents=True, exist_ok=True)
    try:
        with open(target, "wb") as dst:
            while True:
                chunk = src.read(_CHUNK_SIZE)
                if not chunk:
                    break
                if written + len(chunk) > max_bytes:
                    raise ArchiveSecurityError(f"Extracted size exceeds the {max_bytes} byte limit — possible zip bomb")
                dst.write(chunk)
                written += len(chunk)
    except OSError as exc:
        raise ArchiveSecurityError(f"Cannot write extracted file {target}: {exc}") from exc
    return written


def _safe_extract_zip(
    archive_path: Path,
    dest_dir: Path,
    *,
    max_files: int,
    max_bytes: int,
    max_ratio: float,
) -> list[Path]:
    dest_resolved = os.path.realpath(str(dest_dir))
    extracted: list[Path] = []
    written = 0

    with zipfile.ZipFile(archive_path) as zf:
        infos = zf.infolist()
        file_infos = [i for i in infos if not i.filename.endswith("/")]
        if len(file_infos) > max_files:
            raise ArchiveSecurityError(f"Archive contains {len(file_infos)} files, limit is {max_files}")

        for info in infos:
            mode = stat.S_IFMT(info.external_attr >> 16)
            if stat.S_ISLNK(mode):
                raise ArchiveSecurityError(f"Archive member is a symlink: {info.filename!r}")
            if stat.S_ISFIFO(mode) or stat.S_ISCHR(mode) or stat.S_ISBLK(mode):
                raise ArchiveSecurityError(f"Archive member is a special file: {info.filename!r}")

            target = _check_member_name(info.filename, dest_resolved)

            if info.filename.endswith("/"):
                target.mkdir(parents=True, exist_ok=True)
                continue

            _check_ratio(info.file_size, info.compress_size, max_ratio)
            # Early header-based abort; the streamed copy remains authoritative.
            if info.file_size > max_bytes:
                raise ArchiveSecurityError(
                    f"Archive member declares {info.file_size} bytes, limit is {max_bytes} — possible zip bomb"
                )

            with zf.open(info) as src:
                written = _copy_stream(src, target, max_bytes=max_bytes, written_so_far=written)
            extracted.append(target)

    return extracted


def _safe_extract_tar(
    archive_path: Path,
    dest_dir: Path,
    *,
    max_files: int,
    max_bytes: int,
    max_ratio: float,
) -> list[Path]:
    dest_resolved = os.path.realpath(str(dest_dir))
    archive_size = archive_path.stat().st_size
    extracted: list[Path] = []
    written = 0

    with tarfile.open(archive_path) as tf:
        members = tf.getmembers()
        file_members = [m for m in members if m.isreg()]
        if len(file_members) > max_files:
            raise ArchiveSecurityError(f"Archive contains {len(file_members)} files, limit is {max_files}")

        for member in members:
            if member.issym() or member.islnk() or member.isdev() or member.isfifo():
                raise ArchiveSecurityError(f"Archive member is a symlink/hardlink/special file: {member.name!r}")

            target = _check_member_name(member.name, dest_resolved)

            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            if not member.isreg():
                raise ArchiveSecurityError(f"Archive member has an unsupported type: {member.name!r}")

            _check_ratio(member.size, archive_size, max_ratio)
            if member.size > max_bytes:
                raise ArchiveSecurityError(
                    f"Archive member declares {member.size} bytes, limit is {max_bytes} — possible zip bomb"
                )

            src = tf.extractfile(member)
            if src is None:
                raise ArchiveSecurityError(f"Cannot read archive member: {member.name!r}")
            with src:
                written = _copy_stream(src, target, max_bytes=max_bytes, written_so_far=written)
            extracted.append(target)

    return extracted


def safe_extract(
    archive_path: str | Path,
    dest_dir: str | Path,
    *,
    max_files: int = MAX_ARCHIVE_FILES,
    max_bytes: int = MAX_EXTRACTED_BYTES,
    max_ratio: float = MAX_COMPRESSION_RATIO,
) -> list[Path]:
    """Safely extract a supported archive into dest_dir; return extracted regular files.

    Raises ArchiveSecurityError (a ValidationError) on any policy violation:
    unsupported format, zip/tar-slip, symlink/hardlink/special members,
    file-count/size/ratio limit breaches.
    """
    archive = Path(archive_path)

    if not archive.is_file():
        raise ArchiveSecurityError(f"Archive not found: {archive}")

    if not is_supported_archive(archive):
        raise ArchiveSecurityError(f"Unsupported archive format: {archive.name!r}")

    dest = Path(dest_dir)
    dest.mkdir(parents=True, exist_ok=True)

    suffix = str(archive).lower()
    if suffix.endswith(".zip"):
        return _safe_extract_zip(archive, dest, max_files=max_files, max_bytes=max_bytes, max_ratio=max_ratio)
    if suffix.endswith((".tar", ".tar.gz", ".tgz")):
        return _safe_extract_tar(archive, dest, max_files=max_files, max_bytes=max_bytes, max_ratio=max_ratio)

    raise ArchiveSecurityError(f"Unsupported archive format: {archive.name!r}")


@contextmanager
def safe_unpack_context(
    archive_path: str | Path,
    *,
    max_files: int = MAX_ARCHIVE_FILES,
    max_bytes: int = MAX_EXTRACTED_BYTES,
    max_ratio: float = MAX_COMPRESSION_RATIO,
) -> Iterator[Path]:
    """Unpack the archive into a temp dir (prefix `veil_unpack_`) for the with-block.

    The temp directory is removed unconditionally in `finally` — including
    when extraction or the block body raises.
    """
    dest = tempfile.mkdtemp(prefix="veil_unpack_")
    try:
        safe_extract(
            archive_path,
            dest,
            max_files=max_files,
            max_bytes=max_bytes,
            max_ratio=max_ratio,
        )
        yield Path(dest)
    finally:
        shutil.rmtree(dest, ignore_errors=True)
