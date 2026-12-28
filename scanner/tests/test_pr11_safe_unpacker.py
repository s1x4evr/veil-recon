#!/usr/bin/env python3
"""PR-11: Safe Archive Unpacker — unit-тесты wrapper'а, gitleaks-интеграции и лимитов."""

from __future__ import annotations

import io
import os
import stat
import tarfile
import tempfile
import zipfile
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from wrappers.archive import (
    ArchiveSecurityError,
    is_supported_archive,
    safe_extract,
    safe_unpack_context,
)


# ---------------------------------------------------------------- helpers


def _make_zip(path: Path, members: list[tuple[str, bytes]]) -> Path:
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in members:
            zf.writestr(name, data)
    return path


def _make_targz(path: Path, members: list[tuple[str, bytes]]) -> Path:
    with tarfile.open(path, "w:gz") as tf:
        for name, data in members:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return path


def _make_targz_special(path: Path, member_type: bytes, linkname: str = "target") -> Path:
    with tarfile.open(path, "w:gz") as tf:
        info = tarfile.TarInfo("evil")
        info.type = member_type
        info.linkname = linkname
        tf.addfile(info)
    return path


def _make_zip_symlink(path: Path) -> Path:
    info = zipfile.ZipInfo("link")
    info.external_attr = (stat.S_IFLNK | 0o777) << 16
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(info, b"/etc/passwd")
    return path


def _make_bomb_zip(path: Path, members: list[tuple[str, int]]) -> Path:
    """Zip с сильно сжимаемыми нулевыми данными: (имя, размер после распаковки)."""
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, size in members:
            zf.writestr(name, b"\x00" * size)
    return path


def _spy_mkdtemp(created: list[str]):
    """mkdtemp-обёртка: запоминает созданные veil_unpack_* каталоги."""
    real_mkdtemp = tempfile.mkdtemp

    def _mkdtemp(*args, **kwargs):
        directory = real_mkdtemp(*args, **kwargs)
        created.append(directory)
        return directory

    return _mkdtemp


# ------------------------------------------------------- штатная распаковка


def test_safe_extract_zip_ok(tmp_path):
    archive = _make_zip(tmp_path / "a.zip", [("hello.txt", b"world"), ("dir/nested.txt", b"x" * 10)])
    dest = tmp_path / "out"

    extracted = safe_extract(archive, dest)

    names = sorted(p.name for p in extracted)
    assert names == ["hello.txt", "nested.txt"]
    assert (dest / "hello.txt").read_bytes() == b"world"
    assert (dest / "dir" / "nested.txt").read_bytes() == b"x" * 10


def test_safe_extract_tar_gz_ok(tmp_path):
    archive = _make_targz(tmp_path / "a.tar.gz", [("hello.txt", b"world"), ("dir/nested.txt", b"y" * 5)])
    dest = tmp_path / "out"

    extracted = safe_extract(archive, dest)

    names = sorted(p.name for p in extracted)
    assert names == ["hello.txt", "nested.txt"]
    assert (dest / "hello.txt").read_bytes() == b"world"


def test_safe_unpack_context_cleans_up(tmp_path):
    archive = _make_zip(tmp_path / "a.zip", [("hello.txt", b"world")])

    with safe_unpack_context(archive) as unpacked:
        assert unpacked.is_dir()
        assert unpacked.name.startswith("veil_unpack_")
        assert (unpacked / "hello.txt").read_bytes() == b"world"

    assert not unpacked.exists(), "temp dir must be removed after the with-block"


# ------------------------------------------------------------ zip/tar-slip


def test_zip_slip_rejected(tmp_path):
    archive = _make_zip(tmp_path / "evil.zip", [("../../evil.txt", b"pwned")])

    with pytest.raises(ArchiveSecurityError):
        safe_extract(archive, tmp_path / "out")


@pytest.mark.parametrize("member_name", ["../evil.txt", "/etc/passwd"])
def test_tar_path_traversal_rejected(tmp_path, member_name):
    archive = _make_targz(tmp_path / "evil.tar.gz", [(member_name, b"pwned")])

    with pytest.raises(ArchiveSecurityError):
        safe_extract(archive, tmp_path / "out")


# --------------------------------------- симлинки/хардлинки/device-ноды


def test_tar_symlink_rejected(tmp_path):
    archive = _make_targz_special(tmp_path / "sym.tar.gz", tarfile.SYMTYPE, linkname="/etc/passwd")

    with pytest.raises(ArchiveSecurityError):
        safe_extract(archive, tmp_path / "out")


def test_tar_hardlink_rejected(tmp_path):
    archive = _make_targz_special(tmp_path / "hard.tar.gz", tarfile.LNKTYPE, linkname="hello.txt")

    with pytest.raises(ArchiveSecurityError):
        safe_extract(archive, tmp_path / "out")


def test_zip_symlink_rejected(tmp_path):
    archive = _make_zip_symlink(tmp_path / "sym.zip")

    with pytest.raises(ArchiveSecurityError):
        safe_extract(archive, tmp_path / "out")


# ------------------------------------------------------------------ лимиты


def test_zip_bomb_streamed_max_bytes_rejected(tmp_path):
    # Два чана по 800 KB: заголовок каждого меньше max_bytes (1 MiB), но
    # суммарно лимит превышается при потоковом чтении.
    archive = _make_bomb_zip(tmp_path / "bomb.zip", [("a.bin", 800_000), ("b.bin", 800_000)])

    with pytest.raises(ArchiveSecurityError):
        safe_extract(archive, tmp_path / "out", max_bytes=1_000_000, max_ratio=1e9)


def test_zip_bomb_ratio_rejected(tmp_path):
    # 2 MiB нулей -> ~2 KB: ratio >> 100 при uncompressed > 1 MiB.
    archive = _make_bomb_zip(tmp_path / "bomb.zip", [("big.bin", 2 * 1024 * 1024)])

    with pytest.raises(ArchiveSecurityError):
        safe_extract(archive, tmp_path / "out", max_bytes=10**9)  # дефолтный max_ratio=100


def test_zip_bomb_temp_dir_removed_on_failure(tmp_path):
    archive = _make_bomb_zip(tmp_path / "bomb.zip", [("big.bin", 2 * 1024 * 1024)])
    created: list[str] = []

    with patch("wrappers.archive.tempfile.mkdtemp", side_effect=_spy_mkdtemp(created)):
        with pytest.raises(ArchiveSecurityError):
            with safe_unpack_context(archive, max_bytes=1_000_000):
                pass  # pragma: no cover

    assert created, "temp dir should have been created"
    assert not any(os.path.exists(d) for d in created), "temp dir must be removed on failure"


def test_max_files_exceeded(tmp_path):
    archive = _make_zip(tmp_path / "many.zip", [(f"f{i}.txt", b"x") for i in range(3)])

    with pytest.raises(ArchiveSecurityError):
        safe_extract(archive, tmp_path / "out", max_files=2)


def test_unsupported_suffix_rejected(tmp_path):
    plain = tmp_path / "notes.docx"
    plain.write_bytes(b"PK\x03\x04")

    with pytest.raises(ArchiveSecurityError):
        safe_extract(plain, tmp_path / "out")


# --------------------------------------------------- is_supported_archive


@pytest.mark.parametrize("name", ["bundle.zip", "archive.tar", "archive.tar.gz", "archive.tgz", "UPPER.ZIP"])
def test_is_supported_archive_true(name):
    assert is_supported_archive(name) is True


@pytest.mark.parametrize("name", ["report.docx", "sheet.xlsx", "capture.pcap", "notes.txt", "archive.gz"])
def test_is_supported_archive_false(name):
    assert is_supported_archive(name) is False


# --------------------------------------- интеграция с gitleaks (mock run)


def test_gitleaks_scans_unpacked_archive(tmp_path):
    from tools import gitleaks

    archive = _make_zip(tmp_path / "bundle.zip", [("app.py", b"print('ok')")])

    calls: list[list] = []

    def fake_run(cmd, **kwargs):
        calls.append(list(cmd))
        return MagicMock(returncode=0, stderr="")

    with patch.object(gitleaks, "run", side_effect=fake_run):
        result = gitleaks.execute([str(archive)])

    assert result["status"] == "success"
    assert result["source"] == str(archive)
    assert result["scan_mode"] == "dir"
    assert calls, "gitleaks must have been invoked"

    scan_target = calls[0][2]  # [binary, "dir", target, ...]
    assert scan_target != str(archive)
    assert os.path.basename(scan_target).startswith("veil_unpack_")
    assert os.path.isdir(scan_target) is False, "unpacked temp dir must be removed after execute"


def test_gitleaks_plain_file_unchanged(tmp_path):
    from tools import gitleaks

    plain = tmp_path / "notes.txt"
    plain.write_text("hello")

    calls: list[list] = []

    def fake_run(cmd, **kwargs):
        calls.append(list(cmd))
        return MagicMock(returncode=0, stderr="")

    with patch.object(gitleaks, "run", side_effect=fake_run):
        result = gitleaks.execute([str(plain)])

    assert result["status"] == "success"
    assert result["source"] == str(plain)
    assert calls[0][2] == str(plain), "plain files must be scanned as-is"
