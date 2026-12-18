"""Tests for local/remote path validation, safe file writing and the file-directory flag."""

from __future__ import annotations

import os
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from ibm_verify_identity_access_mcp_server.server import resolve_local_file_dir
from ibm_verify_identity_access_mcp_server.tools import config as _config
from ibm_verify_identity_access_mcp_server.tools.registry import system
from ibm_verify_identity_access_mcp_server.tools.utils import (
    validate_local_path,
    validate_remote_path,
    write_local_file,
)

needs_symlinks = pytest.mark.skipif(os.name == "nt", reason="symlink creation needs privileges")
posix_only = pytest.mark.skipif(os.name == "nt", reason="POSIX behaviour")
windows_only = pytest.mark.skipif(os.name != "nt", reason="Windows-only checks")


@pytest.fixture
def base(tmp_path: Path) -> str:
    """A real (symlink-free) base directory inside tmp_path."""
    directory = tmp_path / "base"
    directory.mkdir()
    return os.path.realpath(directory)


@pytest.fixture
def outside(tmp_path: Path) -> Path:
    directory = tmp_path / "outside"
    directory.mkdir()
    return directory


@pytest.fixture
def configured(base: str):
    _config.set_local_file_dir(base)
    yield base
    _config.set_local_file_dir(None)


# ---------------------------------------------------------------------------
# validate_remote_path
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("ssl/server.crt", "ssl/server.crt"),
        ("/ssl/server.crt", "ssl/server.crt"),
        ("ssl\\server.crt", "ssl/server.crt"),
        ("a/./b", "a/b"),
        ("a//b", "a/b"),
        ("file.txt", "file.txt"),
        ("100%", "100%"),  # bare % that unquote leaves unchanged
    ],
)
def test_remote_path_accepted(value: str, expected: str) -> None:
    assert validate_remote_path(value) == expected


@pytest.mark.parametrize(
    "value",
    [
        "",
        "   ",
        "/",
        ".",
        "./",
        "ssl/",
        "ssl\\",
        "..",
        "../etc/passwd",
        "a/../b",
        "..\\..\\x",
        "a\\..\\b",
        "%2e%2e%2fetc",
        "%252e%252e%252fetc",
        "a%3Fb",
        "a%23b",
        "a%0d%0ab",
        "a?b",
        "a#b",
        "a\rb",
        "a\nb",
        "a\x00b",
        "a\tb",
    ],
)
def test_remote_path_rejected(value: str) -> None:
    with pytest.raises(ValueError):
        validate_remote_path(value)


# ---------------------------------------------------------------------------
# validate_local_path
# ---------------------------------------------------------------------------


def test_local_path_simple_and_nested(base: str) -> None:
    assert validate_local_path("a.txt", base) == Path(base) / "a.txt"
    assert validate_local_path("x/y/z.txt", base) == Path(base) / "x" / "y" / "z.txt"


@pytest.mark.parametrize("value", ["", "   ", ".", "./", "a/..", "a/../.", "\x00", "a\nb"])
def test_local_path_rejects_empty_dot_and_control(base: str, value: str) -> None:
    with pytest.raises(ValueError):
        validate_local_path(value, base)


@pytest.mark.parametrize("value", ["../x", "a/../../x", "a/../../../etc/passwd"])
def test_local_path_rejects_traversal(base: str, value: str) -> None:
    with pytest.raises(ValueError):
        validate_local_path(value, base)


def test_local_path_allows_dotdot_that_stays_inside(base: str) -> None:
    # Containment is judged on the resolved path, so leaving and re-entering is fine.
    name = os.path.basename(base)
    assert validate_local_path(f"../{name}/x", base) == Path(base) / "x"
    assert validate_local_path("a/../b.txt", base) == Path(base) / "b.txt"


@posix_only
def test_local_path_rejects_absolute(base: str) -> None:
    with pytest.raises(ValueError):
        validate_local_path("/etc/passwd", base)


def test_local_path_rejects_absolute_inside_base(base: str) -> None:
    inside = os.path.join(base, "a.txt")
    with pytest.raises(ValueError, match="relative"):
        validate_local_path(inside, base)


@posix_only
def test_local_path_with_root_base_dir() -> None:
    # A root base_dir must not break containment (str(base) + os.sep bug).
    assert validate_local_path("etc/hosts", "/") == Path("/etc/hosts")
    with pytest.raises(ValueError):
        validate_local_path(".", "/")


@posix_only
def test_local_path_sibling_prefix_is_not_inside(tmp_path: Path) -> None:
    base = tmp_path / "data"
    sibling = tmp_path / "data-evil"
    base.mkdir()
    sibling.mkdir()
    with pytest.raises(ValueError):
        validate_local_path("../data-evil/x", os.path.realpath(base))


@needs_symlinks
def test_local_path_rejects_symlink_to_outside_file(base: str, outside: Path) -> None:
    target = outside / "secret.txt"
    target.write_text("secret")
    os.symlink(target, Path(base) / "link.txt")
    with pytest.raises(ValueError, match="escape"):
        validate_local_path("link.txt", base)
    with pytest.raises(ValueError, match="escape"):
        validate_local_path("link.txt", base, must_exist=True)


@needs_symlinks
def test_local_path_rejects_symlink_to_outside_directory(base: str, outside: Path) -> None:
    os.symlink(outside, Path(base) / "linkdir")
    with pytest.raises(ValueError, match="escape"):
        validate_local_path("linkdir/new.txt", base)


@needs_symlinks
def test_local_path_rejects_dangling_symlink(base: str, outside: Path) -> None:
    os.symlink(outside / "missing.txt", Path(base) / "dangling")
    with pytest.raises(ValueError, match="escape"):
        validate_local_path("dangling", base)


@needs_symlinks
def test_local_path_allows_symlink_inside_base(base: str) -> None:
    real = Path(base) / "real.txt"
    real.write_text("x")
    os.symlink(real, Path(base) / "alias.txt")
    assert validate_local_path("alias.txt", base, must_exist=True) == real


def test_local_path_write_rejects_directory(base: str) -> None:
    (Path(base) / "sub").mkdir()
    with pytest.raises(ValueError, match="not a directory"):
        validate_local_path("sub", base)


def test_local_path_must_exist(base: str) -> None:
    (Path(base) / "sub").mkdir()
    (Path(base) / "cert.p12").write_bytes(b"x")
    assert validate_local_path("cert.p12", base, must_exist=True) == Path(base) / "cert.p12"
    with pytest.raises(ValueError, match="existing file"):
        validate_local_path("missing.p12", base, must_exist=True)
    with pytest.raises(ValueError, match="existing file"):
        validate_local_path("sub", base, must_exist=True)


def test_local_path_errors_do_not_leak_base_dir(base: str) -> None:
    for value in ("../x", "", "sub/.."):
        with pytest.raises(ValueError) as excinfo:
            validate_local_path(value, base)
        assert base not in str(excinfo.value)


@windows_only
@pytest.mark.parametrize(
    "value",
    ["C:foo", "file.txt:stream", "NUL", "con.txt", "COM1", "name.", "name ", "dir\\aux\\x"],
)
def test_local_path_windows_rejections(base: str, value: str) -> None:
    with pytest.raises(ValueError):
        validate_local_path(value, base)


# ---------------------------------------------------------------------------
# write_local_file
# ---------------------------------------------------------------------------


def test_write_creates_parents_and_file(base: str) -> None:
    dest = validate_local_path("a/b/c.bin", base)
    write_local_file(dest, b"\x00\x01data", base)
    assert dest.read_bytes() == b"\x00\x01data"
    assert not [p for p in Path(base).rglob(".ivia-*")]


@posix_only
def test_write_file_mode_is_owner_only(base: str) -> None:
    dest = validate_local_path("f.bin", base)
    write_local_file(dest, b"x", base)
    assert (dest.stat().st_mode & 0o777) == 0o600


def test_write_overwrites_existing_file(base: str) -> None:
    dest = validate_local_path("f.txt", base)
    dest.write_bytes(b"old")
    write_local_file(dest, b"new", base)
    assert dest.read_bytes() == b"new"


@needs_symlinks
def test_write_replaces_symlink_instead_of_following_it(base: str, outside: Path) -> None:
    target = outside / "target.txt"
    target.write_text("untouched")
    link = Path(base) / "link.txt"
    os.symlink(target, link)

    write_local_file(link, b"payload", base)

    assert target.read_text() == "untouched"
    assert not link.is_symlink()
    assert link.read_bytes() == b"payload"


@needs_symlinks
def test_write_rejects_parent_swapped_for_symlink_after_validation(
    base: str, outside: Path
) -> None:
    dest = validate_local_path("sub/f.txt", base)  # "sub" does not exist yet
    os.symlink(outside, Path(base) / "sub")  # attacker swaps it in

    with pytest.raises(ValueError, match="escape"):
        write_local_file(dest, b"payload", base)

    assert list(outside.iterdir()) == []


def test_write_rejects_directory_destination(base: str) -> None:
    (Path(base) / "sub").mkdir()
    with pytest.raises(ValueError, match="not a directory"):
        write_local_file(Path(base) / "sub", b"x", base)


def test_write_failure_leaves_no_partial_file(base: str, monkeypatch: pytest.MonkeyPatch) -> None:
    dest = validate_local_path("f.txt", base)

    def boom(*_args: object, **_kwargs: object) -> None:
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(os, "replace", boom)
    with pytest.raises(ValueError) as excinfo:
        write_local_file(dest, b"data", base)

    assert "No space left on device" in str(excinfo.value)
    assert base not in str(excinfo.value)
    assert list(Path(base).iterdir()) == []


# ---------------------------------------------------------------------------
# registry wrappers
# ---------------------------------------------------------------------------


def _factory_returning(data: object, success: bool = True) -> MagicMock:
    factory = MagicMock()
    factory.get_system_settings.return_value.file_downloads.get.return_value = MagicMock(
        success=success, data=data
    )
    return factory


def test_download_file_writes_bytes_and_reports_relative_path(configured: str) -> None:
    factory = _factory_returning(b"\x89PNG")
    result = system._download_file(factory, file_path="ssl/a.crt", local_path="out/a.crt")

    assert (Path(configured) / "out" / "a.crt").read_bytes() == b"\x89PNG"
    assert configured not in result.data
    assert os.path.join("out", "a.crt") in result.data
    factory.get_system_settings().file_downloads.get.assert_called_once_with("ssl/a.crt?type=File")


def test_download_file_encodes_str_data(configured: str) -> None:
    system._download_file(_factory_returning("héllo"), file_path="a", local_path="a.txt")
    assert (Path(configured) / "a.txt").read_bytes() == "héllo".encode()


@pytest.mark.parametrize("data", [None, 123, {"k": "v"}, ["x"]])
def test_download_file_rejects_unexpected_data_type(configured: str, data: object) -> None:
    with pytest.raises(ValueError, match="Unexpected response"):
        system._download_file(_factory_returning(data), file_path="a", local_path="a.txt")
    assert list(Path(configured).iterdir()) == []


def test_download_file_validates_before_calling_appliance(configured: str) -> None:
    factory = _factory_returning(b"x")
    with pytest.raises(ValueError):
        system._download_file(factory, file_path="a", local_path="../escape.txt")
    with pytest.raises(ValueError):
        system._download_file(factory, file_path="ssl/", local_path="a.txt")
    with pytest.raises(ValueError):
        system._download_file(factory, file_path="%2e%2e/x", local_path="a.txt")
    factory.get_system_settings().file_downloads.get.assert_not_called()


def test_download_file_returns_appliance_failure_unchanged(configured: str) -> None:
    factory = _factory_returning("nope", success=False)
    resp = system._download_file(factory, file_path="a", local_path="a.txt")
    assert resp.success is False
    assert list(Path(configured).iterdir()) == []


def test_download_file_requires_configured_directory() -> None:
    _config.set_local_file_dir(None)
    with pytest.raises(ValueError, match="not enabled"):
        system._download_file(_factory_returning(b"x"), file_path="a", local_path="a.txt")


def _snapshot_factory(data: object, status_code: int = 200) -> MagicMock:
    factory = MagicMock()
    client = factory.get_system_settings.return_value.snapshot._client
    client.get.return_value = MagicMock(status_code=status_code, data=data, success=False)
    return factory


def test_download_snapshot_uses_download_endpoint_and_writes_file(configured: str) -> None:
    factory = _snapshot_factory(b"PK\x03\x04snap")
    result = system._download_snapshot(factory, snapshot_id="abc", local_path="snaps/a.snapshot")

    assert (Path(configured) / "snaps" / "a.snapshot").read_bytes() == b"PK\x03\x04snap"
    assert configured not in result.data
    assert os.path.join("snaps", "a.snapshot") in result.data
    client = factory.get_system_settings().snapshot._client
    client.get.assert_called_once_with(
        "/snapshots/download",
        accept_type="*/*",
        parameters={"record_ids": "abc"},
    )


def test_download_snapshot_failure_leaves_existing_file_and_creates_nothing(
    configured: str,
) -> None:
    existing = Path(configured) / "a.snapshot"
    existing.write_bytes(b"good")
    factory = _snapshot_factory('{"message": "not found"}', status_code=404)

    resp = system._download_snapshot(factory, snapshot_id="abc", local_path="a.snapshot")
    assert resp.success is False
    resp = system._download_snapshot(factory, snapshot_id="abc", local_path="new/dir/b.snapshot")
    assert resp.success is False

    assert existing.read_bytes() == b"good"
    assert not (Path(configured) / "new").exists()


def test_download_snapshot_rejects_unexpected_data_type(configured: str) -> None:
    with pytest.raises(ValueError, match="Unexpected response"):
        system._download_snapshot(
            _snapshot_factory(None), snapshot_id="abc", local_path="a.snapshot"
        )
    assert list(Path(configured).iterdir()) == []


def test_download_snapshot_validates_before_calling_appliance(configured: str) -> None:
    factory = _snapshot_factory(b"x")
    with pytest.raises(ValueError):
        system._download_snapshot(factory, snapshot_id="../x", local_path="a.snapshot")
    with pytest.raises(ValueError):
        system._download_snapshot(factory, snapshot_id="abc", local_path="../escape.snapshot")
    factory.get_system_settings().snapshot._client.get.assert_not_called()


def test_import_cert_rejects_escape_before_calling_pyivia(configured: str) -> None:
    factory = MagicMock()
    with pytest.raises(ValueError):
        system._import_ssl_personal_cert(factory, kdb_id="k", local_path="../x.p12")
    factory.get_system_settings.assert_not_called()


def test_import_cert_passes_resolved_path_and_pkcs12_password(configured: str) -> None:
    (Path(configured) / "c.p12").write_bytes(b"x")
    factory = MagicMock()
    system._import_ssl_personal_cert(
        factory, kdb_id="k", local_path="c.p12", pkcs12_password="pw", label="lbl"
    )
    factory.get_system_settings().ssl_certificates.import_personal.assert_called_once_with(
        "k", str(Path(configured) / "c.p12"), password="pw", label="lbl"
    )


def test_import_cert_error_does_not_echo_password(configured: str) -> None:
    with pytest.raises(ValueError) as excinfo:
        system._import_ssl_personal_cert(
            MagicMock(), kdb_id="k", local_path="missing.p12", pkcs12_password="s3cret"
        )
    assert "s3cret" not in str(excinfo.value)


# ---------------------------------------------------------------------------
# config + startup validation
# ---------------------------------------------------------------------------


def test_config_local_file_dir_roundtrip() -> None:
    _config.set_local_file_dir(None)
    assert _config.is_local_file_ops_enabled() is False
    assert _config.get_local_file_dir() is None
    _config.set_local_file_dir("/some/dir")
    assert _config.is_local_file_ops_enabled() is True
    assert _config.get_local_file_dir() == "/some/dir"
    _config.set_local_file_dir(None)


def test_resolve_local_file_dir_accepts_directory(tmp_path: Path) -> None:
    os.chmod(tmp_path, 0o700)
    real, warning = resolve_local_file_dir(str(tmp_path))
    assert real == os.path.realpath(tmp_path)
    assert warning is None


@pytest.mark.parametrize("value", ["", "   "])
def test_resolve_local_file_dir_rejects_empty(value: str) -> None:
    with pytest.raises(ValueError):
        resolve_local_file_dir(value)


def test_resolve_local_file_dir_rejects_missing_and_file(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="does not exist"):
        resolve_local_file_dir(str(tmp_path / "missing"))
    a_file = tmp_path / "f"
    a_file.write_text("x")
    with pytest.raises(ValueError, match="not a directory"):
        resolve_local_file_dir(str(a_file))


@posix_only
def test_resolve_local_file_dir_rejects_root() -> None:
    with pytest.raises(ValueError, match="root"):
        resolve_local_file_dir("/")


@needs_symlinks
def test_resolve_local_file_dir_resolves_symlink(tmp_path: Path) -> None:
    real = tmp_path / "real"
    real.mkdir()
    os.chmod(real, 0o700)
    link = tmp_path / "link"
    os.symlink(real, link)
    resolved, _ = resolve_local_file_dir(str(link))
    assert resolved == os.path.realpath(real)


@posix_only
def test_resolve_local_file_dir_warns_when_group_or_world_writable(tmp_path: Path) -> None:
    os.chmod(tmp_path, 0o775)
    _, warning = resolve_local_file_dir(str(tmp_path))
    assert warning is not None
    assert "writable" in warning
