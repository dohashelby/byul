import errno
import hashlib
import json
import os
import stat
from types import SimpleNamespace

import pytest

from tools import recovery_revocation_preflight as preflight


@pytest.fixture
def approved(tmp_path, monkeypatch):
    root = tmp_path.resolve() / "bundles"
    root.mkdir()
    root.chmod(0o750)
    path = root / preflight.FILENAME
    raw = b'{"schema_version":"runtime-mvp-revocations/1.0","revoked":[]}\n'
    path.write_bytes(raw)
    path.chmod(0o640)
    actual_fstat = os.fstat

    def stat_with_deployed_owner(fd):
        info = actual_fstat(fd)
        return SimpleNamespace(st_uid=0, st_gid=10000, st_mode=info.st_mode, st_size=info.st_size)

    monkeypatch.setattr(preflight.os, "fstat", stat_with_deployed_owner)
    monkeypatch.setattr(preflight.os, "geteuid", lambda: 10000)
    monkeypatch.setattr(preflight.os, "getegid", lambda: 10000)
    return path, hashlib.sha256(raw).hexdigest()


def test_valid_exact_digest(approved):
    path, digest = approved
    assert preflight.check(path, digest) == ("OK", digest)
    assert preflight.check(path, "0" * 64) == ("REVOCATIONS_SHA256_MISMATCH", digest)


def test_missing(approved):
    path, digest = approved
    path.unlink()
    assert preflight.check(path, digest) == ("REVOCATIONS_NOT_FOUND", None)


@pytest.mark.parametrize("mode", [0o600, 0o644, 0o660])
def test_unsafe_file_modes(approved, mode):
    path, digest = approved
    path.chmod(mode)
    assert preflight.check(path, digest) == ("UNSAFE_REVOCATIONS_FILE", None)


def test_bundle_directory_not_writable_by_gateway(approved):
    path, digest = approved
    path.parent.chmod(0o770)
    assert preflight.check(path, digest) == ("UNSAFE_BUNDLE_DIRECTORY", None)


def test_file_owner_must_not_be_gateway(approved, monkeypatch):
    path, digest = approved
    approved_fstat = os.fstat

    def stat_with_gateway_owner(fd):
        info = approved_fstat(fd)
        if stat.S_ISREG(info.st_mode):
            info.st_uid = 10000
        return info

    monkeypatch.setattr(preflight.os, "fstat", stat_with_gateway_owner)
    assert preflight.check(path, digest) == ("UNSAFE_REVOCATIONS_FILE", None)


def test_revocations_file_cannot_be_a_symlink(approved):
    path, digest = approved
    target = path.rename(path.with_suffix(".original"))
    path.symlink_to(target)
    assert preflight.check(path, digest) == ("UNSAFE_REVOCATIONS_PATH", None)


def test_actual_gateway_read_error_fails(approved, monkeypatch):
    path, digest = approved
    actual_open = os.open

    def deny_file_open(name, *args, **kwargs):
        if name == path.name:
            raise PermissionError(errno.EACCES, "permission denied")
        return actual_open(name, *args, **kwargs)

    monkeypatch.setattr(preflight.os, "open", deny_file_open)
    assert preflight.check(path, digest) == ("REVOCATIONS_READ_ERROR", None)


def test_matching_bad_bytes_fail_strict_gateway_schema(approved):
    path, _ = approved
    raw = b'{"schema_version":"runtime-mvp-revocations/1.0","revoked":[],"revoked":[]}'
    path.write_bytes(raw)
    digest = hashlib.sha256(raw).hexdigest()
    assert preflight.check(path, digest) == ("MALFORMED_REVOCATIONS", digest)


def test_elevated_caller_cannot_stand_in_for_gateway(approved, monkeypatch):
    path, digest = approved
    monkeypatch.setattr(preflight.os, "geteuid", lambda: 0)
    assert preflight.check(path, digest) == ("WRONG_GATEWAY_IDENTITY", None)


def test_host_mode_binds_the_expected_node(approved, capsys, monkeypatch):
    path, digest = approved
    monkeypatch.setattr(preflight.socket, "gethostname", lambda: "recovery-node")
    base = ["--bundle-root", str(path.parent), "--approved-sha256", digest]
    assert preflight.main([*base, "--expected-host", "source-node"]) == 1
    assert json.loads(capsys.readouterr().out)["code"] == "WRONG_GATEWAY_HOST"
    assert preflight.main([*base, "--expected-host", "recovery-node"]) == 0
    assert json.loads(capsys.readouterr().out) == {
        "state": "ok", "code": "OK", "view": "host", "hostname": "recovery-node", "sha256": digest,
    }


def test_gateway_mode_binds_actual_config_path(approved, tmp_path, capsys, monkeypatch):
    path, digest = approved
    monkeypatch.setattr(preflight, "MOUNTED_BUNDLE_ROOT", path.parent)
    config = tmp_path / "node.toml"
    base = ["--gateway-config", str(config), "--approved-sha256", digest]
    config.write_text(f'revocations_path = "{path}"\n')
    assert preflight.main(base) == 0
    assert json.loads(capsys.readouterr().out)["view"] == "gateway"
    config.write_text('revocations_path = "/tmp/other/revocations.json"\n')
    assert preflight.main(base) == 1
    assert json.loads(capsys.readouterr().out)["code"] == "INVALID_REVOCATIONS_PATH"


def test_configured_runtime_uid_requires_matching_file_group_and_nonroot_caller(approved, monkeypatch):
    path, digest = approved
    monkeypatch.setattr(preflight.os, "geteuid", lambda: 24000)
    monkeypatch.setattr(preflight.os, "getegid", lambda: 24000)
    assert preflight.check(path, digest, 24000) == ("UNSAFE_BUNDLE_DIRECTORY", None)
    previous = os.fstat

    def approved_group(fd):
        info = previous(fd)
        info.st_gid = 24000
        return info

    monkeypatch.setattr(preflight.os, "fstat", approved_group)
    assert preflight.check(path, digest, 24000) == ("OK", digest)
    monkeypatch.setattr(preflight.os, "geteuid", lambda: 0)
    monkeypatch.setattr(preflight.os, "getegid", lambda: 0)
    assert preflight.check(path, digest, 0) == ("WRONG_GATEWAY_IDENTITY", None)
