"""Only local, disposable credentials. No Platform request is made."""
import hashlib
import hmac
import os

import pytest

from serving_runtime.common.platform_client import PlatformClient


@pytest.fixture
def token(tmp_path):
    path = tmp_path / "test-credential"
    path.write_bytes(b"local-fixture\r\n")
    path.chmod(0o600)
    return path


def client(path):
    return PlatformClient("https://platform.invalid", str(path))


def test_private_descriptor_reads_one_line(token):
    expected = hmac.digest(b"local-fixture", b"test-domain", hashlib.sha256)
    assert client(token).derive_key(b"test-domain") == expected


@pytest.mark.parametrize("content", [
    b"\nlocal-fixture", b"local-fixture\n\n", b"local\x00fixture", b"local\tfixture",
    b"local\xc3\xa9fixture", b"x" * (1024 * 1024 + 1),
], ids=["leading-line", "trailing-lines", "nul", "tab", "non-ascii", "over-install-bound"])
def test_invalid_credential_rejected_before_transport(token, content):
    token.write_bytes(content)
    with pytest.raises(ValueError, match="invalid agent token file"):
        client(token)


def test_links_and_nonregular_files_rejected(token):
    link = token.with_name("token-link")
    link.symlink_to(token)
    fifo = token.with_name("token-fifo")
    os.mkfifo(fifo, 0o600)
    for path in (link, fifo, token.parent):
        with pytest.raises(ValueError):
            client(path)
