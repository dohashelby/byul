"""Authenticated transport shared by the Gateway and the operations agent."""
from __future__ import annotations

import hmac
import json
import os
from pathlib import Path
import ssl
import stat
from urllib.parse import urlparse
from urllib.request import HTTPRedirectHandler, HTTPSHandler, Request, build_opener


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _read_token(path: Path) -> str:
    # Use the installer's input ceiling. Check the actual descriptor before reading.
    limit = 1024 * 1024
    original = path.lstat()
    if not stat.S_ISREG(original.st_mode):
        raise ValueError("agent token file requires a regular file")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        if (
            not stat.S_ISREG(info.st_mode)
            or not os.path.samestat(original, info)
            or info.st_mode & 0o077
            or info.st_uid not in {0, os.getuid()}
        ):
            raise ValueError("agent token file requires private permissions and trusted ownership")
        if not 0 < info.st_size <= limit:
            raise ValueError("invalid agent token file")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            raw = stream.read(limit + 1)
        if len(raw) != info.st_size:
            raise ValueError("invalid agent token file")
    finally:
        os.close(fd)
    token = raw.removesuffix(b"\r\n") if raw.endswith(b"\r\n") else raw.removesuffix(b"\n")
    if not token or any(byte < 33 or byte > 126 for byte in token):
        raise ValueError("invalid agent token file")
    return token.decode("ascii")


class PlatformClient:
    def __init__(self, url: str, token_file: str, ca_file: str | None = None):
        parsed = urlparse(url)
        if (
            parsed.scheme not in {"https", "http"}
            or not parsed.hostname
            or parsed.username
            or parsed.password
            or parsed.query
            or parsed.fragment
            or parsed.path not in {"", "/"}
            or (parsed.scheme == "http" and parsed.hostname not in {"127.0.0.1", "localhost", "::1"})
        ):
            raise ValueError("platform URL requires HTTPS (HTTP only for loopback)")
        self._token = _read_token(Path(token_file))
        self.base = url.rstrip("/") + "/api/runtime/operations"
        # cafile replaces the default trust store; never disable verification.
        if ca_file is not None and not ca_file:
            raise ValueError("CA file must not be empty")
        context = ssl.create_default_context(cafile=ca_file)
        self.opener = build_opener(NoRedirect(), HTTPSHandler(context=context))

    def derive_key(self, domain: bytes) -> bytes:
        return hmac.digest(self._token.encode("ascii"), domain, "sha256")

    def request(self, path="", body=None, *, binary=False, timeout=30):
        req = Request(
            self.base + path,
            data=None if body is None else json.dumps(body).encode(),
            headers={"Authorization": "Bearer " + self._token, "Content-Type": "application/json"},
        )
        with self.opener.open(req, timeout=timeout) as response:
            raw = response.read(16 * 1024 * 1024 + 1)
        if len(raw) > 16 * 1024 * 1024:
            raise ValueError("Platform response exceeds 16 MiB")
        return raw if binary else json.loads(raw)
