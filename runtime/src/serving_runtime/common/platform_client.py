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
        path = Path(token_file)
        info = path.stat()
        if (
            path.is_symlink()
            or not stat.S_ISREG(info.st_mode)
            or info.st_mode & 0o077
            or info.st_uid not in {0, os.getuid()}
        ):
            raise ValueError("agent token file requires private permissions and trusted ownership")
        self._token = path.read_text().strip()
        if not self._token or "\n" in self._token or "\r" in self._token:
            raise ValueError("invalid agent token file")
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
