"""Read the approved revocations file as the customer Gateway user."""

import argparse
import errno
import json
import os
from pathlib import Path
import re
import socket
import stat

from serving_runtime.config.node_config import load_node_defaults
from serving_runtime.policy.policy_state import parse_revocations

GATEWAY_ID = 10000
MOUNTED_BUNDLE_ROOT = Path("/etc/byul/bundles")
FILENAME = "revocations.json"


def check(path: Path, expected: str, runtime_uid: int = GATEWAY_ID) -> tuple[str, str | None]:
    if not 0 < runtime_uid < 2**31 or (os.geteuid(), os.getegid()) != (runtime_uid, runtime_uid):
        return "WRONG_GATEWAY_IDENTITY", None
    if not path.is_absolute() or ".." in path.parts or path.name != FILENAME:
        return "INVALID_REVOCATIONS_PATH", None
    try:
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            parent = os.fstat(directory)
            if (parent.st_uid, parent.st_gid) != (0, runtime_uid) or stat.S_IMODE(parent.st_mode) not in {0o750, 0o2750}:
                return "UNSAFE_BUNDLE_DIRECTORY", None
            flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
            with os.fdopen(os.open(path.name, flags, dir_fd=directory), "rb") as file:
                info = os.fstat(file.fileno())
                if (
                    not stat.S_ISREG(info.st_mode)
                    or (info.st_uid, info.st_gid) != (0, runtime_uid)
                    or stat.S_IMODE(info.st_mode) != 0o640
                ):
                    return "UNSAFE_REVOCATIONS_FILE", None
                raw = file.read()
        finally:
            os.close(directory)
    except FileNotFoundError:
        return "REVOCATIONS_NOT_FOUND", None
    except OSError as error:
        if error.errno in {errno.ELOOP, errno.ENOTDIR}:
            return "UNSAFE_REVOCATIONS_PATH", None
        return "REVOCATIONS_READ_ERROR", None
    result = parse_revocations(raw, str(path))
    if result.state != "ok":
        return result.error_code or "INVALID_REVOCATIONS", result.sha256
    if result.sha256 != expected:
        return "REVOCATIONS_SHA256_MISMATCH", result.sha256
    return "OK", result.sha256


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--bundle-root", type=Path, help="exact host directory mounted as the Gateway bundle root")
    mode.add_argument("--gateway-config", type=Path, help="serve --config path inside the Gateway container")
    parser.add_argument("--expected-host", help="intended node's kernel hostname, required with --bundle-root")
    parser.add_argument("--approved-sha256", required=True, help="hex SHA-256 from the reviewed revocation artifact")
    parser.add_argument("--runtime-uid", type=int, default=GATEWAY_ID)
    args = parser.parse_args(argv)
    if not re.fullmatch(r"[0-9a-fA-F]{64}", args.approved_sha256):
        parser.error("--approved-sha256 must be a 64-digit hexadecimal digest")
    if (args.bundle_root is None) != (args.expected_host is None):
        parser.error("--expected-host is required with --bundle-root and unavailable in Gateway container mode")

    observed = None
    hostname = socket.gethostname()
    view = "host" if args.bundle_root is not None else "gateway"
    if view == "host":
        if hostname == args.expected_host:
            code, observed = check(args.bundle_root / FILENAME, args.approved_sha256.lower(), args.runtime_uid)
        else:
            code = "WRONG_GATEWAY_HOST"
    else:
        try:
            configured = load_node_defaults(args.gateway_config).get("revocations")
        except (OSError, ValueError):
            code = "GATEWAY_CONFIG_READ_ERROR"
        else:
            path = MOUNTED_BUNDLE_ROOT / FILENAME
            if configured == str(path):
                code, observed = check(path, args.approved_sha256.lower(), args.runtime_uid)
            else:
                code = "INVALID_REVOCATIONS_PATH"

    print(json.dumps({"state": "ok" if code == "OK" else "failed", "code": code, "view": view,
                      "hostname": hostname, "sha256": observed}))
    return 0 if code == "OK" else 1


if __name__ == "__main__":
    raise SystemExit(main())
