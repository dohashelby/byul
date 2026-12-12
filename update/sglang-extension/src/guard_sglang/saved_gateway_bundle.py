"""Assemble a saved-gateway normal bundle (guard-saved-gateway-normal-originals/1).

The replay executor needs one document that pins six originals plus the expected
runtime context. This module only assembles and validates that document; it does
not read the engine or send anything.
"""

from hashlib import sha256
import json
from pathlib import Path

SCHEMA = "guard-saved-gateway-normal-originals/1"
PARTS = ("wire", "receipt", "journal", "ready", "runtime_policy", "product_policy")
RUNTIME_FIELDS = ("environment", "run_id", "observation_session_id", "target_id",
                  "policy_sha256", "actor_sha256")


def _digest(raw):
    return sha256(raw).hexdigest()


def build_bundle(*, environment_sha256, target_sha256, expected_runtime, parts):
    """Return the bundle bytes and its digest.

    `parts` maps each PARTS name to the exact original bytes. Every part is
    stored with its path and sha256; the caller writes those files next to the
    bundle.
    """
    if (type(parts) is not dict or set(parts) != set(PARTS)
            or any(type(raw) is not bytes or not 0 < len(raw) <= 2 * 1024 ** 2
                   for raw in parts.values())):
        raise ValueError("SAVED_GATEWAY_BUNDLE_PART_INVALID")
    if (type(expected_runtime) is not dict or set(expected_runtime) != set(RUNTIME_FIELDS)
            or any(type(expected_runtime[k]) is not str or not expected_runtime[k]
                   for k in RUNTIME_FIELDS)):
        raise ValueError("SAVED_GATEWAY_BUNDLE_RUNTIME_INVALID")
    for key, value in (("environment_sha256", environment_sha256),
                       ("target_sha256", target_sha256)):
        if type(value) is not str or len(value) != 64 or any(c not in "0123456789abcdef" for c in value):
            raise ValueError("SAVED_GATEWAY_BUNDLE_HASH_INVALID")

    document = {"schema": SCHEMA, "environment_sha256": environment_sha256,
                "target_sha256": target_sha256, "expected_runtime": dict(expected_runtime)}
    for name in PARTS:
        raw = parts[name]
        document[name] = {"path": name + ".original", "sha256": _digest(raw)}
    body = json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    return body, _digest(body)


def write_bundle(directory, *, environment_sha256, target_sha256, expected_runtime, parts):
    """Write the bundle and every original into `directory`; return (path, sha256)."""
    out = Path(directory)
    out.mkdir(parents=True, exist_ok=True)
    body, digest = build_bundle(environment_sha256=environment_sha256, target_sha256=target_sha256,
                                expected_runtime=expected_runtime, parts=parts)
    for name, raw in parts.items():
        (out / (name + ".original")).write_bytes(raw)
    path = out / "bundle.json"
    path.write_bytes(body)
    return path, digest


def build_from_directory(directory, *, environment_sha256, target_sha256, expected_runtime):
    """Assemble a bundle from six `<name>.original` files in `directory`.

    The field runner only has to place the captured originals with these exact
    names; the assembler validates, pins and writes bundle.json in place.
    """
    out = Path(directory)
    missing = [name for name in PARTS if not (out / (name + ".original")).is_file()]
    if missing:
        raise ValueError("SAVED_GATEWAY_BUNDLE_PART_MISSING:" + ",".join(missing))
    parts = {name: (out / (name + ".original")).read_bytes() for name in PARTS}
    return write_bundle(out, environment_sha256=environment_sha256, target_sha256=target_sha256,
                        expected_runtime=expected_runtime, parts=parts)


def verify_bundle(path):
    """Re-read a written bundle and confirm every part matches its pin."""
    out = Path(path)
    document = json.loads(out.read_bytes())
    if type(document) is not dict or document.get("schema") != SCHEMA:
        raise ValueError("SAVED_GATEWAY_BUNDLE_SCHEMA_INVALID")
    for name in PARTS:
        entry = document.get(name)
        if type(entry) is not dict or set(entry) != {"path", "sha256"}:
            raise ValueError("SAVED_GATEWAY_BUNDLE_PART_INVALID")
        raw = (out.parent / entry["path"]).read_bytes()
        if _digest(raw) != entry["sha256"]:
            raise ValueError("SAVED_GATEWAY_BUNDLE_PART_CHANGED")
    return document
