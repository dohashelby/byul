"""Build the saved-gateway replay run document (guard-sglang-saved-gateway-run/1).

The replay executor takes one document that names, for each side, the exact
environment, target and bundle files with their canonical hashes. This module
only assembles and validates that document; it reads files and sends nothing.
"""

from pathlib import Path
import json

from guard.models import canonical_json, sha256_hex

SCHEMA = "guard-sglang-saved-gateway-run/1"
SIDES = ("baseline", "candidate")
FIELDS = {"environment", "target", "target_sha256", "bundle", "bundle_sha256"}


def _read(path):
    return Path(path).read_bytes()


def build_run_document(*, policy, sides):
    """Return the run document for `policy` and per-side file paths.

    `sides` maps each of SIDES to {"environment", "target", "bundle"} paths.
    """
    if type(sides) is not dict or set(sides) != set(SIDES):
        raise ValueError("SAVED_GATEWAY_RUN_SIDES_INVALID")
    policy_path = Path(policy)
    if not policy_path.is_file():
        raise ValueError("SAVED_GATEWAY_RUN_POLICY_MISSING")
    document = {"schema": SCHEMA, "policy": str(policy_path), "sides": {}}
    for side in SIDES:
        entry = sides[side]
        if type(entry) is not dict or set(entry) != {"environment", "target", "bundle"}:
            raise ValueError("SAVED_GATEWAY_RUN_SIDE_INVALID")
        paths = {name: Path(entry[name]) for name in entry}
        if any(not path.is_file() for path in paths.values()):
            raise ValueError("SAVED_GATEWAY_RUN_FILE_MISSING:" + side)
        target_raw = _read(paths["target"])
        bundle_raw = _read(paths["bundle"])
        document["sides"][side] = {
            "environment": str(paths["environment"]),
            "target": str(paths["target"]),
            "target_sha256": sha256_hex(canonical_json(json.loads(target_raw))),
            "bundle": str(paths["bundle"]),
            "bundle_sha256": sha256_hex(bundle_raw),
        }
    if document["sides"]["baseline"]["target_sha256"] == document["sides"]["candidate"]["target_sha256"]:
        raise ValueError("SAVED_GATEWAY_RUN_TARGETS_MUST_DIFFER")
    return document


def write_run_document(path, *, policy, sides):
    """Write the run document next to its inputs; return (path, sha256)."""
    document = build_run_document(policy=policy, sides=sides)
    body = canonical_json(document)
    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(body)
    return out, sha256_hex(body)
