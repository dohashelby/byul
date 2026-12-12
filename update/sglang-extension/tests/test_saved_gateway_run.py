"""Replay run document checks (guard-sglang-saved-gateway-run/1)."""

import json
from pathlib import Path

import pytest

from guard_sglang.saved_gateway_run import build_run_document, write_run_document


def make(tmp_path, *, same_target=False):
    root = Path(tmp_path)
    root.mkdir(parents=True, exist_ok=True)
    policy = root / "policy.json"
    policy.write_bytes(b'{"kind":"POL"}')
    sides = {}
    for side in ("baseline", "candidate"):
        env = root / f"{side}-env.json"
        target = root / f"{side}-target.json"
        bundle = root / f"{side}-bundle.json"
        env.write_bytes(json.dumps({"side": side}).encode())
        target.write_bytes(json.dumps({"side": "same" if same_target else side}).encode())
        bundle.write_bytes(json.dumps({"bundle": side}).encode())
        sides[side] = {"environment": str(env), "target": str(target), "bundle": str(bundle)}
    return policy, sides


def test_run_document_pins_both_sides(tmp_path):
    policy, sides = make(tmp_path)
    document = build_run_document(policy=policy, sides=sides)
    assert document["schema"] == "guard-sglang-saved-gateway-run/1"
    assert set(document["sides"]) == {"baseline", "candidate"}
    assert all(len(document["sides"][s]["bundle_sha256"]) == 64 for s in document["sides"])
    path, sha = write_run_document(tmp_path / "run.json", policy=policy, sides=sides)
    assert path.is_file() and len(sha) == 64


def test_identical_targets_and_missing_file_are_rejected(tmp_path):
    policy, sides = make(tmp_path, same_target=True)
    with pytest.raises(ValueError, match="SAVED_GATEWAY_RUN_TARGETS_MUST_DIFFER"):
        build_run_document(policy=policy, sides=sides)

    policy, sides = make(tmp_path / "other")
    Path(sides["candidate"]["bundle"]).unlink()
    with pytest.raises(ValueError, match="SAVED_GATEWAY_RUN_FILE_MISSING:candidate"):
        build_run_document(policy=policy, sides=sides)
