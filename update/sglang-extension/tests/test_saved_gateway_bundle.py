"""Local checks for the saved-gateway bundle assembler (no engine, no store).

The extension is also installed editable in this environment, and that import
hook takes precedence over PYTHONPATH. Load the module under test from its file
path so the working copy is what gets checked.
"""

import importlib.util
import json
from pathlib import Path

import pytest

SOURCE = Path(__file__).resolve().parents[1] / "src" / "guard_sglang" / "saved_gateway_bundle.py"
spec = importlib.util.spec_from_file_location("saved_gateway_bundle_under_test", SOURCE)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)

PARTS = module.PARTS
build_bundle = module.build_bundle
verify_bundle = module.verify_bundle
write_bundle = module.write_bundle

ENV = "a" * 64
TARGET = "b" * 64
RUNTIME = {"environment": "baseline", "run_id": "run-1", "observation_session_id": "sess-1",
           "target_id": "target-1", "policy_sha256": "c" * 64, "actor_sha256": "d" * 64}


def parts():
    return {name: ("{\"name\":\"" + name + "\"}").encode() for name in PARTS}


def test_bundle_pins_every_part_and_round_trips(tmp_path):
    body, digest = build_bundle(environment_sha256=ENV, target_sha256=TARGET,
                                expected_runtime=RUNTIME, parts=parts())
    document = json.loads(body)
    assert document["schema"] == "guard-saved-gateway-normal-originals/1"
    assert set(document) == {"schema", "environment_sha256", "target_sha256",
                             "expected_runtime", *PARTS}
    assert all(document[name]["sha256"] for name in PARTS)
    assert len(digest) == 64

    path, written = write_bundle(tmp_path, environment_sha256=ENV, target_sha256=TARGET,
                                 expected_runtime=RUNTIME, parts=parts())
    assert written == digest
    verify_bundle(path)


def test_missing_part_and_bad_runtime_are_rejected():
    incomplete = parts()
    incomplete.pop("journal")
    with pytest.raises(ValueError, match="SAVED_GATEWAY_BUNDLE_PART_INVALID"):
        build_bundle(environment_sha256=ENV, target_sha256=TARGET,
                     expected_runtime=RUNTIME, parts=incomplete)
    with pytest.raises(ValueError, match="SAVED_GATEWAY_BUNDLE_RUNTIME_INVALID"):
        build_bundle(environment_sha256=ENV, target_sha256=TARGET,
                     expected_runtime={"environment": "baseline"}, parts=parts())
    with pytest.raises(ValueError, match="SAVED_GATEWAY_BUNDLE_HASH_INVALID"):
        build_bundle(environment_sha256="not-a-hash", target_sha256=TARGET,
                     expected_runtime=RUNTIME, parts=parts())


def test_changed_part_after_write_is_detected(tmp_path):
    path, _ = write_bundle(tmp_path, environment_sha256=ENV, target_sha256=TARGET,
                           expected_runtime=RUNTIME, parts=parts())
    (Path(tmp_path) / "wire.original").write_bytes(b"{\"tampered\":true}")
    with pytest.raises(ValueError, match="SAVED_GATEWAY_BUNDLE_PART_CHANGED"):
        verify_bundle(path)
