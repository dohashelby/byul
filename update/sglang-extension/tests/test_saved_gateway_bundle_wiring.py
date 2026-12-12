"""Field wiring: assemble a bundle from the six captured originals on disk."""

import importlib.util
from pathlib import Path

import pytest

SOURCE = Path(__file__).resolve().parents[1] / "src" / "guard_sglang" / "saved_gateway_bundle.py"
spec = importlib.util.spec_from_file_location("saved_gateway_bundle_wiring", SOURCE)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)

ENV = "a" * 64
TARGET = "b" * 64
RUNTIME = {"environment": "candidate", "run_id": "run-2", "observation_session_id": "sess-2",
           "target_id": "target-2", "policy_sha256": "c" * 64, "actor_sha256": "d" * 64}


def place(directory, *, skip=None):
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    for name in module.PARTS:
        if name == skip:
            continue
        (directory / (name + ".original")).write_bytes(b'{"part":"' + name.encode() + b'"}')
    return directory


def test_directory_wiring_pins_every_captured_original(tmp_path):
    place(tmp_path)
    path, digest = module.build_from_directory(tmp_path, environment_sha256=ENV,
                                               target_sha256=TARGET, expected_runtime=RUNTIME)
    assert path.name == "bundle.json" and len(digest) == 64
    module.verify_bundle(path)


def test_missing_original_names_the_part(tmp_path):
    place(tmp_path, skip="journal")
    with pytest.raises(ValueError, match="SAVED_GATEWAY_BUNDLE_PART_MISSING:journal"):
        module.build_from_directory(tmp_path, environment_sha256=ENV,
                                    target_sha256=TARGET, expected_runtime=RUNTIME)
