"""Round-trip the official sensor assets for the next owned deployment."""
from hashlib import sha256
import json
from pathlib import Path
import stat

import pytest

from guard.collectors.lifecycle import load_prepared
from guard.executors.kubernetes_observation_identity import KubernetesObservationIdentityExecutor
from guard.executors.kubernetes_profiler_observation import KubernetesProfilerObservationExecutor
from guard.executors.kubernetes_request_attempts import KubernetesRequestAttemptsExecutor
from guard.executors.kubernetes_request_termination import KubernetesRequestTerminationExecutor
from guard.models import canonical_json
import cloud_native_assets as probe


REPO = Path(__file__).resolve().parents[3]


@pytest.mark.parametrize(("version", "count", "missing_checks"), [
    ("0.30.0", 5, {"REQ-12", "OBS-02"}), ("0.31.0", 7, set()),
])
def test_actual_product_packages_for_independent_owned_boots(tmp_path, version, count, missing_checks):
    output = tmp_path / version
    receipt = probe.prepare(REPO, output, version=version)
    assert json.loads((output / "preparation-receipt.json").read_bytes()) == receipt
    assert not receipt["engine_started"] and not receipt["target_bound"] and not receipt["installed_image_verified"]
    assert not receipt["product_execution_performed"]
    assert set(receipt["checks"]) == set(probe.CHECKS)
    assert {check for check, record in receipt["checks"].items() if record["missing_assets"]} == missing_checks
    assert all(not record["preparation_errors"] for record in receipt["checks"].values())
    sessions = set()
    for check, record in receipt["checks"].items():
        for role, bundle in record["bundles"].items():
            path = Path(bundle["manifest"])
            installed = load_prepared(path)
            session = bundle["session"]
            assert installed["profile"] == probe.PROFILES[version][check][role]
            assert installed["public_commit"] == probe.COMMITS[version]
            assert bundle["manifest_sha256"] == sha256(canonical_json(installed)).hexdigest()
            assert bundle["manifest_file_sha256"] == sha256(path.read_bytes()).hexdigest()
            assert installed["session"] == session and session not in sessions
            sessions.add(session)
            assert sorted(installed["assets"]) == bundle["installation_assets"]
            assert {"sitecustomize.py", "settings.json", "guard_lifecycle_sensor.py"} <= set(installed["assets"])
            deploy = bundle["deployment"]
            assert deploy["separate_fresh_owned_lab_pod"]
            assert [mount["read_only"] for mount in deploy["mounts"][:2]] == [True, False]
            assert (path.parent / "data").is_dir()
            assert (Path(deploy["mounts"][1]["local_path"]) / session).is_dir()
            assert deploy["writable_session_path"].endswith(session)
            if check == "LIF-14" or role == "profiler_prepared":
                assert (Path(deploy["mounts"][2]["local_path"]) / session).is_dir()
                assert deploy["torch_profiler_trace_path"] == f"/guard-profiler-traces/{session}"
            if bundle["contains_private_request_binding_key"]:
                assert stat.S_IMODE((path.parent / "request-binding-key.json").stat().st_mode) == 0o600
            assert not installed["engine_started"] and not installed["product_connected"]
    assert len(sessions) == count


def test_selected_profiles_remain_accepted_by_original_consumers():
    for version, choices in probe.PROFILES.items():
        assert choices["LIF-10"]["prepared"] in KubernetesRequestTerminationExecutor.supported_native_profiles
        if choices["REQ-12"]:
            assert choices["REQ-12"]["prepared"] in KubernetesRequestAttemptsExecutor.supported_native_profiles
        obs = choices["OBS-02"]
        assert obs["profiler_prepared"] in KubernetesProfilerObservationExecutor.supported_native_profiles
        if "identity_prepared" in obs:
            assert obs["identity_prepared"] in KubernetesObservationIdentityExecutor.supported_native_profiles
    assert probe.PROFILE_GAPS[("0.30.0", "LIF-10")]


def test_existing_output_is_never_overwritten(tmp_path):
    output = tmp_path / "existing"
    output.mkdir()
    marker = output / "evidence.json"
    marker.write_bytes(b"preserve")
    with pytest.raises(ValueError, match="new directory"):
        probe.prepare(REPO, output, version="0.30.0", checks=("LIF-03",))
    assert marker.read_bytes() == b"preserve"


def test_asset_preparation_protects_source_checkout():
    target = REPO / "unused-native-assets"
    with pytest.raises(ValueError, match="outside source"):
        probe.prepare(REPO, target, version="0.31.0", checks=("LIF-04",))
    assert not target.exists()
