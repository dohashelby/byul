"""Keep complete plan selection separate from the bounded execution path."""

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from guard.adapters.vllm_release_profiles import release_profile
from guard.collectors import lifecycle
from guard.configuration import (
    REVIEW_ALL_SELECTED, REVIEWED_NORMAL_CASES, REVIEWED_NORMAL_OPTION, REVIEWED_NORMAL_PATH_UNAVAILABLE,
    for_side, requested_input_paths, reviewed_check_settings, reviewed_dispatch_scope, reviewed_normal_executors,
)
from guard.core import run
from guard.core.execution_recipe import configuration_sha256
from guard.core.select import select
from guard.executors.base import EvidenceDraft
from guard.executors.kubernetes_request_termination import KubernetesRequestTerminationExecutor
from guard.models import DataOrigin, ExecStatus, Mode, Side, canonical_json, load_pack, new_id, sha256_hex
from guard.readiness_support import assess_check_support
from tests.builders import environment, policy
from tests.lifecycle_fixtures import external  # noqa: F401 (fixture)


EXCLUDED = {"LIF-08", "LIF-11", "REQ-14", "REQ-16", "REQ-21", "SUP-06"}


@pytest.fixture(scope="module")
def pack():
    return load_pack(Path(__file__).resolve().parents[1] / "packs/PACK-BASELINE")


def test_all_selected_dispatches_every_selected_check_to_its_own_executor_path(monkeypatch, pack):
    """2026-11-29 user decision: the campaign has no reviewed subset of selected checks."""
    active = {check.id for check in pack.active_checks()}
    assert len(active) == 69
    selected = sorted(active - EXCLUDED)
    approved = policy(pack.ref(), scope={"include": selected, "exclude": sorted(EXCLUDED)})
    environments = [environment(id="ENV-BASELINE"), environment(id="ENV-CANDIDATE")]
    plan = select(pack, environments, approved, mode=Mode.update)
    assert len(selected) == 63
    assert {item.check_id for item in plan.items if item.selected} == set(selected)
    config = {"update": {REVIEWED_NORMAL_OPTION: True, REVIEW_ALL_SELECTED: True, "allowed_checks": selected}}
    assert reviewed_dispatch_scope(config, frozenset(selected)) == frozenset(selected)
    resolved = []

    def resolution(item, *args, **kwargs):
        resolved.append(item.check_id)
        return None, "EXAMPLE_RESOLUTION_STOP"

    monkeypatch.setattr(run, "_executor_for_item", resolution)
    for side, env in zip((Side.baseline, Side.candidate), environments, strict=True):
        support = {row["check_id"]: row for row in assess_check_support(
            pack, env, approved, config, selected_check_ids=selected, managed=False)}
        resolved.clear()
        for item in plan.items:
            if not item.selected or item.check_id in REVIEWED_NORMAL_CASES:
                continue
            evd = run._run_one(None, pack.checks[item.check_id], item, env, {},
                               run.RunConfig(raw=config, attempt_id=new_id("ATTEMPT")),
                               None, None, plan, {"id": new_id("EVD"), "plan": plan.ref(), "check_id": item.check_id,
                                                  "side": side, "environment": env.ref(),
                                                  "refs": [plan.ref(), env.ref()]},
                               allowed_checks=frozenset(selected))
            assert evd.hash_ok()
            assert evd.execution.status is ExecStatus.NOT_RUN
            assert evd.execution.abort_reason == "EXAMPLE_RESOLUTION_STOP"
            assert not evd.normal_control.attempted and not any(row.attempted for row in evd.challenges)
            assert REVIEWED_NORMAL_PATH_UNAVAILABLE not in support[item.check_id]["reasons"]
        assert set(resolved) == set(selected) - REVIEWED_NORMAL_CASES.keys()


def test_staged_termination_pins_prepared_inputs_and_admits_sibling_checks(tmp_path, pack):
    selected = {check.id for check in pack.active_checks()} - EXCLUDED
    executors = {executor for executor, _ in REVIEWED_NORMAL_CASES.values()} | {"request_termination"}
    config = {
        "update": {REVIEWED_NORMAL_OPTION: True, REVIEW_ALL_SELECTED: True, "mode": "external",
                   "kubernetes_candidate_binding": "after_baseline", "allowed_checks": sorted(selected)},
        "executors": dict.fromkeys(executors, "kubernetes"),
        "check_config": {cid: settings for cid in REVIEWED_NORMAL_CASES if (settings := reviewed_check_settings(cid))},
        "sides": {},
    }
    for side in ("baseline", "candidate"):
        target = str(tmp_path / side / "target.json")
        config["sides"][side] = {name: {"target": target} for name in executors}
        directory = tmp_path / side
        directory.mkdir()
        (directory / "manifest.json").write_text(json.dumps({"side": side}, indent=2) + "\n")
        config["sides"][side]["request_termination"]["prepared"] = str(directory) + "/./manifest.json"
        side_cfg = for_side(config, side)
        assert reviewed_normal_executors(side_cfg) == executors
        assert reviewed_dispatch_scope(side_cfg, {"LIF-10", "LIF-12", "REQ-12"}) == {"LIF-10", "LIF-12", "REQ-12"}

    files = {field: deferred for field, _, deferred in requested_input_paths(config)}
    captures = {}
    configuration_sha256(config, reviewed_termination_file_hashes=captures)
    for side in ("baseline", "candidate"):
        assert files["sides", side, "request_termination", "target"] is (side == "candidate")
        assert not files["sides", side, "request_termination", "prepared"]
        manifest = tmp_path / side / "manifest.json"
        assert captures[side, str(manifest)] == sha256_hex(manifest.read_bytes())
        assert (("candidate" if side == "baseline" else "baseline"), str(manifest)) not in captures

    candidate = for_side(config, "candidate")
    settings = candidate["request_termination"]
    # Extra settings, a separate target file and either candidate binding mode no longer
    # empty the campaign; the transition still compares target contents per side.
    for accepted in ({**settings, "target": str(tmp_path / "other.json")},
                     {**settings, "retry_scope": "different-collector"}):
        candidate["request_termination"] = accepted
        assert reviewed_normal_executors(candidate) == executors
    candidate["request_termination"] = settings
    prebound = {**candidate, "update": {**candidate["update"], "kubernetes_candidate_binding": "prebound"}}
    assert reviewed_normal_executors(prebound) == executors
    # An executor without one owned `target` stays selected but leaves the staged transition.
    assert reviewed_normal_executors(
        {**candidate, "request_termination": {"prepared": settings["prepared"]}}) == executors - {"request_termination"}
    for invalid in ({**candidate, "update": {**candidate["update"], "mode": "managed"}},
                    {**candidate, "update": {**candidate["update"], "kubernetes_candidate_binding": "other"}},
                    {**candidate, "update": {**candidate["update"], "allowed_checks": ["PLT-08"]}}):
        assert reviewed_normal_executors(invalid) == set()


@pytest.mark.parametrize(("side", "version"), [(Side.baseline, "0.30.0"), (Side.candidate, "0.31.0")])
@pytest.mark.parametrize(("case", "reason"), [
    ("match", None),
    ("missing", "TERMINATION_PREPARED_UNAVAILABLE"),
    ("different-profile", "TERMINATION_PREPARED_UNAVAILABLE"),
    ("changed-target", "TERMINATION_TARGET_CHANGED"),
    ("changed-after-preflight", "EXECUTOR_FAILURE"),
])
def test_reviewed_termination_requires_the_pinned_target_and_native_recording(
        tmp_path, monkeypatch, pack, side, version, case, reason):
    env = environment(engine={"name": "vllm", "version": version, "image_digest": release_profile(version)["images"][0]},
                      model={"id": "EXAMPLE-model", "revision": "EXAMPLE-revision"})
    peer = environment(id="ENV-PEER")
    policy_values = {"termination_max_delay_ms": 1, "termination_required_scopes": ["frontend_request"]}
    approved = policy(pack.ref(), values={"LIF-10": policy_values})
    envs = [env, peer] if side is Side.baseline else [peer, env]
    plan = select(pack, envs, approved, mode=Mode.update)
    item = next(item for item in plan.items if item.check_id == "LIF-10")
    target = tmp_path / "target.json"
    target.write_bytes(canonical_json({"environment_ref": env.ref().model_dump(mode="json")}))
    target_pin = "a" * 64 if case == "changed-target" else sha256_hex(target.read_bytes())
    directory = tmp_path / "recording"
    manifest = directory / "manifest.json"
    prepared = str(directory) + "/./manifest.json"
    implementations = {"request_termination": "kubernetes"}
    attempt = new_id("ATTEMPT")
    config = run.RunConfig(executors=implementations, attempt_id=attempt,
        raw={"executors": implementations, "request_termination": {"target": str(target), "prepared": prepared},
             "update": {REVIEWED_NORMAL_OPTION: True, REVIEW_ALL_SELECTED: True}},
        kubernetes_target_pins={"request_termination": target_pin})
    loads = []
    if case == "changed-after-preflight":
        repository = Path(__file__).resolve().parents[2]
        profile = "vllm-native-lifecycle-metadata/25" if side is Side.baseline else "vllm-native-lifecycle-metadata/23"
        original = lifecycle.prepare_assets(directory, repository, profile=profile)
        replacement = tmp_path / "replacement"
        other = lifecycle.prepare_assets(replacement, repository, profile=profile)
        load = lifecycle.load_prepared
        assert load(manifest) == original and load(replacement / manifest.name) == other
        assert original["session"] != other["session"]

        def load_then_replace(path, *, expected_sha256):
            loads.append(expected_sha256)
            recording = load(path, expected_sha256=expected_sha256)
            if len(loads) == 1:
                directory.rename(tmp_path / "first-recording")
                replacement.rename(directory)
            return recording

        monkeypatch.setattr(lifecycle, "load_prepared", load_then_replace)
        monkeypatch.setattr("guard.executors.kubernetes_request_termination.KubernetesHTTP",
                            lambda *a, **kw: pytest.fail("a changed recording reached the transport"))
    elif case != "missing":
        profile = "other-sensor" if case == "different-profile" else "vllm-native-lifecycle-metadata/28"
        directory.mkdir()
        manifest.write_text(json.dumps({"profile": profile}, indent=2) + "\n")

        def load_fixture(path, *, expected_sha256):
            assert path == prepared and expected_sha256 == sha256_hex(manifest.read_bytes())
            return {"profile": profile}

        monkeypatch.setattr(lifecycle, "load_prepared", load_fixture)
    calls = []

    def example_run(self, check, bound_env, values, adapter, workdir, *, expected_prepared_sha256):
        assert self.expected_target_sha256 == target_pin == values["termination_target_sha256"]
        assert expected_prepared_sha256 == sha256_hex(manifest.read_bytes())
        assert bound_env.ref() == env.ref() and check.id == item.check_id
        calls.append(check.id)
        return EvidenceDraft(status=ExecStatus.COMPLETED, data_origin=DataOrigin.EXAMPLE,
                             normal_control={"attempted": True, "succeeded": True})

    if case != "changed-after-preflight":
        monkeypatch.setattr(KubernetesRequestTerminationExecutor, "run", example_run)
    captures = {}
    recipe = configuration_sha256(config.raw, envs, plan=plan, reviewed_termination_file_hashes=captures)
    plan = plan.model_copy(update={"inputs": plan.inputs.model_copy(update={"execution_recipe_sha256": recipe})}).seal()
    common = {"id": new_id("EVD"), "plan": plan.ref(), "check_id": item.check_id,
              "side": side, "environment": env.ref(), "refs": [plan.ref(), env.ref()]}
    evd = run._run_one(SimpleNamespace(root=tmp_path), pack.checks[item.check_id], item, env, policy_values,
                       config, object(), None, plan, common, allowed_checks={"LIF-10"}, staged_observer=True,
                       reviewed_termination_files=captures)
    receipt = tmp_path / "reviewed-normal-dispatch" / attempt / "LIF-10" / side.value
    assert evd.hash_ok()
    if case == "changed-after-preflight":
        assert evd.execution.status is ExecStatus.ABORTED and evd.execution.abort_reason == reason
        entered = json.loads((receipt / "entered.json").read_bytes())
        assert loads == [captures[side.value, str(manifest)]] * 2
        assert entered["prepared_sha256"] == loads[0] != sha256_hex(manifest.read_bytes())
        assert json.loads((receipt / "terminal.json").read_bytes())["outcome"] == "raised"
    elif reason is not None:
        assert evd.execution.status is ExecStatus.NOT_RUN and evd.execution.abort_reason == reason
        assert not calls and not receipt.exists()
    else:
        assert evd.execution.status is ExecStatus.COMPLETED and evd.data_origin is DataOrigin.EXAMPLE
        assert calls == ["LIF-10"]
        entered = json.loads((receipt / "entered.json").read_bytes())
        assert entered["target_sha256"] == target_pin and entered["execution_attempt_id"] == attempt
        assert entered["prepared_sha256"] == captures[side.value, str(manifest)]
        assert entered["side"] == side.value and entered["dispatch_kind"] == "executor"
        assert json.loads((receipt / "terminal.json").read_bytes())["outcome"] == "returned"


def test_req11_reviewed_entry_is_the_full_case_set_with_the_target_only():
    # The generated-pair-only mode can never complete REQ-11's collection (12th campaign triage).
    from guard.core.reviewed_normal_dispatch import uses_reviewed_entry
    from guard.executors.kubernetes_request_binding import NORMAL_ONLY
    assert REVIEWED_NORMAL_CASES["REQ-11"] == ("request_binding", None)
    assert reviewed_check_settings("REQ-11") == {}
    assert uses_reviewed_entry("REQ-11", {"target": "target.json"})
    assert NORMAL_ONLY not in reviewed_check_settings("REQ-11")


def test_req08_reviewed_entry_is_the_normal_reused_token_executor(pack):
    """2026-12-04: REQ-08 opens on the stock target through its own normal entry, not a registered producer."""
    from guard.configuration import NORMAL_REUSED_TOKEN_OPTION, NORMAL_REUSED_TOKEN_SCOPE_ERROR
    from guard.core.reviewed_normal_dispatch import eligible, required_input_gap, uses_reviewed_entry
    from guard.executors import registry
    from guard.executors.kubernetes_normal_reused_token import KubernetesNormalReusedTokenExecutor

    assert REVIEWED_NORMAL_CASES["REQ-08"] == ("input_validation", NORMAL_REUSED_TOKEN_OPTION)
    settings = {"target": "target.json", NORMAL_REUSED_TOKEN_OPTION: True}
    assert reviewed_check_settings("REQ-08") == {NORMAL_REUSED_TOKEN_OPTION: True}
    assert uses_reviewed_entry("REQ-08", settings) and not uses_reviewed_entry("REQ-08", {"target": "target.json"})
    check = pack.checks["REQ-08"]
    executor = registry.build_executor("input_validation", "kubernetes", {"input_validation": settings},
                                       engine="vllm", version="0.31.0")
    assert type(executor) is KubernetesNormalReusedTokenExecutor
    assert eligible(check, settings, executor)
    assert not eligible(check, {**settings, "native_input_capture": {}}, executor)
    assert required_input_gap(check, None, {}, executor, "0" * 64) is None
    # The two normal options never meet in one section; neither may a lab or record attestation request.
    for cfg in ({"input_validation": {**settings, "normal_token_input_only": True}},
                {"input_validation": settings, "lab_activation": {"x": 1}},
                {"input_validation": settings, "record_attestation": "x"}):
        with pytest.raises(ValueError, match=f"^{NORMAL_REUSED_TOKEN_SCOPE_ERROR}$"):
            registry.build_executor("input_validation", "kubernetes", cfg, engine="vllm", version="0.31.0")


def test_req19_reviewed_entry_is_the_normal_kernel_shape_executor(pack):
    """2026-12-04: REQ-19 opens on the stock target through its own normal entry (REQ-20 precedent)."""
    from guard.configuration import (NORMAL_GRAPH_CAPTURE_OPTION, NORMAL_KERNEL_SHAPE_OPTION,
                                     NORMAL_KERNEL_SHAPE_SCOPE_ERROR)
    from guard.core.reviewed_normal_dispatch import eligible, required_input_gap, uses_reviewed_entry
    from guard.executors import registry
    from guard.executors.kubernetes_normal_kernel_shape import KubernetesNormalKernelShapeExecutor

    assert REVIEWED_NORMAL_CASES["REQ-19"] == ("engine_sensor", NORMAL_KERNEL_SHAPE_OPTION)
    settings = {"target": "target.json", NORMAL_KERNEL_SHAPE_OPTION: True}
    assert reviewed_check_settings("REQ-19") == {NORMAL_KERNEL_SHAPE_OPTION: True}
    assert uses_reviewed_entry("REQ-19", settings) and not uses_reviewed_entry("REQ-19", {"target": "target.json"})
    check = pack.checks["REQ-19"]
    executor = registry.build_executor("engine_sensor", "kubernetes", {"engine_sensor": settings},
                                       engine="vllm", version="0.31.0")
    assert type(executor) is KubernetesNormalKernelShapeExecutor
    assert eligible(check, settings, executor)
    assert not eligible(check, {**settings, "manifest": "manifest.json"}, executor)
    assert required_input_gap(check, None, {}, executor, "0" * 64) is None
    # The REQ-20 option never meets it in one section; neither may a lab or record attestation request.
    for cfg in ({"engine_sensor": {**settings, NORMAL_GRAPH_CAPTURE_OPTION: True}},
                {"engine_sensor": settings, "lab_activation": {"x": 1}},
                {"engine_sensor": settings, "record_attestation": "x"}):
        with pytest.raises(ValueError, match=f"^{NORMAL_KERNEL_SHAPE_SCOPE_ERROR}$"):
            registry.build_executor("engine_sensor", "kubernetes", cfg, engine="vllm", version="0.31.0")


@pytest.mark.parametrize("check_id", ["PLT-01", "PLT-04"])
def test_plt_worker_probe_manifest_is_an_optional_reviewed_input_file(pack, external, check_id):
    """PLT-01·PLT-04 may carry the prepared owned worker probe; nothing else may."""
    from guard.collectors import worker_security
    from guard.configuration import REVIEWED_OPTIONAL_FILES
    from guard.core.reviewed_normal_dispatch import eligible, required_input_gap, uses_reviewed_entry
    from guard.executors.kubernetes_container_config import KubernetesContainerConfigExecutor
    from guard.executors.kubernetes_credential_exposure import KubernetesCredentialExposureExecutor

    candidates = ["/run/secrets/byul-canary", "/var/run/secrets/kubernetes.io/serviceaccount/token"]
    worker_security.prepare_assets(external / "worker", Path(__file__).resolve().parents[2],
                                   credential_paths=candidates, sentinel_paths=["/guard-security-denied"],
                                   expected_ranks=[0], permission_paths=["/", "/cache"])
    manifest = str(external / "worker/manifest.json")
    assert REVIEWED_OPTIONAL_FILES[check_id] == "worker_prepared"
    cls = KubernetesContainerConfigExecutor if check_id == "PLT-01" else KubernetesCredentialExposureExecutor
    check = pack.checks[check_id]
    for settings in ({"target": "target.json"}, {"target": "target.json", "worker_prepared": manifest}):
        executor = cls(dict(settings))
        assert uses_reviewed_entry(check_id, settings) and eligible(check, settings, executor)
        values = {"credential_candidate_paths": candidates} if check_id == "PLT-04" else {}
        assert required_input_gap(check, None, values, executor, "0" * 64) is None
    for broken in ({"target": "target.json", "worker_prepared": ""}, {"target": "target.json", "worker_prepared": None},
                   {"target": "target.json", "manifest": manifest}):
        assert not eligible(check, broken, cls(dict(broken)))
    executor = cls({"target": "target.json", "worker_prepared": str(external / "missing.json")})
    assert required_input_gap(check, None, {}, executor, "0" * 64) == "WORKER_SECURITY_PREPARED_INVALID"
    if check_id == "PLT-04":
        executor = cls({"target": "target.json", "worker_prepared": manifest})
        assert (required_input_gap(check, None, {"credential_candidate_paths": candidates[:1]}, executor, "0" * 64)
                == "WORKER_SECURITY_CREDENTIAL_PATHS_MISMATCH")
    # SUP-04 shares the executor but never the optional worker file.
    assert "SUP-04" not in REVIEWED_OPTIONAL_FILES
