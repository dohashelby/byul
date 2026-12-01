"""Scope/dispatch boundaries; no engine, AWS or synthetic MEASURED verdicts."""
from copy import deepcopy
import json
from pathlib import Path
import runpy

import pytest

from guard.adapters.engine_profiles import resolve
from guard.adapters.engine_provider import get_provider
from guard.configuration import REVIEWED_NORMAL_OPTION
from guard.executors.registry import resolve_executor, build_executor
from guard.models import load_pack
from tests.builders import environment, policy
from tools import sglang_campaign as module

PACK = load_pack(Path(__file__).resolve().parents[1] / "packs/PACK-BASELINE")


def inputs():
    spec = module.read_spec()
    envs = []
    for side in module.SIDES:
        env = environment().model_copy(deep=True)
        env.engine.name, env.engine.version = spec["engine"], spec["releases"][side]["version"]
        envs.append(env.seal())
    pol = policy(PACK.ref()).model_copy(deep=True)
    pol.scope.include = module.checks(PACK, spec)
    return spec, envs, pol.seal()


def test_44_scope_is_separate_from_existing_49_and_retains_normal_graph_check():
    from tools.campaign_config import campaign_checks
    spec = module.read_spec()
    selected = module.checks(PACK, spec)
    assert len(campaign_checks(PACK)) == 49 and len(selected) == 44
    assert "REQ-20" in selected
    assert set(campaign_checks(PACK)) - set(selected) == {"REQ-14", "REQ-16", "REQ-17", "REQ-18", "REQ-19"}
    assert "REQ-04" not in selected and "LIF-09" not in selected
    changed = deepcopy(spec)
    changed["additional_excluded"]["REQ-99"] = "unknown"
    with pytest.raises(ValueError, match="SGLANG_CAMPAIGN_SCOPE_CHANGED"):
        module.checks(PACK, changed)


@pytest.mark.parametrize("version", ["0.5.22", "0.5.23"])
def test_http_provider_does_not_admit_native_observers_or_managed_launch(version):
    provider = get_provider("sglang")
    assert provider.managed_available is False
    assert resolve_executor("response_content", "kubernetes", engine="sglang", version=version)
    consumer = build_executor("response_content", "kubernetes", {"response_content": {"target": "owned.json"},
        "_kubernetes_target_sha256": "a" * 64}, engine="sglang", version=version)
    assert consumer.cfg == {"target": "owned.json"} and consumer._expected_target_sha256 == "a" * 64
    assert resolve_executor('request_termination', 'kubernetes', engine='sglang', version=version) is not None
    with pytest.raises(ValueError, match='SGLANG_NATIVE_REQUEST_OBSERVATION_UNAVAILABLE'):
        build_executor('request_termination', 'kubernetes', {}, engine='sglang', version=version)
    assert resolve_executor('initialization', 'kubernetes', engine='sglang', version=version) is not None
    with pytest.raises(ValueError, match='SGLANG_NATIVE_INITIALIZATION_OBSERVATION_UNAVAILABLE'):
        build_executor('initialization', 'kubernetes', {}, engine='sglang', version=version)
    assert resolve('sglang', version, 'native_lifecycle').available is False
    assert not resolve("sglang", version, "response_content").runtime_qualified
    assert resolve_executor("response_content", "kubernetes", engine="sglang", version="unreviewed") is None


def test_unavailable_checks_remain_selected_with_kubernetes_not_local_fallback(tmp_path):
    spec, envs, pol = inputs()
    targets = {s: str(tmp_path / (s + ".json")) for s in module.SIDES}
    config = module.configure(PACK, spec, envs, pol, targets)
    assert config["update"][REVIEWED_NORMAL_OPTION] is True
    assert config["update"]["allowed_checks"] == module.checks(PACK, spec)
    assert len(config["executors"]) == 24 and set(config["executors"].values()) == {"kubernetes"}
    assert config["check_config"]["REQ-20"]["normal_graph_capture_only"] is True
    assert config['check_config']['LIF-14']['normal_profiler_control_only'] is True
    assert config['check_config']['OBS-04'] == {'usage_network_metadata_only': True}
    assert config['check_config']['PLT-07'] == {'owned_egress_sample_only': True}
    for cid, (_, mode) in module.SCOPED_CONSUMERS.items():
        assert all(config.get('check_config', {}).get(cid, {}).get(key) == value for key, value in mode.items())
    for side in module.SIDES:
        assert config["sides"][side]["request_termination"]["target"] == targets[side]
    assert config["update"]["mode"] == "external"
    assert module.campaign.write(config, tmp_path / "campaign.toml")


def test_all_44_scope_shape_uses_explicit_status_input_and_keeps_distinct_input_modes():
    from guard.configuration import for_side, for_check, bounded_metadata_scopes
    spec, envs, pol = inputs()
    cfg = module.configure(PACK, spec, envs, pol, {'baseline': '/EXAMPLE/baseline-target.json', 'candidate': '/EXAMPLE/candidate-target.json'})
    # Placeholder identity is used ONLY for a no-I/O shape test. It is not a
    # generated product binding, an owned recording, or runtime qualification.
    for side, digit in [('baseline', '0'), ('candidate', '1')]:
        cfg['sides'][side].setdefault('run_binding', {})['OBS-11'] = {'record_session': digit * 32}
    scopes = bounded_metadata_scopes([for_side(cfg, s) for s in module.SIDES], PACK, set(cfg['update']['allowed_checks']))
    assert len(scopes) == 2 and cfg['update']['allowed_checks'] == module.checks(PACK, spec)
    for side, env in zip(module.SIDES, envs):
        for cid, expected in [('REQ-08', 'KubernetesCandidateInputFieldsExecutor'), ('REQ-09', 'KubernetesNormalTokenInputExecutor'), ('SUP-08', 'KubernetesCandidateInputFieldsExecutor')]:
            obj = build_executor('input_validation', 'kubernetes', for_check(for_side(cfg, side), 'input_validation', cid), engine='sglang', version=env.engine.version)
            assert type(obj).__name__ == expected


@pytest.mark.parametrize('cid,option', [('OBS-04', 'local_observation_only'), ('PLT-07', 'cilium_egress_status_only')])
def test_explicit_obsolete_mode_is_rejected_instead_of_silently_removed(cid, option):
    spec, envs, pol = inputs()
    with pytest.raises(ValueError, match='SGLANG_CAMPAIGN_MODE_CONFLICT:baseline:' + cid):
        module.configure(PACK, spec, envs, pol, {s: s + '.json' for s in module.SIDES}, sides={'baseline': {'check_config': {cid: {option: True}}}})


def test_wrong_engine_scope_and_target_fail_before_any_config_is_written():
    spec, envs, pol = inputs()
    targets = {s: s + ".json" for s in module.SIDES}
    broad = pol.model_copy(deep=True)
    broad.scope.include = []
    with pytest.raises(ValueError, match="POLICY_SCOPE_MISMATCH"):
        module.configure(PACK, spec, envs, broad.seal(), targets)
    envs[1].engine.name = "vllm"
    with pytest.raises(ValueError, match="RELEASE_MISMATCH:candidate"):
        module.configure(PACK, spec, envs, pol, targets)
    spec, envs, pol = inputs()
    with pytest.raises(ValueError, match="TARGET_MISMATCH:baseline"):
        module.configure(PACK, spec, envs, pol, targets,
                         sides={"baseline": {"engine_sensor": {"target": "different.json"}}})


def test_inspection_records_static_availability_without_issuing_gpu_qualification():
    value = module.inspect(PACK, module.read_spec())
    assert value["check_count"] == 44 and value["executor_count"] == 24
    assert value["registered_check_count"] == {"baseline": 44, "candidate": 44}
    assert all(not row["runtime_qualified"] and row["execution_status"] == "NOT_RUN" for row in value["checks"])
    assert value["gpu_execution"] is False
    assert value['originally_unregistered_count'] == 24
    assert value['originally_unregistered_with_scoped_consumer'] == 24
    assert value['check_count'] - len([row for row in value['checks'] if row['originally_unregistered']]) == 20
    rows = {row['check_id']: row for row in value['checks']}
    assert rows['LIF-07']['campaign_mode'] == {'startup_admission_control_only': True}
    assert rows['OBS-09']['campaign_mode'] == {'candidate_log_integrity_only': True}
    assert rows['OBS-04']['campaign_mode'] == rows['OBS-05']['campaign_mode'] == {'usage_network_metadata_only': True}
    assert rows['PLT-07']['kubernetes_registered']['baseline'] is True
    assert rows['PLT-07']['campaign_mode'] == {'owned_egress_sample_only': True}
    assert rows['REQ-05']['campaign_mode'] == {'model_selection_candidate_only': True}
    assert rows['REQ-08']['campaign_mode'] == rows['SUP-08']['campaign_mode'] == {'input_path_candidate_only': True}
    assert rows['SUP-13']['kubernetes_registered']['baseline'] is True
    assert rows['SUP-13']['campaign_mode'] == {'template_type_candidate_only': True}
    assert all(row['whole_check_complete'] is False for row in value['checks'])


def test_explicit_side_mode_cannot_be_silently_replaced_with_the_scoped_default(tmp_path):
    spec, envs, pol = inputs()
    targets = {s: str(tmp_path / (s + '.json')) for s in module.SIDES}
    for override in ({'profiler_observation': {'normal_profiler_control_only': False}},
                     {'check_config': {'LIF-14': {'normal_profiler_control_only': False}}}):
        with pytest.raises(ValueError, match='SGLANG_CAMPAIGN_MODE_CONFLICT:baseline:LIF-14'):
            module.configure(PACK, spec, envs, pol, targets, sides={'baseline': override})


def test_inventory_hashes_actual_source_without_importing_engine_and_rejects_oversize(tmp_path):
    inventory = runpy.run_path(str(module.INVENTORY_SCRIPT))
    root = tmp_path / "sglang"
    root.mkdir()
    source = root / "launch_server.py"
    raw = b"def launch():\n    pass\n"
    source.write_bytes(raw)
    record = inventory["source_record"](root, "launch_server.py")
    assert record["sha256"] == module.sha256_hex(raw) and record["function_names"] == ["launch"]
    assert record["size"] == len(raw) and record["status"] == "READ"
    source.write_bytes(b"x" * (inventory["MAX_FILE_BYTES"] + 1))
    with pytest.raises(ValueError, match="SOURCE_SIZE_OR_TYPE"):
        inventory["source_record"](root, "launch_server.py")


def test_image_reader_finds_literal_editable_tree_without_executing_pth(tmp_path, monkeypatch):
    inventory = runpy.run_path(str(module.INVENTORY_SCRIPT))
    site = tmp_path / "site-packages"
    source = tmp_path / "source" / "sglang"
    site.mkdir()
    source.mkdir(parents=True)
    # Literal POSIX path is the image format. No import line is evaluated.
    (site / "sglang.pth").write_text("import must_never_be_imported\n" + source.parent.as_posix() + "\n", encoding="utf-8")
    monkeypatch.setattr(inventory["sysconfig"], "get_path", lambda key: str(site))
    monkeypatch.setattr(inventory["sys"], "executable", str(tmp_path / "empty" / "bin" / "python"))
    roots, candidates = inventory["installation_paths"]()
    assert roots == [str(site)]
    assert candidates == [source]
    assert "must_never_be_imported" not in inventory["sys"].modules


def test_cli_preserves_existing_outputs(tmp_path):
    output = tmp_path / "script.py"
    module.main(["inventory-script", "--out", str(output)])
    assert output.read_bytes() == module.INVENTORY_SCRIPT.read_bytes()
    with pytest.raises(SystemExit, match="OUTPUT_EXISTS"):
        module.main(["inventory-script", "--out", str(output)])


def test_summarize_preserves_not_run_and_missing_sides_without_claiming_engine_identity():
    from guard.models import Report
    spec = module.read_spec()
    rows = [{"check_id": cid, "purpose": "bounded", "area": cid.split("-")[0], "question": "test",
             "review_order": "reference_baseline_first", "applicability": "UNDETERMINED", "selected": True,
             "baseline": {"security": "FAIL", "execution_status": "NOT_RUN", "reasons": ["source missing"]},
             "candidate": None} for cid in module.checks(PACK, spec)]
    report = Report(id="RPT-SGLANG-SUMMARY-EXAMPLE", data_origin="EXAMPLE", mode="update", official=False,
                    inputs_manifest=[], pack_review_status="DRAFT", policy_status="DRAFT", by_check=rows,
                    by_purpose={}, by_area={}).seal()
    output = module.summarize(report.model_dump(mode="json"), spec, PACK)
    assert output["execution_counts"] == {"baseline": {"NOT_RUN": 44}, "candidate": {"MISSING_SIDE": 44}}
    assert output["checks"][0]["baseline"]["reasons"] == ["source missing"]
    assert output["release_identity_verified"] is False and output["official"] is False
    report.by_check.pop()
    with pytest.raises(ValueError, match="REPORT_SCOPE_MISMATCH"):
        module.summarize(report.seal().model_dump(mode="json"), spec, PACK)


@pytest.mark.parametrize("version,leak", [("0.5.22", False), ("0.5.23", False), ("0.5.23", True)])
def test_sglang_response_consumer_runs_existing_closed_http_cases(tmp_path, monkeypatch, version, leak):
    from guard.executors import kubernetes_response_content as consumer
    from guard.runtime.kubernetes_http import KubernetesHTTP, RESPONSE_CONTENT_PROFILE
    from tests.test_kubernetes_request_binding import env as binding_env, target as binding_target
    from tests.test_kubernetes_response_content import Engine, VALUES
    env = binding_env().model_copy(deep=True)
    env.engine.name, env.engine.version = "sglang", version
    env.model.id, env.model.revision = "example/sglang-model", "a" * 40
    env.model.inventory_sha256 = "b" * 64
    env = env.seal()
    target = binding_target(env)
    target.update(engine_kind="sglang", observed_version=version)
    target["engine"]["command"] = ["python3", "-m", "sglang.launch_server"]
    target["model_mapping"] = {"schema": "guard.model-request-mapping/1",
        "environment_ref": env.ref().model_dump(mode="json"), "repository_id": env.model.id,
        "revision": env.model.revision, "inventory_sha256": env.model.inventory_sha256,
        "served_model_name": "fixture-model", "host_snapshot": "/owned/model", "container_mount": "/model"}
    path = tmp_path / "target.json"
    path.write_text(json.dumps(target), encoding="utf-8")
    calls = []

    def no_cluster(*args, **kwargs):
        raise AssertionError("no engine/cluster in contract regression")

    def transport(value, bound_env, **kwargs):
        assert kwargs["profile"] == RESPONSE_CONTENT_PROFILE
        result = Engine(KubernetesHTTP(value, bound_env, duration=5, runner=no_cluster,
                                      profile=RESPONSE_CONTENT_PROFILE), leak=leak)
        calls.append(result)
        return result

    monkeypatch.setattr(consumer, "KubernetesHTTP", transport)
    executor = build_executor("response_content", "kubernetes", {"response_content": {
        "target": str(path), "endpoint": "/v1/chat/completions"}}, engine="sglang", version=version)
    draft = executor.run(PACK.checks["REQ-13"], env, VALUES, get_provider("sglang").adapter(), tmp_path / "work")
    assert calls[0].seen == ["normal", "private_system", "option:return_prompt_text",
                              "option:return_token_ids", "safe_error", "after"]
    assert draft.observations["response_coverage_complete"].value is True
    assert bool(draft.observations["response_violations"].value) is leak
