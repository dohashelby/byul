"""Selected transport regression using guarded C212 metadata fixtures."""

from types import SimpleNamespace

import pytest

from guard.adapters.engine_provider import get_provider
from guard.models import canonical_json, sha256_hex
from guard_sglang import response_source_collection as subject
from guard_sglang.native_b.installation import installation_contract
from test_native_c_response_installation import retained


@pytest.mark.parametrize("version", ["0.5.22", "0.5.23"])
@pytest.mark.parametrize("final_state", ["stable", "launch-changed", "helper-changed", "binding-changed"])
def test_selected_source_read_reuses_exact_recipe_and_never_promotes_changed_scope(tmp_path, monkeypatch,
                                                                                version, final_state):
    env, target, selected, recipe = retained(tmp_path, version)
    config, envelope = selected["config"], selected["envelope"]
    attempt = "ATTEMPT-EXAMPLE-response-source-cases"
    config["attempt_sha256"] = sha256_hex(attempt.encode())
    envelope["packet"]["attempt_sha256"] = config["attempt_sha256"]
    recipe = installation_contract(config)
    raw = canonical_json(envelope["packet"])
    plan_ref = env.ref()
    steps = []

    def scope(store, received_plan, side, checks, *, supported):
        assert received_plan == plan_ref and checks == supported == ("REQ-13",)
        return env, env, env

    def transport(received, expected_env, **kwargs):
        assert received is target and expected_env is env
        return SimpleNamespace(binding=target["kubernetes"], target_sha256=config["target_sha256"])

    class Reader:
        def __init__(self, connection, selected_recipe):
            assert selected_recipe["expected"]["binding_sha256"] == config["binding_sha256"]

        def launch(self, received):
            assert received is target
            current = steps.count("launch")
            steps.append("launch")
            return ("0" * 64 if current and final_state == "launch-changed" else selected["launch_argv_sha256"])

        def helper_source(self, source):
            assert source == subject._PROCESS_ASSET
            current = steps.count("helper")
            steps.append("helper")
            return ("0" * 64 if current and final_state == "helper-changed" else recipe["dependency_asset"]["sha256"])

        def _read_exact(self, source, stdin, timeout_ms, stdout_limit):
            assert source == recipe["source"] and stdin == recipe["stdin"]
            steps.append("collect")
            return {"source_sha256": sha256_hex(source), "stdin_sha256": sha256_hex(stdin),
                    "binding_before_sha256": config["binding_sha256"], "binding_after_sha256": config["binding_sha256"],
                    "stdout": raw, "exit_code": 0, "stdout_complete": True, "cleanup_complete": True}

        def binding(self, phase):
            return "0" * 64 if final_state == "binding-changed" else config["binding_sha256"]

        def finish(self):
            return envelope["transport_report"]

    monkeypatch.setattr(subject, "prepared_scope", scope)
    monkeypatch.setattr(subject, "KubernetesHTTP", transport)
    monkeypatch.setattr(subject, "_SupplyReaders", Reader)
    collect = get_provider("sglang").evidence_contract
    result = collect("sglang_owned_response_source_collect", None, plan_ref, "candidate", target,
        attempt_id=attempt, site_packages_root=config["roots"][0]["path"],
        reader_context=config["expected_context"], mount_namespace=config["expected_mount_namespace"], input_kind="EXAMPLE")
    assert steps == ["launch", "helper", "collect", "helper", "launch"]
    assert result["raw_stdout"] == raw and result["raw_stdout_sha256"] == sha256_hex(raw)
    assert not result["whole_scope_complete"]
    if final_state == "stable":
        assert result["status"] == "METADATA_MATCH"
        assert result["review"]["selected_file_metadata_match_pinned_sources"]
        assert not result["review"]["actual_loaded_response_code_verified"]
    else:
        assert result["status"] == "FINAL_BINDING_OR_ORIGINAL_UNVERIFIED"
        assert result["installation_envelope"] is None and result["review"] is None
