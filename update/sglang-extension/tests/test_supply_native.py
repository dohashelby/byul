"""Exercise the two-release approved native scope adapter and its raw evidence."""

from copy import deepcopy

import pytest

from guard.adapters.engine_provider import get_provider
from guard.models import canonical_json, sha256_hex
from guard_sglang.native_b.artifacts import canonical
from guard_sglang.supply_native import _sampled_active_dependencies, bind_native_selection, collect_native_scope, link_record_source_execution
from test_native_b_artifacts import world as artifact_world
from test_native_b_native_scope import batch_collection, setup, source_collection
from test_native_b_record_set import package


@pytest.mark.parametrize("version", ["0.5.22", "0.5.23"])
@pytest.mark.parametrize("outcome", ["match", "unapproved", "mismatch", "unavailable", "source"])
def test_sup04_joins_only_sealed_dependencies_and_keeps_the_original(version, outcome):
    config, packet, envelope, selection, _ = setup(version)
    digest = "sha256:" + "f" * 64
    image = "example.invalid/sglang@" + digest
    proof = {"schema": "guard-node-image-proof/1", "root_digest": digest,
             "image_chain_verified": True, "snapshot_chain_verified": True,
             "live_root_mount_verified": True}
    if outcome == "unapproved":
        selection["artifacts"].pop()
    if outcome == "source":
        selection["artifacts"].append({**selection["artifacts"][0], "relative": "installed.py",
                                       "role": "source", "sha256": "b" * 64, "require_executable_mapping": False})
    approval = {**selection, "schema": "guard-sglang-sup04-native-approval/1", "image_digest": image}
    approval.pop("image_proof_sha256")
    approved = canonical_json(approval)
    bound = bind_native_selection(approved, version=version, image_digest=image, proof=proof)
    config["image_proof_sha256"] = packet["image_proof_sha256"] = sha256_hex(canonical_json(proof))
    envelope["stdin_sha256"] = sha256_hex(canonical(config))
    calls = []

    def collect(planned, *, duration):
        assert 1 <= duration <= 120 and planned["image_proof_sha256"] == config["image_proof_sha256"]
        assert planned["attempt_sha256"] == config["attempt_sha256"]
        calls.append(deepcopy(planned))
        if outcome == "unavailable":
            raise ValueError("private transport detail")
        source_file = planned["artifacts"][0]["role"] == "source"
        item = (source_collection if source_file else batch_collection)(planned)["envelope"]
        record = item["packet"]
        record["image_proof_sha256"] = planned["image_proof_sha256"]
        if outcome == "mismatch":
            record["artifacts"][0]["file"]["sha256"] = "0" * 64
            record["artifacts"][0]["declared_digest_matches"] = False
            record["all_selected_declared_digests_match"] = False
        return {"status": "COLLECTED", "raw_stdout": canonical_json(record), "artifact_envelope": item}

    review, originals = collect_native_scope(envelope, config, bound, approval_sha256=sha256_hex(approved),
                                              budget=10 if outcome == "source" else 100, collect=collect)
    assert review["collection_scope"] == "approved_selection"
    assert review["approved_selection_complete_file_bytes_match"] == (outcome in {"match", "source"})
    assert not review["approval_origin_authenticated"] and not review["whole_scope_complete"]
    assert review["independent_approval_sha256"] == sha256_hex(approved)
    assert len(calls) == (2 if outcome == "source" else int(outcome != "unapproved"))
    assert bool(review["byte_mismatches"]) == (outcome == "mismatch")
    assert bool(review["missing"]) == (outcome in {"unavailable", "unapproved"})
    if outcome in {"match", "mismatch", "source"}:
        assert review["batches"][0]["stdout_sha256"] == sha256_hex(originals[0][1])
    else:
        assert not originals
    with pytest.raises(ValueError, match="NATIVE_IMAGE_PROOF_INVALID"):
        bind_native_selection(approved, version=version, image_digest=image, proof={**proof, "root_digest": "sha256:" + "0" * 64})


@pytest.mark.parametrize("version", ["0.5.22", "0.5.23"])
@pytest.mark.parametrize("available", [True, False])
def test_record_set_provider_keeps_the_finite_collection_and_its_original(version, available):
    records = [package(version), package(version, "other", "other.so", digest="a" * 64)]
    config, _, packet, envelope = artifact_world(version)
    config["artifacts"][0]["relative"] = "lib/native.so"
    packet["artifacts"][0]["relative_sha256"] = sha256_hex(b"lib/native.so")
    packet["unselected_executable_files"][0]["path_sha256"] = sha256_hex(b"/EXAMPLE/approved/lib/other.so")
    envelope["stdin_sha256"] = sha256_hex(canonical(config))
    originals = []

    def collect(planned, *, duration):
        assert 1 <= duration <= 120 and planned["attempt_sha256"] == config["attempt_sha256"]
        if not available:
            raise OSError("EXAMPLE reader unavailable")
        selected = batch_collection(planned)["envelope"]
        selected["packet"]["unselected_executable_files"][0]["path_sha256"] = sha256_hex(b"/EXAMPLE/approved/lib/native.so")
        raw = canonical(selected["packet"])
        originals.append(raw)
        return {"status": "COLLECTED", "raw_stdout": raw, "artifact_envelope": selected}

    result, files = get_provider("sglang").evidence_contract(
        "sglang_owned_record_set_collection", records, envelope, config, budget=100, collect=collect,
    )
    assert result["declared_selected_file_comparison_complete"] is available
    assert result["selected_actual_bytes_and_sizes_match_record"] is available
    assert not result["actual_deployment_approval_verified"] and not result["whole_scope_complete"]
    sample = result["sampled_active_dependencies"]
    assert sample["mapped_path_count"] == 2
    assert sample["same_sample_comparison_complete"] is available
    assert sample["same_sample_all_record_bytes_match"] is available
    assert sample["all_runtime_dependency_loads_verified"] is False
    if available:
        assert files == [("native-scope-batch-0001.json", originals[0])]
        assert result["batches"][0]["stdout_sha256"] == sha256_hex(originals[0])
        assert len(sample["matched_approved_paths"]) == 2
    else:
        assert not files and result["batches"] == [{"batch": 1, "status": "BATCH_COLLECTION_UNVERIFIED"}]
        assert sample["approved_paths_without_current_bytes"] == [sha256_hex(b"/EXAMPLE/approved/lib/other.so")]


def test_active_mapping_mismatch_still_counts_as_compared():
    path = sha256_hex(b"/EXAMPLE/active.so")
    context = {"pid": 42}
    plan = {"probe_packet_sha256": "1" * 64, "sampled_executable_path_sha256": [path],
            "sampled_executable_file_details_omitted": 0, "unresolved": [], "scope": {"expected_context": context}}
    review = _sampled_active_dependencies({"preparation": plan, "sampled_scope_comparison_complete": True}, [{
        "selected_path_sha256": path, "context": context, "complete_file_digest_matches_record": False,
        "actual_size_matches_record": True, "packet_sha256": "2" * 64,
    }])
    assert review["same_sample_comparison_complete"] and not review["same_sample_all_record_bytes_match"]
    assert review["approved_paths_with_record_mismatch"] == [path]


@pytest.mark.parametrize("version", ["0.5.22", "0.5.23"])
@pytest.mark.parametrize("changed", [None, "worker", "file"])
def test_active_record_link_requires_the_same_worker_attempt_file_and_executed_body(version, changed):
    scope = {"version": version, "environment_sha256": "a" * 64, "target_sha256": "b" * 64,
             "binding_sha256": "c" * 64, "attempt_sha256": "d" * 64}
    context = {"pid": 41, "start_ticks": 42}
    inventory = {**scope, "roots": [{"id": "installed", "path": "/EXAMPLE"}],
                 "expected_context": context, "expected_mount_namespace": 1}
    file_sha = "e" * 64
    identity = [1, 41, 32768, 1000, 1000, 20, 0, 0, 1]
    installed = {"packet": {**scope, "source_files": [{"root": "installed", "relative_sha256": sha256_hex(b"example.py"),
                    "identity": identity, "sha256": file_sha, "approved_digest_matches": True}]},
                 "comparison": {"launch_argv_sha256": "1" * 64},
                 "packet_sha256": "2" * 64, "collection_usable": True}
    observed = {"module": "sglang.srt.example", "selected_file_root": "installed",
                "selected_file_relative_sha256": sha256_hex(b"example.py"),
                "context": {**context, "pid": 99} if changed == "worker" else context,
                "actual_python_body_return_observed": True, "selected_installed_source_digest_matches": True,
                "installed_file_sha256": file_sha, "recording_sha256": "3" * 64, "body_code_sha256": "4" * 64}
    records = {"native_scope_review": {"preparation": {"scope": inventory}},
               "file_observations": [{"selected_path_sha256": sha256_hex(b"/EXAMPLE/example.py"), "context": context,
                                       "observed_file_identity": [1, 42, *identity[2:]] if changed == "file" else identity,
                                       "complete_file_digest_matches_record": True, "actual_size_matches_record": True,
                                       "actual_complete_file_sha256": file_sha, "packet_sha256": "5" * 64}]}
    module = {"module": observed["module"], "root": "installed", "relative": "example.py"}
    capture = {"installation": installed, "observations": [observed]}
    review = link_record_source_execution(records, capture, inventory, [module])
    assert bool(review["links"]) is (changed is None)
    assert review["whole_scope_complete"] is False
    if changed is None:
        assert review["links"][0]["file_packet_sha256"] == ["5" * 64]
        assert review["links"][0]["recording_sha256"] == "3" * 64
    with pytest.raises(ValueError, match="ACTIVE_SCOPE_CHANGED"):
        link_record_source_execution(records, capture, {**inventory, "attempt_sha256": "0" * 64}, [module])
