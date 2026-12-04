"""Exercise the two-release approved native scope adapter and its raw evidence."""

from copy import deepcopy

import pytest

from guard.models import canonical_json, sha256_hex
from guard_sglang.native_b.artifacts import canonical
from guard_sglang.supply_native import bind_native_selection, collect_native_scope
from test_native_b_native_scope import batch_collection, setup, source_collection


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
