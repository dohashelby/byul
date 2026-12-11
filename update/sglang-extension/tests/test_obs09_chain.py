"""Exercise the saved metadata chain with bounded, synthetic records only."""

import json
from pathlib import Path

import pytest

from guard.core.select import select
from guard.models import Mode, Ref, canonical_json, load_pack, sha256_hex
from guard.store import Store
from guard.store.packs import put_pack
from guard_sglang.cli import main
from guard_sglang.obs09_chain import CASES, STAGES, render_display, review_chain
from tests.builders import environment, policy


def reference(path, content):
    raw = content if type(content) is bytes else canonical_json(content)
    path.write_bytes(raw)
    return {"path": path.name, "sha256": sha256_hex(raw)}


def fingerprint(text):
    return sha256_hex(text.encode())


def bundle(path, version, damage=None, scope_overrides=None):
    scope = {key + "_sha256": fingerprint(key) for key in
             ("plan", "policy", "environment", "target", "generation", "capture_window")}
    scope.update(side={"0.5.22": "baseline", "0.5.23": "candidate"}[version],
                 version=version, attempt_id="ATTEMPT-EXAMPLE-LOGS")
    scope.update(scope_overrides or {})
    scope_sha = sha256_hex(canonical_json(scope))
    common = [{"case": case, "event_hmac_sha256": fingerprint("event/" + case),
               "frame_sha256": fingerprint("frame/" + case),
               "trusted_metadata_sha256": fingerprint("trusted/" + case),
               "physical_lines": 1, "terminated": True} for case in CASES]
    trials = [{"case": row["case"], "reached": True, "event_hmac_sha256": row["event_hmac_sha256"]} for row in common]
    if damage == "not-reached":
        trials[0].update(reached=False, event_hmac_sha256=None)
    if damage == "unknown-reach":
        trials[0].update(reached=None, event_hmac_sha256=None)
    for attempt in trials:
        if attempt["reached"] is not True:
            common = [row for row in common if row["case"] != attempt["case"]]
    display_bytes = render_display(common)
    if damage == "display-bytes":
        display_bytes += b"\n"
    display = reference(path / "display.html", display_bytes)
    stages = {}
    for stage in STAGES:
        rows = [dict(row) for row in common]
        if stage == "cri" and damage == "missing":
            rows.pop(0)
        elif stage == "collector" and damage == "duplicate":
            rows.append(rows[0])
        elif stage == "collector" and damage == "event":
            rows[0]["event_hmac_sha256"] = fingerprint("another event")
        elif stage == "cri" and damage == "physical-lines":
            rows[0]["physical_lines"] = 2
        elif stage == "pre_cri" and damage == "trust-metadata":
            rows[0]["trusted_metadata_sha256"] = fingerprint("changed metadata")
        if stage == "display":
            for row in rows:
                row.update(display_roundtrip=True, display_artifact_sha256=display["sha256"])
        source = fingerprint("source/" + stage)
        stage_scope = fingerprint("another scope") if stage == "cri" and damage == "foreign-scope" else scope_sha
        raw = {"schema": "guard-sglang-obs09-chain-stage/1", "stage": stage, "scope_sha256": stage_scope,
               "source_sha256": source, "records": rows}
        stages[stage] = {**reference(path / (stage + ".json"), raw), "source_sha256": source}
    value = {"schema": "guard-sglang-obs09-chain-input/1", "scope": scope, "trials": trials,
             "stages": stages, "display": display}
    return reference(path / "manifest.json", value)


@pytest.mark.parametrize("version", ["0.5.22", "0.5.23"])
def test_cli_replays_explicitly_saved_cases_with_no_live_claim(tmp_path, version):
    manifest = bundle(tmp_path, version)
    output = tmp_path / "review.json"
    main(["review-obs09-chain", "--manifest", str(tmp_path / manifest["path"]), "--manifest-sha256", manifest["sha256"],
          "--out", str(output)])
    receipt = json.loads(output.read_bytes())
    assert receipt["version"] == version
    assert [row["case"] for row in receipt["cases"]] == list(CASES)
    assert all(row["assessment"] == "correspondence_verified" for row in receipt["cases"])
    assert not receipt["source_runtime_authenticated"] and not receipt["trusted_identity_verified"]
    assert not receipt["whole_scope_complete"] and not receipt["new_live_observation"]


@pytest.mark.parametrize("version,side", [("0.5.22", "baseline"), ("0.5.23", "candidate")])
def test_selected_log_archive_rejects_a_different_target(tmp_path, version, side):
    pack = load_pack(Path(__file__).resolve().parents[2] / "packs" / "PACK-BASELINE")
    rule = policy(pack.ref(), scope={"include": ["OBS-09"]}, values={"OBS-09": {
        "collector_profile": "example", "required_trusted_fields": ["logger"],
        "client_request_id_trust": "untrusted",
    }})
    baseline = environment(id="ENV-BASELINE", engine={"name": "sglang", "version": "0.5.22"})
    candidate = environment(id="ENV-CANDIDATE", engine={"name": "sglang", "version": "0.5.23"})
    plan = select(pack, [baseline, candidate], rule, mode=Mode.update)
    store = Store(tmp_path / "store")
    put_pack(store, pack.path)
    store.put_many([baseline, candidate, rule, plan])
    chosen = baseline if side == "baseline" else candidate
    manifest = bundle(tmp_path, version, scope_overrides={
        "plan_sha256": plan.ref().sha256, "policy_sha256": rule.ref().sha256,
        "environment_sha256": chosen.ref().sha256,
    })
    plan_path = tmp_path / "plan.json"
    reference(plan_path, plan.ref().model_dump(mode="json"))
    args = ["review-obs09-chain", "--manifest", str(tmp_path / manifest["path"]),
            "--manifest-sha256", manifest["sha256"], "--store", str(store.root),
            "--plan-ref", str(plan_path), "--side", side, "--attempt-id", "ATTEMPT-EXAMPLE-LOGS"]
    output = tmp_path / "selected-review.json"
    main([*args, "--target-sha256", fingerprint("target"), "--out", str(output)])
    result = json.loads(output.read_bytes())
    assert result["sealed_plan_selection_matched"] and not result["source_runtime_authenticated"]
    with pytest.raises(ValueError, match="CHAIN_SELECTION_MISMATCH"):
        main([*args, "--target-sha256", fingerprint("different target"),
              "--out", str(tmp_path / "mismatched-review.json")])


@pytest.mark.parametrize("include_native", [False, True])
def test_publish_archive_seals_paired_evidence_and_guard_results_without_live_qualification(
    tmp_path, monkeypatch, include_native,
):
    from guard_sglang import log_native_pod
    from guard_sglang.obs09_archive import publish_archive
    from guard_sglang.obs09_review import review_evidence

    pack = load_pack(Path(__file__).resolve().parents[2] / "packs" / "PACK-BASELINE")
    rule = policy(pack.ref(), scope={"include": ["OBS-09"]}, values={"OBS-09": {
        "collector_profile": "example", "required_trusted_fields": ["logger"],
        "client_request_id_trust": "untrusted",
    }})
    envs = [environment(id=f"ENV-{side.upper()}", engine={"name": "sglang", "version": version})
            for side, version in (("baseline", "0.5.22"), ("candidate", "0.5.23"))]
    plan = select(pack, envs, rule, mode=Mode.update)
    store = Store(tmp_path / "store")
    put_pack(store, pack.path)
    store.put_many([*envs, rule, plan])
    inputs = {}
    for side, env in zip(("baseline", "candidate"), envs, strict=True):
        directory = tmp_path / side
        directory.mkdir()
        manifest = bundle(directory, env.engine.version, scope_overrides={
            "plan_sha256": plan.ref().sha256, "policy_sha256": rule.ref().sha256,
            "environment_sha256": env.ref().sha256,
        })
        inputs[side] = {"target_sha256": fingerprint("target"), "manifest": f"{side}/{manifest['path']}",
                        "manifest_sha256": manifest["sha256"]}
    native_calls = []
    if include_native:
        for side in inputs:
            inputs[side]["native_original"] = {
                "directory": f"{side}/native",
                "binding_sha256": fingerprint(f"{side}/binding"),
                "manifest_sha256": fingerprint(f"{side}/native"),
            }

        def replay(current_store, plan_ref, side, directory, **scope):
            assert current_store is store and plan_ref == plan.ref()
            assert directory == tmp_path / side / "native"
            assert scope == {
                "attempt_id": "ATTEMPT-EXAMPLE-LOGS",
                "target_sha256": fingerprint("target"),
                "binding_sha256": fingerprint(f"{side}/binding"),
                "manifest_sha256": fingerprint(f"{side}/native"),
            }
            native_calls.append(side)
            return {
                "native_original_manifest_sha256": scope["manifest_sha256"],
                "native_collection_usable": side == "candidate",
                "gaps": ["log_transport_incomplete"] if side == "baseline" else [],
            }

        monkeypatch.setattr(log_native_pod, "replay_selected_log_original", replay)
        outside = {**inputs, "candidate": {**inputs["candidate"],
                   "native_original": {**inputs["candidate"]["native_original"], "directory": "../foreign"}}}
        with pytest.raises(ValueError, match="CHAIN_REFERENCE_OUTSIDE_ARCHIVE"):
            publish_archive(store, plan.ref(), "ATTEMPT-EXAMPLE-LOGS", outside, root=tmp_path)
        assert store.find_latest("EVD", lambda item: item.plan == plan.ref()) == []
        native_calls.clear()
    result = publish_archive(store, plan.ref(), "ATTEMPT-EXAMPLE-LOGS", inputs, root=tmp_path)
    assert native_calls == (["baseline", "candidate"] if include_native else [])
    report = store.resolve(Ref.model_validate(result["report"]))
    assert report.execution_attempt_id == "ATTEMPT-EXAMPLE-LOGS"
    evidence = [store.resolve(Ref.model_validate(ref)) for ref in result["evidence"]]
    assert len(evidence) == len(result["results"]) == 2
    assert all(item.execution.status.value == "ABORTED" and item.data_origin.value == "EXAMPLE" for item in evidence)
    assert all(item.artifacts[0].name == "obs09-archive-review.json" for item in evidence)
    assert all(store.resolve(Ref.model_validate(ref)).verdicts.security.value != "PASS" for ref in result["results"])
    for item in evidence:
        review = review_evidence(Store.read_only(store.root), item.ref())
        assert review["source_projection_sha256"] == item.artifacts[0].sha256
        assert review["archive"]["sealed_plan_selection_matched"]
        native = review["archive"].get("native_original")
        if include_native:
            assert native == {
                "manifest_sha256": fingerprint(f"{item.side.value}/native"),
                "binding_sha256": fingerprint(f"{item.side.value}/binding"),
                "native_collection_usable": item.side.value == "candidate",
                "gaps": ["log_transport_incomplete"] if item.side.value == "baseline" else [],
                "same_event_correlation_verified": False,
                "producer_authenticated": False,
            }
        else:
            assert native is None
        assert not review["whole_scope_complete"] and not review["new_live_observation"]
    assert publish_archive(store, plan.ref(), "ATTEMPT-EXAMPLE-LOGS", inputs, root=tmp_path) == result
    outside = {**inputs, "baseline": {**inputs["baseline"],
               "manifest": str(tmp_path / inputs["baseline"]["manifest"])}}
    with pytest.raises(ValueError, match="CHAIN_REFERENCE_OUTSIDE_ARCHIVE"):
        publish_archive(store, plan.ref(), "ATTEMPT-EXAMPLE-DISALLOWED", outside, root=tmp_path)


@pytest.mark.parametrize("damage,assessment,field,expected", [
    ("missing", "stage_evidence_missing", "missing_stages", ["cri"]),
    ("duplicate", "ambiguous_stage_records", "duplicate_stages", ["collector"]),
    ("event", "event_binding_mismatch", "record_correlation_verified", False),
    ("physical-lines", "recorded_stage_correspondence_incomplete", "boundary_preserved", False),
    ("trust-metadata", "recorded_stage_correspondence_incomplete", "trusted_metadata_unchanged", False),
    ("not-reached", "recorded_not_reached", "recorded_reached", False),
    ("unknown-reach", "reach_unverified", "recorded_reached", None),
])
def test_mismatched_or_missing_metadata_leaves_exact_partial_outcome(tmp_path, damage, assessment, field, expected):
    manifest = bundle(tmp_path, "0.5.23", damage)
    result = review_chain(tmp_path / manifest["path"], manifest["sha256"])
    before = result["cases"][0]
    assert before["assessment"] == assessment
    assert before[field] == expected
    assert all(row["assessment"] == "correspondence_verified" for row in result["cases"][1:])


@pytest.mark.parametrize("damage,error", [
    ("foreign-scope", "STAGE_SCOPE_MISMATCH"),
    ("display-bytes", "DISPLAY_ORIGINAL_UNVERIFIED"),
    ("changed-sha", "CHAIN_ORIGINAL_UNVERIFIED"),
])
def test_wrong_original_or_scope_is_rejected(tmp_path, damage, error):
    manifest = bundle(tmp_path, "0.5.22", damage)
    if damage == "changed-sha":
        with (tmp_path / "cri.json").open("ab") as stream:
            stream.write(b"\n")
    with pytest.raises(ValueError, match=error):
        review_chain(tmp_path / manifest["path"], manifest["sha256"])
