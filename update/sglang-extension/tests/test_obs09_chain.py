"""Exercise the saved metadata chain with bounded, synthetic records only."""

import json

import pytest

from guard.models import canonical_json, sha256_hex
from guard_sglang.cli import main
from guard_sglang.obs09_chain import CASES, STAGES, render_display, review_chain


def reference(path, content):
    raw = content if type(content) is bytes else canonical_json(content)
    path.write_bytes(raw)
    return {"path": path.name, "sha256": sha256_hex(raw)}


def fingerprint(text):
    return sha256_hex(text.encode())


def bundle(path, version, damage=None):
    scope = {key + "_sha256": fingerprint(key) for key in
             ("plan", "policy", "environment", "target", "generation", "capture_window")}
    scope.update(side={"0.5.22": "baseline", "0.5.23": "candidate"}[version],
                 version=version, attempt_id="ATTEMPT-EXAMPLE-LOGS")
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
