"""Compare retained metadata across the four OBS-09 log stages.

This is a read-only replay of provenance references. It does not emit log
records, send requests, collect raw values, or authenticate a live producer.
"""

from html import escape
from pathlib import Path
import re

from guard.adapters.vllm_file_read_sensor import dependency
from guard.models import canonical_json, sha256_hex
from guard.runtime.bounded import strict_json

from .catalog import RELEASES
from .obs09_profile import REQUEST_ID_TRUST, profile_policy

CASES = ("before", "multiline", "cr", "crlf", "reserved", "html", "after")
STAGES = ("pre_cri", "cri", "collector", "display")
_SHA = re.compile(r"[0-9a-f]{64}")
_RUN = re.compile(r"ATTEMPT-[A-Za-z0-9][A-Za-z0-9-]{0,95}")
_LIMIT = 128 * 1024
_SCOPE_HASHES = {"plan_sha256", "policy_sha256", "environment_sha256", "target_sha256",
                 "generation_sha256", "capture_window_sha256"}
_RECORD_HASHES = {"event_hmac_sha256", "frame_sha256", "trusted_metadata_sha256"}
_TRIAL_FIELDS = {"case", "reached", "event_hmac_sha256"}
_TRIAL_OPTIONAL = {"request_sha256", "request_id_trust"}
_REQUEST_INPUTS = ("original request ID and its original log line",
    "collector item keyed by the same request", "actual display artifact for the same request",
    "approved request-ID field and trusted-field policy authority")


def _hash(value):
    return type(value) is str and _SHA.fullmatch(value) is not None


def _pinned_read(path, sha256):
    try:
        if not _hash(sha256):
            raise ValueError
        return strict_json(dependency(path, sha256), limit=_LIMIT)
    except (OSError, ValueError, TypeError):
        raise ValueError("OBS09_CHAIN_ORIGINAL_UNVERIFIED") from None


def _archive_path(root, value):
    relative = Path(value)
    if (relative.anchor or ".." in relative.parts
            or not (root / relative).resolve().is_relative_to(root)):
        raise ValueError("OBS09_CHAIN_REFERENCE_OUTSIDE_ARCHIVE")
    return root / relative


def _scope_sha(scope):
    if (type(scope) is not dict or set(scope) != _SCOPE_HASHES | {"side", "version", "attempt_id"}
            or type(scope["side"]) is not str or scope["side"] not in RELEASES
            or RELEASES[scope["side"]] != scope["version"]
            or type(scope["attempt_id"]) is not str or not _RUN.fullmatch(scope["attempt_id"])
            or any(not _hash(scope[key]) for key in _SCOPE_HASHES)):
        raise ValueError("OBS09_CHAIN_SCOPE_INVALID")
    return sha256_hex(canonical_json(scope))


def _read_stages(refs, root, scope_sha):
    if type(refs) is not dict or set(refs) != set(STAGES):
        raise ValueError("OBS09_CHAIN_STAGE_SET_INVALID")
    stages = {}
    for stage in STAGES:
        ref = refs[stage]
        if ref is None:
            stages[stage] = {}
            continue
        if (type(ref) is not dict or set(ref) != {"path", "sha256", "source_sha256"}
                or type(ref["path"]) is not str or not ref["path"] or not _hash(ref["source_sha256"])):
            raise ValueError("OBS09_CHAIN_STAGE_REFERENCE_INVALID")
        raw = _pinned_read(_archive_path(root, ref["path"]), ref["sha256"])
        if (type(raw) is not dict
                or set(raw) != {"schema", "scope_sha256", "stage", "source_sha256", "records"}
                or raw["schema"] != "guard-sglang-obs09-chain-stage/1"
                or raw["scope_sha256"] != scope_sha or raw["stage"] != stage
                or raw["source_sha256"] != ref["source_sha256"]
                or type(raw["records"]) is not list or len(raw["records"]) > 64):
            raise ValueError("OBS09_CHAIN_STAGE_SCOPE_MISMATCH")
        rows = {}
        extra = {"display_artifact_sha256", "display_roundtrip"} if stage == "display" else set()
        allowed = _RECORD_HASHES | extra | {"case", "physical_lines", "terminated"}
        for record in raw["records"]:
            if (type(record) is not dict or not allowed <= set(record) <= allowed | {"request_sha256"}
                    or record["case"] not in CASES
                    or not all(_hash(record[key]) for key in _RECORD_HASHES)
                    or type(record["physical_lines"]) is not int
                    or not 1 <= record["physical_lines"] <= 64
                    or type(record["terminated"]) is not bool
                    or "request_sha256" in record and not _hash(record["request_sha256"])
                    or stage == "display" and (not _hash(record["display_artifact_sha256"])
                                               or type(record["display_roundtrip"]) is not bool)):
                raise ValueError("OBS09_CHAIN_STAGE_RECORD_INVALID")
            rows.setdefault(record["case"], []).append(record)
        stages[stage] = rows
    return stages


def render_display(rows):
    """The package's metadata-only display for records already projected by code."""
    columns = ("case", "event_hmac_sha256", "frame_sha256", "trusted_metadata_sha256")
    body = "".join(
        "<tr>" + "".join(f"<td>{escape(row[key])}</td>" for key in columns) + "</tr>"
        for row in rows
    )
    return ("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
            "<title>SGLang log record metadata</title></head><body><table><thead>"
            "<tr><th>Case</th><th>Event reference</th><th>Frame</th><th>Trusted metadata</th></tr>"
            "</thead><tbody>" + body + "</tbody></table></body></html>").encode("utf-8")


def _verify_display(root, manifest_ref, display_rows):
    if manifest_ref is None:
        return None
    if (type(manifest_ref) is not dict or set(manifest_ref) != {"path", "sha256"}
            or type(manifest_ref["path"]) is not str or not manifest_ref["path"] or not _hash(manifest_ref["sha256"])):
        raise ValueError("OBS09_CHAIN_DISPLAY_REFERENCE_INVALID")
    path = _archive_path(root, manifest_ref["path"])
    try:
        raw = dependency(path, manifest_ref["sha256"])
    except (OSError, ValueError, TypeError):
        raise ValueError("OBS09_CHAIN_DISPLAY_ORIGINAL_UNVERIFIED") from None
    rows = [row for case in CASES for row in display_rows.get(case, ())]
    if (len(raw) > _LIMIT or raw != render_display(rows)
            or any(row["display_artifact_sha256"] != manifest_ref["sha256"] for row in rows)):
        raise ValueError("OBS09_CHAIN_DISPLAY_ORIGINAL_UNVERIFIED")
    return manifest_ref["sha256"]


def _trial_index(trials):
    if type(trials) is not list or len(trials) != len(CASES):
        raise ValueError("OBS09_CHAIN_TRIAL_INVENTORY_INVALID")
    index = {}
    used = set()
    for trial in trials:
        if (type(trial) is not dict or not _TRIAL_FIELDS <= set(trial) <= _TRIAL_FIELDS | _TRIAL_OPTIONAL
                or trial["case"] not in CASES or trial["case"] in index
                or (trial["reached"] is not None and type(trial["reached"]) is not bool)
                or ("request_sha256" in trial) != ("request_id_trust" in trial)
                or "request_sha256" in trial and not _hash(trial["request_sha256"])
                or "request_id_trust" in trial and trial["request_id_trust"] != REQUEST_ID_TRUST):
            raise ValueError("OBS09_CHAIN_TRIAL_INVALID")
        key = trial["event_hmac_sha256"]
        if trial["reached"] is True:
            if not _hash(key) or key in used:
                raise ValueError("OBS09_CHAIN_TRIAL_INVALID")
            used.add(key)
        elif key is not None:
            raise ValueError("OBS09_CHAIN_TRIAL_INVALID")
        elif "request_sha256" in trial:
            raise ValueError("OBS09_CHAIN_TRIAL_INVALID")
        index[trial["case"]] = trial
    return index


def _request_binding(trial, rows):
    """Bind one saved case to one request hash without claiming request identity."""
    trial_sha = trial.get("request_sha256")
    stage = {row["request_sha256"] for row in rows if "request_sha256" in row}
    complete = bool(rows) and all("request_sha256" in row for row in rows)
    gaps = []
    if trial_sha is None:
        gaps.append("trial_request_sha256_missing")
    if not complete:
        gaps.append("stage_request_sha256_missing")
    if len(stage) > 1:
        gaps.append("stage_request_sha256_conflict")
    if trial_sha is not None and stage and stage != {trial_sha}:
        gaps.append("trial_stage_request_sha256_mismatch")
    bound = trial_sha is not None and complete and len(stage) == 1 and stage == {trial_sha}
    return {"request_sha256": trial_sha, "request_id_trust": trial.get("request_id_trust"),
        "stage_request_sha256": sorted(stage), "trial_stage_request_bound": bound,
        "request_identity_verified": False, "required_inputs": list(_REQUEST_INPUTS),
        "gaps": gaps}


def _review_case(case, trial, stages, display_sha):
    rows = {stage: stages[stage].get(case, []) for stage in STAGES}
    missing = [stage for stage, found in rows.items() if not found]
    duplicates = [stage for stage, found in rows.items() if len(found) > 1]
    all_records = [row for found in rows.values() for row in found]
    binding = _request_binding(trial, all_records)
    result = {"case": case, "recorded_reached": trial["reached"], "missing_stages": missing,
              "duplicate_stages": duplicates, "record_correlation_verified": False,
              "boundary_preserved": None, "trusted_metadata_unchanged": None, "display_bound": None,
              "request_binding": binding,
              "same_request_original_log_collector_display_join_verified": False}
    if trial["reached"] is not True:
        result["assessment"] = ("reach_conflicts_with_stage_records" if all_records else
                                "recorded_not_reached" if trial["reached"] is False else "reach_unverified")
    elif duplicates:
        result["assessment"] = "ambiguous_stage_records"
    elif any(row["event_hmac_sha256"] != trial["event_hmac_sha256"] for row in all_records):
        result["assessment"] = "event_binding_mismatch"
    elif missing:
        result["assessment"] = "stage_evidence_missing"
    else:
        result["record_correlation_verified"] = True
        result["boundary_preserved"] = (
            len({row["frame_sha256"] for row in all_records}) == 1
            and all(row["physical_lines"] == 1 and row["terminated"] for row in all_records)
        )
        result["trusted_metadata_unchanged"] = len({row["trusted_metadata_sha256"] for row in all_records}) == 1
        result["display_bound"] = display_sha is not None and rows["display"][0]["display_roundtrip"]
        result["assessment"] = ("correspondence_verified" if result["boundary_preserved"]
                                and result["trusted_metadata_unchanged"] and result["display_bound"]
                                else "recorded_stage_correspondence_incomplete")
        result["same_request_original_log_collector_display_join_verified"] = bool(
            result["assessment"] == "correspondence_verified"
            and binding["trial_stage_request_bound"])
    return result


def review_chain(manifest, manifest_sha, *, policy_values=None):
    """Read closed metadata; keep archived byte integrity and live authority separate."""
    return _review_chain(manifest, manifest_sha, expected_scope=None, policy_values=policy_values)


def _review_chain(manifest, manifest_sha, *, expected_scope, policy_values=None):
    manifest = Path(manifest)
    value = _pinned_read(manifest, manifest_sha)
    if (type(value) is not dict or set(value) != {"schema", "scope", "trials", "stages", "display"}
            or value["schema"] != "guard-sglang-obs09-chain-input/1"):
        raise ValueError("OBS09_CHAIN_MANIFEST_INVALID")
    scope = value["scope"]
    scope_sha = _scope_sha(scope)
    if expected_scope is not None and any(scope.get(key) != item for key, item in expected_scope.items()):
        raise ValueError("OBS09_CHAIN_SELECTION_MISMATCH")
    root = manifest.resolve().parent
    stages = _read_stages(value["stages"], root, scope_sha)
    display_sha = _verify_display(root, value["display"], stages["display"])
    trials = _trial_index(value["trials"])
    cases = [_review_case(case, trials[case], stages, display_sha) for case in CASES]
    return {"schema": "guard-sglang-obs09-chain-review/1", "check_id": "OBS-09",
            "version": scope["version"], "scope_sha256": scope_sha, "manifest_sha256": manifest_sha,
            "sealed_plan_selection_matched": expected_scope is not None,
            "display_artifact_sha256": display_sha, "policy": profile_policy(policy_values),
            "cases": cases,
            "same_request_original_log_collector_display_join_verified": all(
                row["same_request_original_log_collector_display_join_verified"] for row in cases),
            "request_identity_verified": False, "approved_collector_display_profile_verified": False,
            "source_runtime_authenticated": False, "trusted_identity_verified": False,
            "new_live_observation": False, "whole_scope_complete": False}


def review_selected_chain(store, plan_ref, side, attempt_id, target_sha256, manifest, manifest_sha):
    """Bind an archive to the selected Guard plan and caller's expected target."""
    from .field_preparation import prepared_scope

    if type(attempt_id) is not str or not _RUN.fullmatch(attempt_id) or not _hash(target_sha256):
        raise ValueError("OBS09_CHAIN_SELECTION_INVALID")
    plan, policy, environment = prepared_scope(store, plan_ref, side, ("OBS-09",))
    return _review_chain(manifest, manifest_sha, policy_values=policy.values.get("OBS-09"), expected_scope={
        "plan_sha256": plan.ref().sha256, "policy_sha256": policy.ref().sha256,
        "environment_sha256": environment.ref().sha256, "version": environment.engine.version,
        "side": side, "attempt_id": attempt_id, "target_sha256": target_sha256,
    })
