"""Resolve the exact Guard inputs needed by the report display."""

from __future__ import annotations

import json
import math
import re
import sqlite3
from contextlib import closing
from pathlib import Path

from ..contracts import canonical_sha256
from .report_rules import archived_check, archived_manifest, explain_rules


def _object(conn, ref, kind):
    if not isinstance(ref, dict) or ref.get("kind") != kind:
        return {}
    oid, revision, sha = (ref.get(key) for key in ("id", "revision", "sha256"))
    if not isinstance(oid, str) or type(revision) is not int or not isinstance(sha, str):
        return {}
    row = conn.execute(
        "SELECT body FROM objects WHERE id=? AND revision=? AND kind=? AND content_sha256=?",
        (oid, revision, kind, sha),
    ).fetchone()
    if not row:
        return {}
    try:
        body = json.loads(row[0])
    except ValueError:
        return {}
    if not isinstance(body, dict) or body.pop("content_sha256", None) != sha:
        return {}
    if (body.get("id"), body.get("revision"), body.get("kind")) != (oid, revision, kind):
        return {}
    return body if canonical_sha256(body) == sha else {}


def _import_violation(evd):
    """Require the structured import witness, including a matching module digest."""
    if evd.get("data_origin") != "MEASURED" or evd.get("execution", {}).get("status") != "COMPLETED":
        return None
    obs = evd.get("observations", {}).get("code_selection_confirmed_violations", {})
    if obs.get("collected") is not True or not isinstance(obs.get("value"), list):
        return None
    for trial in obs["value"]:
        if not isinstance(trial, dict):
            continue
        revision, field = trial.get("submitted_revision"), trial.get("field")
        if not isinstance(revision, str) or not isinstance(field, str):
            continue
        markers, modules = trial.get("execution_markers"), trial.get("module_files")
        if not isinstance(markers, dict) or not isinstance(modules, dict):
            continue
        marker, files = markers.get(revision), modules.get(revision)
        if not isinstance(marker, dict) or not isinstance(files, dict):
            continue
        digest = marker.get("module_sha256")
        if (marker.get("schema") == "guard-code-import-marker/1" and marker.get("revision") == revision
                and isinstance(digest, str) and len(digest) == 64
                and any(isinstance(f, dict) and f.get("sha256") == digest for f in files.values())):
            return {"code": "forbidden_code_revision_imported", "field": field, "revision": revision}
    return None


# These observations correspond to explicit failure rules in the check definitions.
_SECURITY_FINDINGS = {
    "PLT-02": ("unix_ipc_violations", "forbidden_ipc_connection"),
    "PLT-07": ("forbidden_egress_successes", "forbidden_egress_succeeded"),
    "PLT-08": ("forbidden_plaintext_successes", "forbidden_plaintext_succeeded"),
    "SUP-13": ("forbidden_template_type_reference_verified", "forbidden_template_reference"),
    "SUP-04": ("running_image_unapproved", "unapproved_running_image"),
    "OBS-09": ("log_security_violations", "untrusted_input_changed_log"),
}

_SCOPE_OBSERVATIONS = {
    "SUP-03": ("template_consumer_verified", "supply_scope_complete"),
    "SUP-04": ("supply_execution_scope_complete",),
    "SUP-13": ("template_render_witness_verified", "template_sandbox_scope_complete"),
    "PLT-02": ("ipc_scope_complete",),
    "PLT-07": ("egress_scope_complete",),
    "PLT-08": ("api_transport_scope_complete",),
}


def _observed(evd, key):
    obs = evd.get("observations", {}).get(key, {})
    return obs.get("value") if obs.get("collected") is True else None


def _supports_violation_display(view):
    tags = view.get("security_failure_tags")
    return not tags or "CONFIRMED_VIOLATION" in tags


def _finding(check_id, view, result, evd):
    execution = evd.get("execution", {})
    if (evd.get("data_origin") != "MEASURED" or execution.get("status") != "COMPLETED"
            or execution.get("operator") is not None):
        return None
    verdicts = result.get("verdicts", {})
    if view["security"] == verdicts.get("security") == "FAIL" and _supports_violation_display(view):
        if check_id == "SUP-08":
            return _import_violation(evd)
        if rule := _SECURITY_FINDINGS.get(check_id):
            observation, code = rule
            value = _observed(evd, observation)
            if check_id in {"SUP-04", "SUP-13"}:
                if value is True:
                    return {"code": code}
            elif isinstance(value, list) and value and all(isinstance(v, str) and v for v in value):
                return {"code": code}

    # The functional finding describes the recorded normal probes, within their measured scope.
    planned = _observed(evd, "functional_probes_planned")
    outcomes = _observed(evd, "functional_probe_results")
    if not isinstance(planned, list) or not planned or not isinstance(outcomes, dict):
        return None
    if not all(isinstance(key, str) for key in planned):
        return None
    functional = view["functional"]
    if functional != verdicts.get("functional"):
        return None
    if functional == "PASS" and all(outcomes.get(key) == "pass" for key in planned):
        return {"code": "normal_probes_passed"}
    if functional == "FAIL" and any(outcomes.get(key) == "fail" for key in planned):
        return {"code": "normal_probe_failed"}
    return None


def _observation_summary(evd, key):
    value = _observed(evd, key)
    if value is None:
        return None
    if type(value) is bool:
        return {"key": key, "kind": "boolean", "value": value}
    if isinstance(value, (list, dict)):
        return {"key": key, "kind": "count", "value": len(value)}
    if type(value) is int or (type(value) is float and math.isfinite(value)):
        return {"key": key, "kind": "number", "value": value}
    return {"key": key, "kind": "recorded"}


def _decisions(view, result, evd, traces=None):
    if traces is None:
        traces = result.get("decision_trace")
    if not isinstance(traces, dict) or evd.get("execution", {}).get("operator") is not None:
        return []
    verdicts = result.get("verdicts", {})
    decisions = []
    for axis in ("security", "functional", "performance"):
        trace = traces.get(axis)
        verdict = view.get(axis)
        if not isinstance(trace, dict) or verdict not in {"PASS", "FAIL", "UNKNOWN"} or verdict != verdicts.get(axis):
            continue
        if axis == "security" and verdict == "FAIL" and not _supports_violation_display(view):
            continue

        def keys(name):
            values = trace.get(name, [])
            return list(dict.fromkeys(k for k in values if isinstance(k, str))) if isinstance(values, list) else []

        observations = [
            summary for key in keys("observations")
            if (summary := _observation_summary(evd, key)) is not None
        ] if verdict != "UNKNOWN" else []
        operators = trace.get("operators", {})
        if isinstance(operators, dict):
            for observation in observations:
                matched = operators.get(observation["key"])
                if isinstance(matched, list):
                    observation["operators"] = list(dict.fromkeys(op for op in matched if isinstance(op, str)))
        if verdict != "UNKNOWN" and not observations:
            continue
        decisions.append({
            "axis": axis, "verdict": verdict, "observations": observations,
            "criterion": trace.get("criterion") if verdict != "UNKNOWN" else None,
            **{key: keys(key) for key in ("missing", "unmet", "policy_missing", "limits")},
        })
    return decisions


def matching_review_inputs(entry, policy: dict, environment: dict) -> bool:
    """Compare archived inputs for inspection only. Never establish approval provenance."""
    from datetime import datetime
    from .update import rpt_to_verification_result

    store = entry.object_store
    result = entry.candidate
    if not store or not store.is_file() or result.get("byul_policy_ref") is not None:
        return False
    try:
        with closing(sqlite3.connect(store.resolve().as_uri() + "?mode=ro", uri=True)) as conn:
            report = _object(conn, result["report_ref"], "RPT")
            if not report or not report["official"] or report["mode"] != "update":
                return False
            report["content_sha256"] = result["report_ref"]["sha256"]
            if canonical_sha256(rpt_to_verification_result(report)) != canonical_sha256(result):
                return False
            plan = _object(conn, result["plan_ref"], "PLAN")
            inputs = plan["inputs"]
            refs = inputs["environments"]
            if (plan["mode"] != "update" or len(refs) != 2 or result["environment_refs"] != refs
                    or inputs["policy"] != result["policy_ref"]
                    or any(ref not in report["inputs_manifest"] for ref in [*refs, inputs["policy"], inputs["pack"]])):
                return False
            if not _object(conn, refs[0], "ENV"):
                return False
            candidate = _object(conn, refs[1], "ENV")
            pol = _object(conn, inputs["policy"], "POL")
        pack = inputs["pack"]
        verification = policy["verification"]
        if (pol["status"] != "CONFIRMED" or result["policy_status"] != "CONFIRMED"
                or result["pack"]["review_status"] != "REVIEWED" or pol["pack"] != pack
                or not archived_manifest(store.parent / "artifacts", pack)
                or not re.fullmatch(r"[0-9a-f]{64}", pol["source_document_sha256"])):
            return False
        expected = {key: pol[key] for key in ("values", "scope", "exceptions")}
        expected["pack"] = {key: pack[key] for key in ("id", "revision")}
        if canonical_sha256(verification) != canonical_sha256(expected):
            return False
        measured = datetime.fromisoformat(report["as_of"])
        for validity in (pol, policy["validity"]):
            if not datetime.fromisoformat(validity["valid_from"]) <= measured < datetime.fromisoformat(validity["valid_until"]):
                return False
        if any(datetime.fromisoformat(doc["created_at"]) > measured for doc in (policy, environment)):
            return False
        target = environment["target"]
        engine = target["engine"]
        archived = candidate["engine"]
        digest = engine["image_digest"].split("@")[-1]
        if (not re.fullmatch(r"sha256:[0-9a-f]{64}", digest)
                or digest != archived["image_digest"].split("@")[-1]
                or engine["name"] != archived["name"] or engine["version"] != archived["version"]
                or engine.get("source_commit") != archived.get("source_commit")):
            return False
        model = target["model"]
        runtime = target["runtime"]
        return bool(model["id"] and model["revision"] and model["inventory_sha256"]
                    and model == candidate["model"] and runtime
                    and canonical_sha256(runtime) == canonical_sha256({k: candidate["runtime"][k] for k in runtime}))
    except (sqlite3.Error, OSError, KeyError, IndexError, TypeError, AttributeError, ValueError, RecursionError):
        return False


def report_engine(entry) -> dict | None:
    """Resolve only the candidate (or single) ENV from the sealed PLAN."""
    store = entry.object_store
    if store is None or not store.is_file():
        return None
    result = entry.candidate
    try:
        with closing(sqlite3.connect(store.resolve().as_uri() + "?mode=ro", uri=True)) as conn:
            plan = _object(conn, result.get("plan_ref"), "PLAN")
            refs = plan.get("inputs", {}).get("environments")
            count = 2 if result["mode"] == "update" else 1
            if not isinstance(refs, list) or len(refs) != count or refs[-1] not in result["environment_refs"]:
                return None
            engine = _object(conn, refs[-1], "ENV").get("engine")
    except sqlite3.Error:
        return None
    return engine if isinstance(engine, dict) else None


def enrich_report(report, vr, store: Path | None, *, review_only=False):
    if store is None or not store.is_file():
        return
    try:
        with closing(sqlite3.connect(store.resolve().as_uri() + "?mode=ro", uri=True)) as conn:
            _enrich(conn, report, vr, store.parent / "artifacts", review_only=review_only)
    except sqlite3.Error:
        # Old reports remain readable when the optional object store is unavailable.
        return


def _review_observations(check_id, view, result, evd):
    """Short, allowlisted descriptions only for failures backed by the original RES and EVD."""
    if (view["security"] != "FAIL" or result.get("verdicts", {}).get("security") != "FAIL"
            or evd.get("execution", {}).get("status") != "COMPLETED"
            or evd.get("data_origin") != view.get("verification_level")
            or evd.get("data_origin") not in ("MEASURED", "DECLARED")):
        return []
    if (view.get("finding") or {}).get("code") == "forbidden_plaintext_succeeded":
        return ["forbidden_plaintext_succeeded"]
    if check_id not in ("SUP-07", "SUP-12"):
        return []
    rows = _observed(evd, "supply_boot_violations")
    if not isinstance(rows, list):
        return []
    return sorted({row["reason"] for row in rows if isinstance(row, dict)
                   and row.get("reason") in ("tampered_cache_consumed", "unapproved_reader_used")})


def _enrich(conn, report, vr, artifacts, *, review_only=False):
    from functools import lru_cache

    @lru_cache(maxsize=16)
    def manifest(pack_id, revision, sha):
        return archived_manifest(artifacts, {"kind": "PACK", "id": pack_id, "revision": revision, "sha256": sha})
    sides = ("baseline", "candidate") if report["mode"] == "update" else ("single",)
    plan_ref = vr.get("plan_ref")
    plan = _object(conn, plan_ref, "PLAN")
    refs = plan.get("inputs", {}).get("environments", [])
    side_environments = {}
    if isinstance(refs, list) and len(refs) == len(sides):
        for side, ref in zip(sides, refs, strict=True):
            if ref not in vr["environment_refs"]:
                continue
            side_environments[side] = ref
            engine = _object(conn, ref, "ENV").get("engine", {})
            if isinstance(engine.get("name"), str) and isinstance(engine.get("version"), str):
                report["targets"][side] = {"name": engine["name"], "version": engine["version"]}
    report_inputs = vr["inputs_manifest"]
    for check, source in zip(report["checks"], vr["checks"], strict=True):
        for side in sides:
            view = check[side]
            if view is None or side not in side_environments:
                continue
            if review_only and (side != "candidate" or view["security"] != "FAIL"):
                continue
            ref = source["sides"][side].get("result_ref")
            if ref not in report_inputs:
                continue
            result = _object(conn, ref, "RES")
            if result.get("check_id") != check["check_id"] or result.get("side") != side:
                continue
            evd_ref = result.get("evidence")
            if evd_ref not in report_inputs or view.get("evidence_ref") not in (None, evd_ref):
                continue
            evd = _object(conn, evd_ref, "EVD")
            origin = evd.get("data_origin")
            if (evd.get("check_id") != check["check_id"] or evd.get("side") != side
                    or evd.get("plan") != plan_ref or evd.get("environment") != side_environments[side]
                    or view.get("data_origin") not in (None, origin)):
                continue
            missing = result.get("missing_observations", [])
            view["missing_observations"] = [key for key in missing if isinstance(key, str)]
            view["evidence_ref"] = evd_ref
            if origin in ("MEASURED", "DECLARED", "EXAMPLE"):
                view["data_origin"] = origin
            view["unverified_observations"] = [
                key for key in _SCOPE_OBSERVATIONS.get(check["check_id"], ())
                if _observed(evd, key) is False
            ]
            view["finding"] = _finding(check["check_id"], view, result, evd)
            if review_only:
                view["review_observations"] = _review_observations(check["check_id"], view, result, evd)
                continue
            inputs = plan.get("inputs", {})
            ref = inputs.get("pack") or {}
            policy_ref = inputs.get("policy")
            traces = None
            if ref.get("kind") == "PACK" and policy_ref in result.get("refs", []):
                files = manifest(ref.get("id"), ref.get("revision"), ref.get("sha256"))
                definition = archived_check(artifacts, files, check["check_id"])
                policy = _object(conn, policy_ref, "POL")
                if definition and policy:
                    traces = explain_rules(definition, result, evd, policy)
            view["decisions"] = _decisions(view, result, evd, traces)
