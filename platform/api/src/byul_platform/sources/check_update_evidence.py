"""Read existing UPDATE evidence; current binding and original verdict are separate."""
from __future__ import annotations

from contextlib import closing
from datetime import UTC, datetime
import hashlib
import json
from pathlib import Path
import re
import sqlite3
from urllib.parse import urlencode, quote

from ..contracts import canonical_sha256
from ..bundle_inputs import bundle_server_values
from .checklist_data import CHECKS
from .checklist_scope import stamp
from .report_evidence import _object
from .registered_update_inputs import comparison_environment
from .report_rules import archived_manifest, archived_check
from .update import report_content_sha256, rpt_to_verification_result

SHA = re.compile(r"[a-f0-9]{64}")
RUN = re.compile(r"RUN-[a-f0-9]{32}")
MAX_ARTIFACT = 64 * 1024 * 1024


class Unbound(ValueError):
    pass


def need(ok, reason):
    if not ok:
        raise Unbound(reason)


def read_json(path, limit=4 * 1024 * 1024, cache=None):
    need(not path.is_symlink() and path.is_file() and path.stat().st_size <= limit, "STORED_INPUT_UNAVAILABLE")
    if cache is None:
        return json.loads(path.read_bytes())
    key = ("file", str(path))
    if key not in cache:
        cache[key] = json.loads(path.read_bytes())
    return cache[key]


def current(state):
    client = getattr(state.runtime, "client", None)
    need(state.runtime.mode == "live" and client is not None, "RUNTIME_CURRENT_BINDING_UNAVAILABLE")
    # Fixed existing runtime endpoints, using its configured viewer credential.
    status, target = client.get("/api/status"), client.get("/api/target")
    need(isinstance(status, dict) and isinstance(target, dict), "CURRENT_RESPONSE_INVALID")
    for document, fields in ((status, ("policy_bundle", "policy")), (target, ("instance", "registration", "verification"))):
        need(all(document.get(key) is None or isinstance(document[key], dict) for key in fields), "CURRENT_RESPONSE_INVALID")
    bundle = status.get("policy_bundle") or {}
    need(bundle.get("update_verification") is None or isinstance(bundle["update_verification"], dict), "CURRENT_RESPONSE_INVALID")
    return {"status": status, "target": target}


def identity(snapshot):
    status, target = snapshot["status"], snapshot["target"]
    policy = status.get("policy") or {}
    approval = policy.get("approval")
    if isinstance(approval, dict):
        approval = {key: value for key, value in approval.items() if key != "checked_at"}
    instance = target.get("instance") or {}
    registration = target.get("registration") or {}
    return {
        "run": status.get("run_id"), "session": status.get("observation_session_id"),
        "bundle": status.get("policy_bundle"), "valid": policy.get("valid"),
        "approval": approval, "hold": target.get("gateway_hold"),
        "instance": instance.get("current"), "instance_state": instance.get("state"),
        "scope_started_at": instance.get("scope_started_at"),
        "verification": (target.get("verification") or {}).get("state"),
        "registration": {key: registration.get(key) for key in ("state", "target_id", "target_ref", "engine", "model", "kubernetes")},
    }


def source_inputs(state, entry, env_ref, pol_ref, cache):
    generated = state.update.generated.dir
    path = Path(entry.path)
    need(not generated.is_symlink() and not path.is_symlink(), "GENERATED_INPUT_PROVENANCE_UNAVAILABLE")
    need(path.resolve().is_relative_to(generated.resolve()), "HISTORICAL_REPORT_NO_REGISTERED_INPUT_PROVENANCE")
    relative = path.resolve().relative_to(generated.resolve())
    need(len(relative.parts) >= 2 and RUN.fullmatch(relative.parts[0]), "GENERATED_INPUT_PROVENANCE_UNAVAILABLE")
    folder = generated.parent / relative.parts[0] / "inputs"
    need(not folder.is_symlink() and not folder.parent.is_symlink(), "GENERATED_INPUT_PROVENANCE_UNAVAILABLE")
    provenance = read_json(folder / "provenance.json", cache=cache)
    role = "candidate" if entry.candidate["mode"] == "update" else "environment"
    if role == "candidate":
        need(provenance.get("policy_binding") == "candidate"
             and provenance["import"].get("guard_environment_ref") == env_ref,
             "CANDIDATE_POLICY_BINDING_REQUIRED")
    guard_env = read_json(folder / (role + ".json"), cache=cache)
    need({"kind": guard_env.get("kind"), "id": guard_env.get("id"), "revision": guard_env.get("revision"),
          "sha256": report_content_sha256(guard_env)} == env_ref, "SOURCE_ENVIRONMENT_MISMATCH")
    docs = {}
    roles = [role, "policy"]
    if role == "candidate":
        baseline = read_json(folder / "baseline.json", cache=cache)
        baseline_ref = {k: baseline[k] for k in ("kind", "id", "revision")}
        baseline_ref["sha256"] = report_content_sha256(baseline)
        need(provenance.get("baseline_environment_ref") == baseline_ref
             and entry.candidate["environment_refs"] == [baseline_ref, env_ref]
             and baseline_ref != env_ref, "BASELINE_ENVIRONMENT_MISMATCH")
        roles.append("baseline")
    for name in roles:
        ref = provenance["source_refs"][name]
        document = read_json(folder / ("source-" + name + ".json"), cache=cache)
        store = state.policies if name == "policy" else state.environments
        registered = store.get(ref["id"], ref["revision"])
        need(registered is not None and registered.sha256 == ref["sha256"] == canonical_sha256(document)
             and registered.document == document, "REGISTERED_INPUT_CHANGED")
        need(not state.contracts.errors("policy" if name == "policy" else "environment", document), "REGISTERED_INPUT_INVALID")
        docs[name] = document
    if role == "candidate":
        rebuilt = comparison_environment(docs["baseline"], baseline["id"])
        need(rebuilt.to_dict() == baseline, "BASELINE_SOURCE_MISMATCH")
    mapping = provenance["import"]
    need(mapping["guard_policy_ref"] == pol_ref, "SOURCE_POLICY_MISMATCH")
    original = docs["policy"]
    expected = {"policy_id": original["policy_id"], "policy_version": original["policy_version"], "sha256": canonical_sha256(original)}
    need(mapping["byul_policy_ref"] == expected, "SOURCE_POLICY_MISMATCH")
    environment = docs[role]
    need(original["environment_ref"] == {"id": environment["environment_id"], "revision": environment["revision"],
         "sha256": canonical_sha256(environment)}, "POLICY_ENVIRONMENT_MISMATCH")
    return environment, original, expected


def artifact_bytes(root, artifact):
    digest = artifact.get("sha256")
    need(isinstance(digest, str) and SHA.fullmatch(digest) and artifact.get("path") == "artifacts/" + digest,
         "ARTIFACT_ADDRESS_INVALID")
    size = artifact.get("bytes")
    need(type(size) is int and 0 <= size <= MAX_ARTIFACT, "ARTIFACT_SIZE_UNSUPPORTED")
    path = root / "artifacts" / digest
    need(not path.parent.is_symlink() and not path.is_symlink() and path.is_file(), "ARTIFACT_MISSING")
    need(path.stat().st_size == size, "ARTIFACT_HASH_MISMATCH")
    raw = path.read_bytes()
    need(len(raw) == size and hashlib.sha256(raw).hexdigest() == digest, "ARTIFACT_HASH_MISMATCH")
    return raw


def check_current_execution(result, evidence):
    execution = evidence.get("execution", {})
    need(evidence.get("data_origin") == "MEASURED" and execution.get("status") == "COMPLETED"
         and execution.get("operator") is None and not execution.get("cleanup_errors"), "EXECUTION_NOT_AUTOMATED_COMPLETE")
    need(bool(evidence.get("observations")) and not result.get("missing_observations")
         and all(o.get("collected") is True for o in evidence["observations"].values()), "OBSERVATION_INCOMPLETE")
    # Binary-v3 can record PASS even when the check was inconclusive.
    # Keep the sealed verdict available through historical replay.
    if result.get("verdicts", {}).get("security") == "PASS":
        need(result.get("verification_level") == "MEASURED"
             and not result.get("security_reason_tags") and not result.get("security_failure_tags")
             and result.get("exception") is None, "SECURITY_PASS_UNPROVEN")
        control = evidence.get("normal_control")
        need(isinstance(control, dict) and control.get("attempted") is True
             and control.get("succeeded") is True, "NORMAL_CONTROL_UNVERIFIED")
    return execution


def resolve(state, entry, check, snapshot, *, now=None, historical=False, cache=None, deployment_policy_ref=None):
    cache = {} if cache is None else cache
    vr = entry.candidate
    if not historical:
        need(not check["update"]["retired"], "CHECK_RETIRED")
    need(not state.contracts.errors("verification-result", vr), "REPORT_CONTRACT_INVALID")
    need(entry.path is not None and entry.object_store is not None, "ORIGINAL_EVIDENCE_UNAVAILABLE")
    original = read_json(Path(entry.path), 64 * 1024 * 1024, cache)
    seal_key = ("seal", str(entry.path))
    if seal_key not in cache:
        cache[seal_key] = report_content_sha256(original)
    need(original.get("content_sha256") == cache[seal_key] == vr["report_ref"]["sha256"], "REPORT_HASH_MISMATCH")
    projection_key = ("projection", str(entry.path))
    if projection_key not in cache:
        cache[projection_key] = rpt_to_verification_result(original)
    projected = cache[projection_key]
    need(all(projected[k] == vr.get(k) for k in projected if k != "byul_policy_ref"), "REPORT_PROJECTION_MISMATCH")
    if not historical:
        need(vr.get("data_origin") == "MEASURED" and vr.get("official") is True, "REPORT_NOT_OFFICIAL_MEASUREMENT")
    side = "candidate" if vr["mode"] == "update" else "single"
    rows = [r for r in vr["checks"] if r["check_id"] == check["update"]["id"]]
    need(len(rows) == 1, "CHECK_NOT_EXECUTED")
    if not historical:
        need(rows[0].get("selected") is True, "CHECK_NOT_EXECUTED")
    row = rows[0]
    view = row["sides"].get(side) or {}
    result_ref = view.get("result_ref")
    manifest = vr["inputs_manifest"]
    db = entry.object_store
    need(not db.is_symlink() and db.is_file(), "OBJECT_STORE_UNAVAILABLE")
    with closing(sqlite3.connect(db.resolve().as_uri() + "?mode=ro", uri=True)) as conn:
        conn.execute("BEGIN")
        def obj(ref, kind):
            need(ref in manifest or ref == vr["report_ref"], "EXACT_REFERENCE_MISSING")
            key = ("object", str(db), canonical_sha256(ref), kind)
            if key not in cache:
                cache[key] = _object(conn, ref, kind)
            result = cache[key]
            need(bool(result), "STORED_OBJECT_HASH_OR_REFERENCE_INVALID")
            return result
        stored_report = obj(vr["report_ref"], "RPT")
        need(stored_report == {k: v for k, v in original.items() if k != "content_sha256"}, "STORED_REPORT_MISMATCH")
        plan = obj(vr["plan_ref"], "PLAN")
        inputs = plan["inputs"]
        refs = inputs["environments"]
        need(plan["mode"] == vr["mode"] and len(refs) == (2 if side == "candidate" else 1)
             and refs == vr["environment_refs"], "PLAN_ENVIRONMENT_MISMATCH")
        if side == "candidate":
            obj(refs[0], "ENV")
        env_ref = refs[-1]
        env, policy = obj(env_ref, "ENV"), obj(inputs["policy"], "POL")
        need(inputs["policy"] == vr["policy_ref"], "PLAN_POLICY_MISMATCH")
        pack_ref = inputs["pack"]
        need(pack_ref in manifest, "PACK_REFERENCE_MISSING")
        pack_key = ("pack", str(db), canonical_sha256(pack_ref))
        if pack_key not in cache:
            cache[pack_key] = archived_manifest(db.parent / "artifacts", pack_ref)
        files = cache[pack_key]
        definition = archived_check(db.parent / "artifacts", files, check["update"]["id"])
        need(definition.get("id") == check["update"]["id"] and definition.get("framework_id") == check["framework_id"], "CHECK_MAPPING_MISMATCH")
        if not historical:
            need(files.get("checks/" + check["update"]["id"] + ".yaml") == check["update"]["sha256"]
                 and definition.get("revision") == check["update"]["revision"]
                 and definition.get("retired") is False, "CHECK_VERSION_MISMATCH")
        selected = [r for r in plan.get("items", []) if r.get("check_id") == row["check_id"]]
        need(len(selected) == 1 and (historical or selected[0].get("selected") is True)
             and selected[0].get("check_revision") == definition["revision"], "PLAN_CHECK_MISMATCH")
        result = obj(result_ref, "RES")
        evidence_ref = result.get("evidence")
        evidence = obj(evidence_ref, "EVD")
        need(all(x.get("check_id") == row["check_id"] and x.get("side") == side for x in (result, evidence))
             and evidence.get("environment") == env_ref and evidence.get("plan") == vr["plan_ref"], "RESULT_EVIDENCE_SCOPE_MISMATCH")
    recorded = view.get("security")
    need(recorded == result.get("verdicts", {}).get("security"), "RECORDED_VERDICT_MISMATCH")
    artifacts = evidence.get("artifacts", [])
    need(isinstance(artifacts, list) and len(artifacts) <= 64, "ARTIFACT_LIST_INVALID")
    need(sum(a.get("bytes", MAX_ARTIFACT + 1) for a in artifacts if isinstance(a, dict)) <= MAX_ARTIFACT, "ARTIFACT_TOTAL_SIZE_UNSUPPORTED")
    raw_artifacts = []
    for artifact in artifacts:
        key = ("artifact", str(db), canonical_sha256(artifact))
        if key not in cache:
            cache[key] = artifact_bytes(db.parent, artifact)
        raw_artifacts.append(cache[key])
    resolved = dict(report_ref=vr["report_ref"], result_ref=result_ref, evidence_ref=evidence_ref,
                    recorded_verdict=recorded, report=original,
                    result={**result, "content_sha256": result_ref["sha256"]},
                    evidence={**evidence, "content_sha256": evidence_ref["sha256"]}, artifacts=artifacts, object_root=db.parent)
    if historical:
        return resolved
    execution = check_current_execution(result, evidence)
    now = now or datetime.now(UTC)
    start, end = stamp(execution.get("started_at")), stamp(execution.get("finished_at"))
    need(start is not None and end is not None and start <= end <= now, "EXECUTION_TIME_INVALID")
    source_env, source_policy, policy_ref = source_inputs(state, entry, env_ref, inputs["policy"], cache)
    check_registered_documents(env, policy, source_env, source_policy, policy_ref, pack_ref)
    source_target = source_env["target"]
    status, target = snapshot["status"], snapshot["target"]
    registration = target.get("registration", {})
    need(registration.get("state") == "ok" and target.get("verification", {}).get("state") == "ok"
         and target.get("instance", {}).get("state") == "ok" and target.get("gateway_hold") is None, "RUNTIME_TARGET_UNVERIFIED")
    need(registration.get("target_id") == source_env["target"]["target_ref"] == source_policy["target_ref"],
         "RUNTIME_TARGET_MISMATCH")
    expected_kube = bundle_server_values(source_env)["target"]["kubernetes"]
    need(registration.get("kubernetes") == expected_kube and all(expected_kube.values()), "CURRENT_PLACEMENT_MISMATCH")
    bundle = status.get("policy_bundle") or {}
    if deployment_policy_ref is None:
        need(bundle.get("policy_ref") == policy_ref and status.get("policy", {}).get("approval", {}).get("state") == "verified"
             and status.get("policy", {}).get("valid") is True, "CURRENT_APPROVAL_POLICY_MISMATCH")
        binding = bundle.get("update_verification") or {}
        need(binding.get("state") == "report_found" and binding.get("report_ref") == vr["report_ref"], "CURRENT_REPORT_REF_MISMATCH")
    else:
        # Before rollout the running policy may differ. The target and native
        # evidence below must still describe its actual current generation.
        need(policy_ref == deployment_policy_ref, "DEPLOYMENT_POLICY_MISMATCH")
    need(all(registration.get("model", {}).get(k) == source_target["model"].get(k) for k in ("id", "revision")), "CURRENT_MODEL_MISMATCH")
    engine = registration.get("engine") or {}
    wanted = source_env["target"]["engine"]
    need(engine.get("kind") == (wanted.get("runtime_kind") or wanted.get("name")) == (env.get("engine", {}).get("runtime_kind") or env.get("engine", {}).get("name"))
         and engine.get("version") == wanted.get("version") == env.get("engine", {}).get("version")
         and engine.get("image_digest") == wanted.get("image_digest") == env.get("engine", {}).get("image_digest")
         and engine.get("image_digest") is not None, "CURRENT_ENGINE_MISMATCH")
    need(source_policy.get("status") == "CONFIRMED" and policy.get("status") == "CONFIRMED", "POLICY_NOT_CONFIRMED")
    check_window(source_policy, target, start, end, now)
    scope = target["instance"]
    current_engine = scope.get("current") or {}
    need(bool(status.get("run_id")) and bool(status.get("observation_session_id")), "CURRENT_SESSION_UNAVAILABLE")
    artifacts = evidence.get("artifacts", [])
    need(isinstance(artifacts, list) and 0 < len(artifacts) <= 64, "ORIGINAL_ARTIFACTS_MISSING")
    need(sum(a.get("bytes", MAX_ARTIFACT + 1) for a in artifacts if isinstance(a, dict)) <= MAX_ARTIFACT, "ARTIFACT_TOTAL_SIZE_UNSUPPORTED")
    native = []
    verified_routes = 0
    for artifact, raw in zip(artifacts, raw_artifacts, strict=True):
        if len(raw) <= 2 * 1024 * 1024:
            try:
                payload = json.loads(raw)
            except (ValueError, UnicodeError):
                continue
            if not isinstance(payload, dict):
                continue
            if artifact.get("name") == "kubernetes_route_binding.json":
                check_route_artifact(artifact, payload, evidence)
                verified_routes += 1
                native.append(payload)
                continue
            for transport in (payload.get("http_transport"), payload.get("transport"), (payload.get("native") or {}).get("transport")):
                if isinstance(transport, dict):
                    native.append(transport)
    if evidence.get("check_id") in {"REQ-01", "REQ-03"}:
        need(verified_routes == 1
             and sum(a.get("name") == "kubernetes_route_binding.json" for a in artifacts) == 1,
             "NATIVE_ROUTE_BINDING_MISSING")
    need(bool(native), "NATIVE_TARGET_BINDING_MISSING")
    for transport in native:
        actual = transport.get("binding") or {}
        observed_engine = actual.get("engine") or {}
        need(transport.get("collection_gap") is False and actual.get("run_id") == status["run_id"]
             and all(current_engine.get(k) and observed_engine.get(k) == current_engine[k] for k in ("pod_uid", "container_id")), "NATIVE_TARGET_OR_SESSION_MISMATCH")
        image = observed_engine.get("image_id", "")
        digest = re.fullmatch(r"(?:[A-Za-z][A-Za-z0-9+.-]*://)?(?:[^@\s]+@)?(sha256:[0-9a-f]{64})", image) if isinstance(image, str) else None
        need(digest is not None and digest.group(1) == engine["image_digest"], "NATIVE_IMAGE_MISMATCH")
    return resolved


def check_route_artifact(artifact, payload, evidence):
    """The Guard route collector stores the transport itself in a dedicated artifact."""
    executor = evidence["execution"].get("executor") or {}
    name = {"REQ-01": "direct_route", "REQ-03": "role_route"}.get(evidence["check_id"])
    need(name and executor.get("name") == name
         and artifact["collector"] == f"{name}/{executor['version']}"
         and payload.get("profile") == "kubernetes-owned-routes-http-v1"
         and payload.get("cleanup_errors") == [] and payload.get("collection_gap") is False
         and all(SHA.fullmatch(payload.get(key, "")) for key in ("target_sha256", "probe_source_sha256")),
         "NATIVE_ROUTE_BINDING_INVALID")
    batches = payload.get("requests")
    need(isinstance(batches, list) and batches
         and all(isinstance(batch, dict) and batch.get("binding_verified_before_after") is True
                 and isinstance(batch.get("request_ids"), list) and batch["request_ids"]
                 for batch in batches), "NATIVE_ROUTE_BATCH_INCOMPLETE")


def check_registered_documents(env, policy, source_env, source_policy, policy_ref, pack_ref):
    need(policy.get("source_document_sha256") == policy_ref["sha256"], "POLICY_SOURCE_DOCUMENT_UNBOUND")
    verification = source_policy["verification"]
    need(policy.get("pack") == pack_ref and verification["pack"] == {k: pack_ref[k] for k in ("id", "revision")},
         "SOURCE_PACK_MISMATCH")
    need(all(canonical_sha256(policy.get(k)) == canonical_sha256(verification[k]) for k in ("values", "scope"))
         and policy.get("confirmed_by") == source_policy["approval"]["approved_by"]
         and stamp(policy.get("confirmed_at")) == stamp(source_policy["approval"]["approved_at"]),
         "SOURCE_POLICY_MISMATCH")
    source_target = source_env["target"]
    need(all(env.get("engine", {}).get(k) == v for k, v in source_target["engine"].items()),
         "SOURCE_ENGINE_MISMATCH")
    need(all(env.get("model", {}).get(k) == source_target["model"].get(k)
             for k in ("id", "revision", "inventory_sha256", "tokenizer_revision", "components")), "SOURCE_MODEL_MISMATCH")
    # Guard FactValue serializes omitted optional properties as null.
    facts = {k: {"absence_evidence": None, "conflict": None, **fact} for k, fact in source_env["facts"].items()}
    need(canonical_sha256(env.get("facts")) == canonical_sha256(facts), "SOURCE_ENVIRONMENT_FACTS_MISMATCH")
    need(all(env.get("runtime", {}).get(k) == v for k, v in source_target.get("runtime", {}).items()), "SOURCE_RUNTIME_MISMATCH")


def check_window(source_policy, target, start, end, now):
    validity = source_policy["validity"]
    lo, hi = stamp(validity.get("valid_from")), stamp(validity.get("valid_until"))
    need(lo is not None and hi is not None and lo <= start <= end <= now < hi, "POLICY_EXPIRED_OR_TIME_UNBOUND")
    scope = target["instance"]
    scope_start, observed = stamp(scope.get("scope_started_at")), stamp(scope.get("observed_at"))
    need(scope_start is not None and observed is not None and scope_start <= start <= end <= observed <= now, "EXECUTION_OUTSIDE_CURRENT_GENERATION")


def projection(check, *, reason=None, resolved=None, exporter=False):
    reason = reason or ("CHECK_RETIRED" if check["update"]["retired"] else None)
    out = dict(state="retired" if check["update"]["retired"] else "blocked" if reason else "bound" if resolved else "missing",
               basis="historical" if reason and resolved else "current" if resolved else None, recorded_verdict=None, reason_codes=[reason] if reason else [], report_ref=None, result_ref=None,
               evidence_ref=None, links={"report": None, "evidence": None})
    if resolved:
        evidence = resolved["evidence"]
        execution = evidence.get("execution")
        if evidence.get("data_origin") == "MEASURED" and isinstance(execution, dict) and execution.get("status") == "COMPLETED":
            start, end = stamp(execution.get("started_at")), stamp(execution.get("finished_at"))
            if start and end and start <= end <= datetime.now(UTC):
                out["finished_at"] = end.isoformat()
        out["recorded_verdict"] = resolved["recorded_verdict"]
        if out["recorded_verdict"] != "PASS":
            out["reason_codes"].append("RECORDED_" + str(out["recorded_verdict"]))
        if exporter:
            for key in ("report_ref", "result_ref", "evidence_ref"):
                out[key] = resolved[key]
            ref = resolved["report_ref"]
            query = urlencode(dict(report_id=ref["id"], revision=ref["revision"], sha256=ref["sha256"]))
            out["links"] = dict(report="/update/results?" + urlencode(dict(report=ref["id"], revision=ref["revision"], sha256=ref["sha256"])),
                                evidence="/api/runtime/checks/" + quote(check["framework_id"], safe="") + "/update-evidence?" + query)
    return out


def approved_report(entries, snapshot):
    bundle = snapshot["status"].get("policy_bundle") or {}
    binding = bundle.get("update_verification")
    need(binding is not None, "CURRENT_VERIFICATION_MISSING")
    need(binding.get("state") != "unverified_allowed", "CURRENT_REPORT_UNVERIFIED_ALLOWED")
    expected = binding.get("report_ref")
    need(binding.get("state") == "report_found" and isinstance(expected, dict) and expected,
         "CURRENT_REPORT_REF_INVALID")
    return exact_report(entries, expected)


def exact_report(entries, expected):
    # Select the approved report before filtering its checks so duplicates stay visible.
    matches = [e for e in entries if isinstance(e.candidate, dict)
               and e.candidate.get("report_ref") == expected]
    need(matches, "CURRENT_REPORT_NOT_FOUND")
    need(len(matches) == 1, "CURRENT_REPORT_AMBIGUOUS")
    return matches[0]


def attach(state, rows, *, snapshot, exporter=False):
    """Resolve once per report. checklist_snapshot checks the final binding for all rows."""
    try:
        entries, _ = state.update.snapshot()
        selected = approved_report(entries, snapshot)
    except Unbound as error:
        for row in rows:
            row["update_execution"] = projection(row, reason=None if row["update"]["retired"] else str(error))
        return
    except (OSError, ValueError, RuntimeError, LookupError):
        for row in rows:
            row["update_execution"] = projection(row, reason="UPDATE_SOURCE_OR_RUNTIME_UNAVAILABLE")
        return
    cache = {}
    for row in rows:
        if row["update"]["retired"]:
            row["update_execution"] = projection(row)
            continue
        historical = None
        try:
            checks = selected.candidate.get("checks")
            need(isinstance(checks, list), "UPDATE_EVIDENCE_INVALID")
            need(any(isinstance(r, dict) and r.get("check_id") == row["update"]["id"] for r in checks),
                 "CURRENT_REPORT_CHECK_MISSING")
            historical = resolve(state, selected, row, snapshot, historical=True, cache=cache)
            resolved = resolve(state, selected, row, snapshot, cache=cache)
            row["update_execution"] = projection(row, resolved=resolved, exporter=exporter)
        except (Unbound, OSError, ValueError, KeyError, TypeError, AttributeError, sqlite3.Error) as error:
            row["update_execution"] = projection(row, reason=str(error) if isinstance(error, Unbound) else "UPDATE_EVIDENCE_INVALID", resolved=historical, exporter=exporter)
