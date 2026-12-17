"""One uncached, generation-checked Gateway sample for all selected checks."""
from datetime import UTC, datetime
from math import isfinite

from . import check_update_evidence as update
from .checklist_scope import stamp
from .runtime import RuntimeUnauthorized


def _doc(value):
    return value if isinstance(value, dict) else {}


def _scope(sample, now):
    status, target, policy = sample["status"], sample["target"], sample["policy"]
    summary, active = _doc(status.get("target")), _doc(status.get("policy"))
    current = _doc(policy.get("current"))
    registration = _doc(target.get("registration"))
    instance = _doc(target.get("instance"))
    verification = _doc(target.get("verification"))
    other = _doc(summary.get("instance"))
    generation = _doc(instance.get("current"))
    kube = _doc(registration.get("kubernetes"))
    engine = _doc(registration.get("engine"))
    model_id = _doc(registration.get("model")).get("id")
    if any(not isinstance(key, str) or not key.strip() for key in (
        status.get("run_id"), status.get("observation_session_id"), registration.get("target_id"),
        engine.get("kind"), model_id, kube.get("namespace"), kube.get("container"), active.get("policy_id"),
        active.get("sha256"), generation.get("pod_uid"), generation.get("container_id"),
        generation.get("pod"), generation.get("instance_id"),
    )):
        return "missing"
    if not update.SHA.fullmatch(active["sha256"]) or not stamp(active.get("loaded_at")):
        return "missing"
    if stamp(active["loaded_at"]) > now:
        return "mismatch"
    if (generation.get("container") != kube["container"]
            or summary.get("target_ref") != registration.get("target_ref")
            or any(part.get("target_id") != registration["target_id"] for part in (summary, active, current))
            or any(current.get(k) != active.get(k) for k in ("sha256", "policy_id", "policy_version", "loaded_at"))
            or status.get("policy_bundle") != policy.get("policy_bundle")
            or other.get("current") != generation or other.get("scope_started_at") != instance.get("scope_started_at")
            or target.get("gateway_hold") is not None or summary.get("gateway_hold") is not None
            or verification.get("state") == "blocked"):
        return "mismatch"
    if any(value == "stale" for value in (instance.get("state"), other.get("state"))):
        return "expired"
    if any(value != "ok" for value in (registration.get("state"), summary.get("registration"),
            verification.get("state"), _doc(summary.get("verification")).get("state"),
            instance.get("state"), other.get("state"))):
        return "missing"

    since = stamp(instance.get("scope_started_at"))
    samples = _doc(sample.get("collectors"))
    rows = samples.get("collectors")
    if not since or not isinstance(rows, list):
        return "missing"
    for code in ("target_pods", "engine_info"):
        matches = [row for row in rows if _doc(row).get("source") == code]
        if len(matches) != 1:
            return "missing"
        row = matches[0]
        limit = row.get("stale_after_s")
        if type(limit) not in (float, int) or not isfinite(limit) or limit <= 0:
            return "missing"
        if row.get("state") != "ok":
            return "expired" if row.get("state") == "stale" else "missing"
        if _doc(status.get("collectors")).get(code) != "ok" or row.get("last_error"):
            return "missing"
        times = [row.get("last_success_at"), verification.get("last_confirmed_at"),
                 _doc(summary.get("verification")).get("last_confirmed_at")]
        if code == "target_pods":
            if row.get("data_origin") != "kubernetes_api":
                return "missing"
            pod = _doc(row.get("last_value"))
            if pod.get("state") != "ok" or pod.get("instance") != generation:
                return "mismatch"
            times += [instance.get("observed_at"), other.get("observed_at")]
            if pod.get("origin_note") == "host_snapshot":
                times.append(pod.get("collected_at"))
        else:
            if row.get("data_origin") != "external_backend" or status.get("backend_kind") == "mock":
                return "missing"
            info = _doc(row.get("last_value"))
            ids = info.get("model.ids")
            if not isinstance(ids, list) or not all(isinstance(item, str) for item in ids):
                return "missing"
            if (model_id not in ids or engine["kind"] != status.get("backend_kind")
                    or info.get("engine.kind") != engine["kind"]
                    or (engine.get("version") and info.get("engine.version") != engine["version"])):
                return "mismatch"
        for value in times:
            at = stamp(value)
            if not at:
                return "missing"
            if not since <= at <= now:
                return "mismatch"
            if (now - at).total_seconds() > limit:
                return "expired"
    for value in (current.get("valid_until"), _doc(status.get("policy_bundle")).get("valid_until")):
        if value is not None and (not stamp(value) or now >= stamp(value)):
            return "expired"
    if current.get("valid_from") is not None and (not stamp(current["valid_from"]) or now < stamp(current["valid_from"])):
        return "expired"
    return "current"


def _sample(state, rows, exporter):
    try:
        first = update.current(state)
    except (OSError, ValueError, RuntimeError, LookupError) as error:
        sample = _empty()
        if isinstance(error, RuntimeUnauthorized):
            sample["state"] = "restricted"
        reason = str(error) if isinstance(error, update.Unbound) else "UPDATE_SOURCE_OR_RUNTIME_UNAVAILABLE"
        for row in rows:
            row["update_execution"] = update.projection(row, reason=reason)
        return sample

    update.attach(state, rows, exporter=exporter, snapshot=first)
    return collect(state, first)


def _empty():
    return dict(status={}, target={}, policy={}, collectors={}, tetragon={}, state="missing", since=None)


def collect(state, first):
    """Re-read the same binding after secondary reads, including on evidence drill-down."""
    sample = {**_empty(), **first}
    if not sample["status"].get("policy") or not sample["target"].get("registration"):
        return sample
    try:
        # Bypass the dashboard TTL cache, including the collectors used for historical counts.
        for key, path in (("policy", "/api/policy"), ("collectors", "/api/collectors"), ("tetragon", "/api/tetragon-status")):
            try:
                sample[key] = _doc(state.runtime.client.get(path))
            except RuntimeUnauthorized:
                raise
            except (LookupError, OSError, ValueError, RuntimeError):
                if key != "tetragon":
                    return sample
        latest = update.current(state)
        now = datetime.now(UTC)
        if update.identity(latest) != update.identity(sample) or any(
            _doc(latest["status"].get("policy")).get(key) != sample["status"]["policy"].get(key)
            for key in ("sha256", "loaded_at", "gateway_active", "reason_code")
        ):
            sample["state"] = "mismatch"
        else:
            sample["state"] = _scope(sample, now)
            if sample["state"] == "current":
                sample["state"] = _scope({**sample, **latest}, now)
                if sample["state"] == "current":
                    sample["since"] = sample["target"]["instance"]["scope_started_at"]
    except RuntimeUnauthorized:
        sample["state"] = "restricted"
    except (ValueError, RuntimeError, LookupError, OSError, OverflowError, TypeError):
        sample["state"] = "missing"
    return sample


def attach(state, rows, *, exporter):
    from .checklist_operation import operation
    sample = _sample(state, rows, exporter)
    sample["checked_at"] = datetime.now(UTC).isoformat()
    for row in rows:
        execution = row["update_execution"]
        if sample["state"] != "current" and execution["state"] == "bound":
            execution.update(state="blocked", basis="historical", reason_codes=["CURRENT_SCOPE_UNAVAILABLE"])
        row["operation"] = operation(row["update"]["id"], sample)
