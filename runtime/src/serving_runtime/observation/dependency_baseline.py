"""Compare approved engine dependencies with fresh process audit receipts."""

from datetime import datetime

from serving_runtime.common.engine_dependencies import inventory_difference

HASH_SETTING = "byul_engine_dependency_sha256"
INVENTORY_SETTING = "byul_engine_dependency_inventory"
FIELD = f"launch_settings.{HASH_SETTING}"


def _current_dependency_writers(pods, health):
    if not isinstance(pods, dict) or pods.get("state") != "ok":
        return []
    snapshot = pods.get("last_value")
    instance = snapshot.get("instance") if isinstance(snapshot, dict) and snapshot.get("state") == "ok" else None
    uid = instance.get("pod_uid") if isinstance(instance, dict) else None
    if not isinstance(uid, str) or not uid or not isinstance(health, dict) or health.get("state") not in {"ok", "degraded"}:
        return []
    value = health.get("last_value")
    rows = value.get("writers", []) if isinstance(value, dict) else []
    return [row["dependencies"] for row in rows if row.get("pod_uid") == uid and "dependencies" in row]


def unexpected_imports(approved, writers):
    if approved is None or not writers:
        return None, None
    observed = {name for row in writers for name in row["runtime_modules"]}
    unapproved = observed - set(approved["loaded_modules"])
    return len(unapproved), not any(row["imports_truncated"] for row in writers)


def dependency_comparison_row(settings, pods, health):
    settings = settings or {}
    approved = settings.get(INVENTORY_SETTING)
    expected = settings.get(HASH_SETTING)
    writers = _current_dependency_writers(pods, health)
    api = [row for row in writers if row["role"] == "api"]
    current = max(api, key=lambda row: datetime.fromisoformat(row["registered_at"]), default=None)
    if expected is None and current is None:
        return None
    observed = current["sha256"] if current else None
    state = "unknown" if not current else "unapproved" if approved is None else "match" if expected == observed else "drift"
    count, complete = unexpected_imports(approved, writers)
    return {
        "field": FIELD, "source": "engine_audit", "state": state,
        "expected": expected, "observed": observed, "default": None, "deviates_from_default": None,
        "note": "현재 엔진 프로세스의 Python 의존성 목록을 확인하지 못했습니다" if current is None else None,
        "observed_at": current["registered_at"] if current else None,
        "data_origin": pods.get("data_origin") if current and isinstance(pods, dict) else None,
        "difference": inventory_difference(approved, current["inventory"]) if state == "drift" else None,
        "unapproved_import_count": count, "import_coverage_complete": complete,
    }
