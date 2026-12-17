"""Apply new observation constraints to the bounded response of an older Gateway."""

from collections import Counter
from datetime import datetime

from .runtime_events import _d, _int


NEW_FILTERS = frozenset({"from", "to", "flow", "event_id"})


def rejects_new_filters(error, params):
    """Only the old ObservationQuery's explicit rejection enables compatibility."""
    if error.get("code") != "INVALID_QUERY":
        return False
    message = error.get("message")
    prefix = "unknown observation filters: "
    return (isinstance(message, str) and message.startswith(prefix)
            and set(message.removeprefix(prefix).split(", ")) <= NEW_FILTERS.intersection(params))


def _bounded_time(value):
    try:
        stamp = datetime.fromisoformat(value) if isinstance(value, str) else None
    except ValueError:
        return None
    return stamp if stamp is not None and stamp.tzinfo is not None else None


def _matches_flow(record, flow):
    verdict = str(record.get("verdict")).lower()
    if flow == "policy_denied":
        reason = record.get("reason") or record.get("drop_reason") or record.get("reason_code")
        return verdict == "dropped" and str(reason).upper() == "POLICY_DENIED"
    return not flow or verdict == flow or (flow == "forwarded" and verdict == "allowed")


def legacy_window(payload, params):
    """Filter only retained rows and report the scoped count as a lower bound when cut."""
    records = payload["observations"]
    start, end = _bounded_time(params.get("from")), _bounded_time(params.get("to"))
    window = _d(payload.get("window"))
    total = _int(_d(payload.get("counts")).get("total"))
    cut = (window.get("truncated") is True or window.get("counts_lower_bound") is True
           or total != len(records) or bool(payload.get("corrupt_lines")))
    rows = []
    for record in records:
        if not isinstance(record, dict) or record.get("source") != params["source"]:
            cut = True
            continue
        if not _matches_flow(record, params.get("flow")):
            continue
        if start or end:
            stamp = _bounded_time(record.get("observed_at"))
            if stamp is None:
                cut = True
                continue
            if (start and stamp < start) or (end and stamp > end):
                continue
        rows.append(record)
    rules = Counter(r["rule_id"] for r in rows if isinstance(r.get("rule_id"), str))
    return {
        **payload,
        "observations": rows,
        "counts": {"total": len(rows), "rule_id": dict(rules)},
        "window": {**window, "truncated": cut, "counts_lower_bound": cut},
    }
