"""Bounded, evidence-role overview of recorded requests in the current Gateway session."""

from collections import defaultdict
from datetime import datetime, timedelta, timezone
import re

from serving_runtime.observation.request_trend import dashboard_summary


RESULTS = ("ALLOWED", "DENIED", "INVALID", "ENGINE_REJECTED", "ERROR")
_PRINCIPAL_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")
_MAX_TOKENS = 2**31 - 1


def token_counts(value):
    """Retain only the two engine-reported numeric fields used by the overview."""
    if not isinstance(value, dict):
        return None
    counts = {key: value.get(key) for key in ("prompt_tokens", "completion_tokens")}
    return counts if all(type(n) is int and 0 <= n <= _MAX_TOKENS for n in counts.values()) else None


def _point(row, response):
    source = response if response is not None else row
    final = row["phase"] == "final"
    result = row["decision"]["result"] if final else "INCOMPLETE"
    auth = row.get("auth")
    principal = auth.get("principal_id") if isinstance(auth, dict) and auth.get("state") == "authenticated" else None
    if not isinstance(principal, str) or not _PRINCIPAL_ID.fullmatch(principal):
        principal = None
    group = auth.get("group_id") if principal else None
    if not isinstance(group, str) or not _PRINCIPAL_ID.fullmatch(group):
        group = None
    delivery = row.get("delivery")
    usage = (token_counts(delivery.get("token_usage")) if result == "ALLOWED" and isinstance(delivery, dict)
             and delivery.get("attempted") is True and delivery.get("response") == "completed" else None)
    return {"result": result, "principal_id": principal, "group_id": group,
            "recorded_at": source["recorded_at"], "session": row.get("observation_session_id"), "usage": usage}


def account_activity(store, session, minutes, *, now=None):
    now = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    start = now - timedelta(minutes=minutes)
    snapshot = dashboard_summary(store, RESULTS, project=_point)
    buckets = defaultdict(lambda: dict(requests=0, allowed=0, denied=0, token_samples=0,
                                       prompt_tokens=0, completion_tokens=0))
    for point in snapshot["trend"]:
        if point["session"] != session:
            continue
        stamp = datetime.fromisoformat(point["recorded_at"]).astimezone(timezone.utc)
        if not start <= stamp <= now:
            continue
        minute = stamp.replace(second=0, microsecond=0).isoformat()
        counts = buckets[minute, point["principal_id"], point["group_id"]]
        counts["requests"] += 1
        counts["allowed"] += point["result"] == "ALLOWED"
        counts["denied"] += point["result"] == "DENIED"
        if point["usage"] is not None:
            counts["token_samples"] += 1
            for key, value in point["usage"].items():
                counts[key] += value
    return {"start_at": start.isoformat(), "end_at": now.isoformat(),
            "truncated": snapshot["window"]["truncated"],
            "buckets": [{"minute": minute, "principal_id": principal, "group_id": group, **counts}
                        for (minute, principal, group), counts in sorted(
                            buckets.items(), key=lambda item: tuple(part or "" for part in item[0]))]}
