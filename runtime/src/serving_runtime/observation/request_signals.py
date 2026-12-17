"""Value-free projection of the last committed upstream attempt."""
from threading import Lock


class RequestSignals:
    def __init__(self):
        self._lock = Lock()
        self._latest = {}

    def observe(self, records):
        for row in reversed(records):
            delivery = row.get("delivery")
            if (row.get("phase") != "final" or not isinstance(delivery, dict)
                    or delivery.get("attempted") is not True):
                continue
            def field(parent, name):
                return parent.get(name) if isinstance(parent, dict) else None

            cache = field(row.get("request"), "cache_isolation")
            response = delivery.get("response_evidence")
            sample = {
                "at": row.get("recorded_at"),
                "instance_id": field(row.get("target"), "instance_id"),
                "target_id": row.get("target_id"),
                "stale": row.get("target_snapshot_stale") is not False,
                "policy_sha256": field(row.get("policy"), "sha256"),
                "cache_applied": field(cache, "applied"),
                "response_checked": field(response, "checked"),
                "response_failed": field(response, "failed"),
                "authenticated": field(row.get("auth"), "state") == "authenticated",
                "ids_recorded": bool(row.get("request_id") and row.get("upstream_request_id")),
            }
            with self._lock:
                self._latest = sample
            break

    def status(self):
        with self._lock:
            return self._latest.copy()
