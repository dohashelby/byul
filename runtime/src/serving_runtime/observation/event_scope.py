"""Time, flow and selection bounds for the retained observation journal."""

from datetime import datetime
import re


def _observed_time(value: str) -> datetime:
    if not isinstance(value, str) or len(value) > 48:
        raise ValueError("invalid observation time")
    stamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if stamp.tzinfo is None:
        raise ValueError("observation time requires timezone")
    return stamp


def _flow_matches(record, flow):
    verdict = str(record.get("verdict")).lower()
    if flow == "policy_denied":
        reason = record.get("reason") or record.get("drop_reason") or record.get("reason_code")
        return verdict == "dropped" and str(reason).upper() == "POLICY_DENIED"
    return verdict == flow or (flow == "forwarded" and verdict == "allowed")


class EventScope:
    def __init__(self, filters, rule_ids):
        self.start = _observed_time(filters.pop("from")) if "from" in filters else None
        self.end = _observed_time(filters.pop("to")) if "to" in filters else None
        if self.start and self.end and self.start > self.end:
            raise ValueError("invalid observation interval")
        self.event_id = filters.pop("event_id", None)
        if self.event_id is not None and (
            not re.fullmatch("feed:[0-9a-f]{64}", self.event_id) or rule_ids is not None
        ):
            raise ValueError("invalid observation event selection")
        self.flow = filters.pop("flow", None)
        if self.flow is not None and (
            filters.get("source") != "hubble" or self.flow not in {"dropped", "forwarded", "policy_denied"}
        ):
            raise ValueError("invalid network observation filter")
        self.incomplete = False

    def matches(self, item):
        if self.flow and not _flow_matches(item, self.flow):
            return False
        if not (self.start or self.end):
            return True
        try:
            stamp = _observed_time(item.get("observed_at"))
        except ValueError:
            self.incomplete = True
            return False
        return (self.start is None or self.start <= stamp) and (self.end is None or stamp <= self.end)

    def recent(self, filtered):
        # Pin only an in-scope row without increasing the result bound.
        rows = filtered[:50]
        if self.event_id:
            key = self.event_id[5:]
            selected = next((item for item in filtered if item.get("event_key") == key), None)
            if selected is not None and selected not in rows:
                rows[-1] = selected
        return rows
