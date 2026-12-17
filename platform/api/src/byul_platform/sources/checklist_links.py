"""선정 범위와 실제 사건의 연결. 관련 사건 수는 보안 판정과 별도로 제공한다."""

from __future__ import annotations

from copy import deepcopy
import re
from typing import Any

from .checklist_data import CHECKS, FIXED_SHA, MAPPING_VERSION, PACK_REVISION
from .checklist_scope import hubble_links, stamp
from .checklist_evidence import gateway_links

_IDS = frozenset(row["framework_id"] for row in CHECKS)
_INTERNAL = {row["framework_id"]: row["update"]["id"] for row in CHECKS}
_SHA = re.compile(r"^[0-9a-f]{64}$")


def link_parts(record: dict[str, Any], source: str, *, engine_scope=None):
    decision = record.get("decision")
    rule = decision.get("rule_id") if source == "gateway" and isinstance(decision, dict) else record.get("rule_id")
    rule_source = "tetragon" if isinstance(rule, str) and rule.startswith("TG-") else "gateway"
    inferred = {_INTERNAL[row["framework_id"]] for row in CHECKS
                if source == rule_source and isinstance(rule,str) and rule in row["rules"]}
    if (source == "gateway" and record.get("phase") in ("started","final")
            and isinstance(record.get("request_id"),str) and re.fullmatch(r"[0-9a-f]{32}",record["request_id"])):
        inferred.add("OBS-01")
    if source == "management_listener" and record.get("kind") == "management_access":
        # Runtime summaries omit the private event ID but keep the feed key.
        if "event_id" in record:
            event_id = record["event_id"]
            if isinstance(event_id, str) and re.fullmatch(r"[0-9a-f]{32}", event_id):
                inferred.add("OBS-01")
        else:
            key = record.get("event_key")
            if isinstance(key, str) and _SHA.fullmatch(key):
                inferred.add("OBS-01")
    if source == "gateway":
        # These request-local proofs require a final disposition and delivery state.
        inferred.difference_update({"REQ-08", "REQ-09", "LIF-04"})
        inferred.update(gateway_links(record))
    issue=None
    if source == "hubble":
        links,issue=hubble_links(record,engine_scope)
        inferred.update(links)
    if source == "engine_health" and record.get("health_state") in ("unavailable", "healthy"):
        inferred.add("LIF-08")
    declared=set()
    values=record.get("related_checks")
    if isinstance(values,list):
        declared.update(_INTERNAL[x] for x in values if isinstance(x,str) and x in _IDS)
        declared.update(x for x in values if isinstance(x,str) and x in _INTERNAL.values())
    return inferred,declared,issue


def checks_for_record(record: dict[str, Any], source: str, *, engine_scope=None) -> list[str]:
    inferred,declared,_=link_parts(record,source,engine_scope=engine_scope)
    return sorted(inferred|declared)


def evidence_refs(record: dict[str, Any]) -> list[dict[str, str]]:
    result = []
    for value in record.get("evidence_refs", []) if isinstance(record.get("evidence_refs"), list) else []:
        if not isinstance(value, dict):
            continue
        ident, sha = value.get("evidence_id"), value.get("sha256")
        if not isinstance(ident, str) or not 1 <= len(ident) <= 128:
            continue
        if sha is not None and (not isinstance(sha, str) or not _SHA.fullmatch(sha)):
            continue
        ref = {"evidence_id": ident}
        if sha is not None:
            ref["sha256"] = sha
        if ref not in result:
            result.append(ref)
    return result


def _latest_request(events):
    """Link only the most recent unambiguous, finalized Gateway observation."""
    requests = []
    for event in events:
        if event.get("source") != "gateway":
            continue
        record = event["native"]["record"]
        rid = record.get("request_id")
        scope = event.get("scope")
        when = stamp(record.get("recorded_at"))
        if (record.get("phase") == "final" and when and isinstance(rid, str)
                and re.fullmatch(r"[a-f0-9]{32}", rid) and isinstance(scope, dict)
                and scope.get("request_id") == rid and event.get("event_id") == f"req:{rid}"
                and event.get("recorded_at") == record["recorded_at"]):
            requests.append((when, rid))
    if not requests:
        return None
    last, rid = max(requests)
    if sum(time == last or key == rid for time, key in requests) != 1:
        return None
    return rid


def coverage(events: list[dict[str, Any]], *, engine_scope=None, supporting_evidence=None, include_requests=False) -> dict[str, Any]:
    rows = deepcopy(CHECKS)
    parts=[];issues=[]
    for event in events:
        native=event.get("native")
        record=native.get("record") if isinstance(native,dict) else None
        if isinstance(record,dict):
            inferred,declared,issue=link_parts(record,str(event.get("source")),engine_scope=engine_scope)
        else:
            inferred,declared,issue=set(),set(),None
        # Preconverted/external event tags remain declarations; they cannot
        # manufacture a supported rule observation or an inspection verdict.
        for value in event.get("related_checks",[]) if isinstance(event.get("related_checks"),list) else []:
            if value in _INTERNAL.values() and value not in inferred:declared.add(value)
        parts.append((event,inferred,declared))
        if issue:issues.append({"event_id":event.get("event_id"),"source":event.get("source"),"reason":issue})
    for row in rows:
        ident=row["update"]["id"]
        observed=[e for e,inferred,_ in parts if ident in inferred]
        declared=[e for e,_,declared in parts if ident in declared]
        row["observed_events"]=len(observed)
        row["declared_events"]=len(declared)
        row["related_events"]=sum(ident in inferred|declared for _,inferred,declared in parts)
        if include_requests:
            row["latest_request_id"] = _latest_request(observed)
        row["evidence_refs"]=evidence_refs({"evidence_refs":[ref for e in observed for ref in e.get("evidence_refs",[])]})
        row["observation_state"]="observed" if observed else "declared" if declared else "unobserved"
    return {"mapping_version":MAPPING_VERSION,"fixed_sha":FIXED_SHA,"pack_revision":PACK_REVISION,
            "selected_count":len(rows),"excluded_count":40,"items":rows,"mapping_issues":issues,
            "supporting_evidence":supporting_evidence or []}
