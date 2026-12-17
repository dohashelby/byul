"""Track request intervals and confirmed backend identifiers during a Gateway journal scan."""

from typing import Any

from serving_runtime.common.request_ids import sglang_rid_from_gateway_final


def accumulate_gateway_candidate(
    row: dict[str, Any], ts_raw: bytes, acc: dict[str, list[Any]],
) -> None:
    rid = row["request_id"]
    phase = row.get("phase")
    upstream = row.get("upstream_request_id")
    auth = row.get("auth") if isinstance(row.get("auth"), dict) else {}
    principal = auth.get("principal_id") if isinstance(auth.get("principal_id"), str) else row.get("principal_id")
    delivery = row.get("delivery") if isinstance(row.get("delivery"), dict) else {}
    pod_info = delivery.get("backend_pod") if isinstance(delivery.get("backend_pod"), dict) else None
    response_rid = sglang_rid_from_gateway_final(row)
    ts_str = ts_raw.decode("ascii")
    entry = acc.get(rid)
    if entry is None:
        acc[rid] = [ts_str, ts_str, upstream, principal, pod_info, phase == "final", phase == "started", response_rid, False]
        return
    entry[8] |= (phase == "started" and entry[6]) or (phase == "final" and entry[5])
    entry[6] |= phase == "started"
    if ts_str < entry[0]:
        entry[0] = ts_str
    if ts_str > entry[1]:
        entry[1] = ts_str
    if phase == "final" or not entry[5]:
        if upstream is not None:
            entry[2] = upstream
        if principal is not None:
            entry[3] = principal
        if pod_info is not None:
            entry[4] = pod_info
        if phase == "final":
            if entry[5] and response_rid != entry[7]:
                entry[7] = None
            elif not entry[5]:
                entry[7] = response_rid
            entry[5] = True


def _pod_matches(pod_filter: str | None, pod_info: dict[str, Any] | None) -> bool:
    if not pod_filter:
        return True
    return isinstance(pod_info, dict) and (
        pod_info.get("pod_name") == pod_filter or pod_info.get("pod_uid") == pod_filter
    )


def gateway_candidate_rows(
    acc: dict[str, list[Any]],
    *,
    gw_start_iso: str,
    gw_end_iso: str,
    pod: str | None,
) -> list[dict[str, Any]]:
    candidates: list[dict[str, Any]] = []
    for rid in sorted(acc):
        req_start, req_end, upstream, principal, pod_info, final, started, response_rid, repeated = acc[rid]
        is_open = started and not final
        if repeated:
            principal = pod_info = upstream = response_rid = None
        unknown_pod = repeated or (is_open and pod_info is None)
        if (req_end < gw_start_iso and not is_open) or req_start > gw_end_iso:
            continue
        if not unknown_pod and not _pod_matches(pod, pod_info):
            continue
        candidates.append(
            {
                "request_id": rid,
                "upstream_request_id": upstream,
                "principal_id": principal,
                "pod": pod_info,
                **({"pod_scope": "unknown"} if unknown_pod else {}),
                **({"duplicate_candidate": True} if repeated else {}),
                "started_at": req_start,
                "ended_at": None if is_open else req_end,
                **({"sglang_response_rid": response_rid} if response_rid is not None else {}),
            }
        )
    return candidates
