"""Resolve audit request IDs and assess candidate coverage."""

from __future__ import annotations

import re
from typing import Any

from serving_runtime.common.request_ids import tagged_vllm_batch_id, validated_sglang_response_rid


_INTERNAL_CORE_SUFFIX_RE = re.compile(r"^((?:chatcmpl|cmpl)-.+)-[0-9a-fA-F]{8}$")


def _strip_prefix(req_id: object) -> str | None:
    if not isinstance(req_id, str) or not req_id:
        return None
    for prefix in ("chatcmpl-", "cmpl-"):
        if req_id.startswith(prefix):
            return req_id[len(prefix) :]
    return req_id


def request_id_variants(raw: object) -> list[str]:
    """Return ordered lookup variants across Gateway ID, X-Request-Id, external ID, and core internal ID."""
    if not isinstance(raw, str) or not raw:
        return []
    variants: list[str] = [raw]
    match = _INTERNAL_CORE_SUFFIX_RE.match(raw)
    if match:
        ext = match.group(1)
        if ext not in variants:
            variants.append(ext)
        stripped_ext = _strip_prefix(ext)
        if stripped_ext and stripped_ext not in variants:
            variants.append(stripped_ext)
    stripped = _strip_prefix(raw)
    if stripped and stripped not in variants:
        variants.append(stripped)
    return variants


CandidateIndex = tuple[
    dict[str, dict[str, Any]], dict[str, list[dict[str, Any]]], dict[str, list[dict[str, Any]]],
]


def candidate_index(candidates: list[dict[str, Any]]) -> CandidateIndex:
    exact: dict[str, dict[str, Any]] = {}
    aliases: dict[str, list[dict[str, Any]]] = {}
    native_sglang: dict[str, list[dict[str, Any]]] = {}
    for cand in candidates:
        rid = cand.get("request_id")
        if isinstance(rid, str) and rid:
            # A duplicate Gateway row cannot be disambiguated by its request ID.
            exact[rid] = {} if rid in exact else cand
        else:
            continue
        for field in ("request_id", "upstream_request_id", "x_request_id"):
            for key in request_id_variants(cand.get(field)):
                bucket = aliases.setdefault(key, [])
                if all(existing.get("request_id") != rid for existing in bucket):
                    bucket.append(cand)
        response_rid = validated_sglang_response_rid(cand.get("sglang_response_rid"))
        if response_rid:
            native_sglang.setdefault(response_rid, []).append(cand)
    return exact, aliases, native_sglang


def audit_ids_match(record: dict[str, Any], pod_uid: str | None, pid: int | None, tid: int | None) -> bool:
    rec_pod = record.get("pod_uid")
    if pod_uid and rec_pod != pod_uid:
        return False
    rec_pid = record.get("pid")
    rec_tid = record.get("tid")
    if pid is not None and (type(rec_pid) is not int or rec_pid != pid):
        return False
    if tid is not None and (type(rec_tid) is not int or rec_tid != tid):
        return False
    if pid is None and tid is None:
        return False
    return True


def resolve_candidates(
    record: dict[str, Any],
    index: CandidateIndex,
) -> list[dict[str, Any]]:
    exact, aliases, native_sglang = index
    if record.get("engine") == "sglang":
        rid = validated_sglang_response_rid(record.get("request_id"))
        matches = native_sglang.get(rid, []) if rid else []
        if not matches or record.get("gateway_request_id") is not None:
            return []
        if record.get("external_request_id") not in (None, rid):
            return []
        # The opaque engine RID alone cannot resolve a collision with a Gateway alias.
        result = {cand["request_id"]: cand for cand in (*matches, *aliases.get(rid, []))}
    else:
        result = None
        for field in ("gateway_request_id", "external_request_id", "request_id"):
            raw = record.get(field)
            if raw is None:
                continue
            if not isinstance(raw, str) or not raw:
                return []
            if field == "gateway_request_id" and raw in exact:
                bucket = {raw: exact[raw]}
            else:
                keys = request_id_variants(raw)
                # vLLM sys.audit can emit the unprefixed tagged core ID.
                if record.get("engine") == "vllm" and (tag := tagged_vllm_batch_id(raw)):
                    keys.append(tag)
                bucket = {cand["request_id"]: cand for key in keys for cand in aliases.get(key, ())}
            if result is None:
                result = bucket
            else:
                result = {rid: cand for rid, cand in result.items() if rid in bucket}
            if not result:
                return []
    if not result or any(not exact.get(rid) for rid in result):
        return []
    return list(result.values())


def coverage_degraded(coverage: dict[str, Any] | None, *, include_relay_gap: bool = True) -> bool:
    if not isinstance(coverage, dict):
        return False
    return bool(
        coverage.get("dropped_span_reports")
        or coverage.get("state") in ("degraded", "unavailable", "incomplete", "error")
        or coverage.get("record_limit_hit")
        or coverage.get("relay_gap_read_errors")
        or coverage.get("relay_gap_status") == "read_error"
        or coverage.get("truncated")
        or coverage.get("byte_limit_hit")
        or coverage.get("row_limit_hit")
        or coverage.get("corrupt_lines")
        # A full audit scan does not use timestamp order to skip input.
        or (coverage.get("nonmonotonic_timestamps") and coverage.get("stop_at_lower_bound") is not False)
        or coverage.get("incident_clock_unbounded")
        or coverage.get("observation_window_incomplete")
        or coverage.get("gateway_window_incomplete")
        or coverage.get("read_errors")
        or (include_relay_gap and coverage.get("relay_gap_overlap"))
    )
