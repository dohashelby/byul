"""Evaluate stage latency against clock and audit coverage."""

from __future__ import annotations

from datetime import datetime, timedelta
from math import isfinite
from pathlib import Path
import re
from typing import Any

from serving_runtime.common.request_ids import sglang_rid_from_gateway_final
from serving_runtime.enforcement.attribution import timestamp
from serving_runtime.observation.identity_scope import pod_matches_filter as pod_matches_filter
from serving_runtime.observation.incident_clock import IncidentClockWindow, clock_gap_window
from serving_runtime.observation.window_reader import (
    WindowReadOptions,
    make_stage_latency_filter,
    read_engine_audit_window,
    read_gateway_candidates_window,
)

from .audit_candidates import candidate_index, resolve_candidates, coverage_degraded


_DEFAULT_LATENCY_STAGES: frozenset[str] = frozenset(
    {"chat_template_render", "tokenize", "tool_parser", "tool_parser_streaming", "grammar_compile"}
)


def _span_duration_ms(rec: dict[str, Any], start_dt: datetime, end_dt: datetime) -> float:
    s_mono = rec.get("start_mono_ns")
    e_mono = rec.get("end_mono_ns")
    if (
        isinstance(s_mono, int)
        and isinstance(e_mono, int)
        and not isinstance(s_mono, bool)
        and not isinstance(e_mono, bool)
        and e_mono >= s_mono
    ):
        return (e_mono - s_mono) / 1_000_000.0
    return max(0.0, (end_dt - start_dt).total_seconds() * 1000.0)


_CLOCK_SAMPLE_SCHEMA = "runtime-node-clock-sample/1.0"
_CLOCK_MAX_WINDOW = timedelta(seconds=30)
_CLOCK_MAX_WIDTH_MS = 5_000
_HEX32_RE = re.compile(r"^[0-9a-f]{32}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


def is_valid_clock_sample_for_window(
    clock_sample: Any,
    gw_start: datetime,
    gw_end: datetime,
    *,
    expected_node: str | None = None,
    expected_session: str | None = None,
) -> bool:
    if not isinstance(clock_sample, dict) or clock_sample.get("schema_version") != _CLOCK_SAMPLE_SCHEMA:
        return False
    node = clock_sample.get("node")
    if not isinstance(node, str) or not node or (expected_node and node != expected_node):
        return False
    session = clock_sample.get("gateway_observation_session_id")
    ref = clock_sample.get("evidence_sha256")
    if not isinstance(session, str) or not _HEX32_RE.fullmatch(session):
        return False
    if expected_session and session != expected_session:
        return False
    if not isinstance(ref, str) or not _HEX64_RE.fullmatch(ref):
        return False
    vf = timestamp(clock_sample.get("valid_from"))
    sa = timestamp(clock_sample.get("sampled_at"))
    vu = timestamp(clock_sample.get("valid_until"))
    if vf is None or sa is None or vu is None or not (vf <= sa <= vu):
        return False
    if vu - vf > _CLOCK_MAX_WINDOW:
        return False
    lower = clock_sample.get("offset_lower_ms")
    upper = clock_sample.get("offset_upper_ms")
    if type(lower) is not int or type(upper) is not int or not (-60_000 <= lower <= upper <= 60_000):
        return False
    if upper - lower > _CLOCK_MAX_WIDTH_MS:
        return False
    # Convert sample node validity [vf, vu] to gateway bounds [vf + lower, vu + upper] and check overlap.
    gw_vf = vf + timedelta(milliseconds=lower)
    gw_vu = vu + timedelta(milliseconds=upper)
    return gw_vf <= gw_end and gw_start <= gw_vu


def widen_engine_window(
    gw_start: datetime,
    gw_end: datetime,
    clock_sample: dict[str, Any] | None,
    *,
    expected_node: str | None = None,
    expected_session: str | None = None,
) -> tuple[datetime, datetime, str]:
    """Convert Gateway [gw_start, gw_end] to engine node clock bounds using a validated clock_sample."""
    if is_valid_clock_sample_for_window(
        clock_sample, gw_start, gw_end, expected_node=expected_node, expected_session=expected_session
    ):
        assert isinstance(clock_sample, dict)
        lower = clock_sample["offset_lower_ms"]
        upper = clock_sample["offset_upper_ms"]
        # gateway_time = node_time + offset (offset in [lower, upper]) => node_time in [gw_start - upper, gw_end - lower]
        return (
            gw_start - timedelta(milliseconds=upper),
            gw_end - timedelta(milliseconds=lower),
            "bounded",
        )
    return gw_start, gw_end, "clock_unknown"


def _gateway_window_candidates(
    gateway_records: list[dict[str, Any]],
    gw_start: datetime,
    gw_end: datetime,
    pod: str | None,
) -> list[dict[str, Any]]:
    grouped: dict[str, list[dict[str, Any]]] = {}
    for row in gateway_records:
        rid = row.get("request_id")
        if isinstance(rid, str) and rid:
            grouped.setdefault(rid, []).append(row)
    candidates: list[dict[str, Any]] = []
    for rid, rows in sorted(grouped.items()):
        times = [dt for r in rows if (dt := timestamp(r.get("recorded_at"))) is not None]
        if not times:
            continue
        req_start, req_end = min(times), max(times)
        is_open = any(row.get("phase") == "started" for row in rows) and not any(
            row.get("phase") == "final" for row in rows
        )
        if (req_end < gw_start and not is_open) or req_start > gw_end:
            continue
        finals = [row for row in rows if row.get("phase") == "final"]
        final = finals[-1] if finals else rows[-1]
        response_rids = {sglang_rid_from_gateway_final(row) for row in finals}
        response_rid = next(iter(response_rids)) if len(response_rids) == 1 else None
        auth = final.get("auth") if isinstance(final.get("auth"), dict) else {}
        principal_id = auth.get("principal_id") if isinstance(auth.get("principal_id"), str) else final.get("principal_id")
        delivery = final.get("delivery") if isinstance(final.get("delivery"), dict) else {}
        pod_info = delivery.get("backend_pod") if isinstance(delivery.get("backend_pod"), dict) else None
        repeated = len(finals) > 1 or sum(r.get("phase") == "started" for r in rows) > 1
        if repeated:
            principal_id = pod_info = response_rid = None
        unknown_pod = repeated or (is_open and pod_info is None)
        if not unknown_pod and not pod_matches_filter(pod, pod_info):
            continue
        candidates.append(
            {
                "request_id": rid,
                "upstream_request_id": None if repeated else final.get("upstream_request_id"),
                "principal_id": principal_id,
                "pod": pod_info,
                **({"pod_scope": "unknown"} if unknown_pod else {}),
                "started_at": req_start.isoformat(),
                "ended_at": None if is_open else req_end.isoformat(),
                **({"sglang_response_rid": response_rid} if response_rid is not None else {}),
            }
        )
    return candidates


def _span_cpu_ms(rec: dict[str, Any]) -> float | None:
    cpu_ns = rec.get("cpu_ns")
    if isinstance(cpu_ns, int) and not isinstance(cpu_ns, bool) and cpu_ns >= 0:
        return cpu_ns / 1_000_000.0
    return None


def _positive(value: object) -> bool:
    return type(value) is int and 0 < value <= 2**53 - 1


def _during_request(candidate, begin, finish, offsets):
    if offsets is None:
        return True
    earliest, latest = offsets
    start = timestamp(candidate.get("started_at"))
    end = timestamp(candidate.get("ended_at"))
    return bool(start and finish + latest >= start and (end is None or begin + earliest <= end))


def _batch_history(records, candidates, start, end, pod, *, offsets=None, limit=128):
    """Project only Gateway IDs. A batch never supplies a single-request CPU sample."""
    index = candidate_index(candidates)
    pod_uids = {(c.get("pod") or {}).get("pod_uid") for c in candidates
                if pod and pod_matches_filter(pod, c.get("pod"))
                and isinstance((c.get("pod") or {}).get("pod_uid"), str)}
    rows = []
    for rec in records:
        if rec.get("record_kind") != "batch_window" or rec.get("schema_version") != "engine-audit-batch/1.0":
            continue
        begin, finish = timestamp(rec.get("start_wall")), timestamp(rec.get("end_wall"))
        uid = rec.get("pod_uid")
        stage = rec.get("stage")
        engine = rec.get("engine")
        if (not begin or not finish or not begin <= finish or finish < start or begin > end
                or not _positive(rec.get("pid")) or not _positive(rec.get("batch_tick"))
                or not isinstance(uid, str) or not uid
                or (engine, stage) not in (("vllm", "vllm_execute_model"), ("sglang", "sglang_run_batch"),
                                          ("sglang", "sglang_batch_tokenize"))):
            continue
        if pod and uid != pod and uid not in pod_uids:
            continue
        members = rec.get("batch_request_ids")
        members = members if isinstance(members, list) else []
        ids = set()
        for raw in members[:256]:
            if not isinstance(raw, str) or not raw:
                continue
            matches = resolve_candidates({"engine": engine, "request_id": raw}, index)
            if (len(matches) == 1 and (matches[0].get("pod") or {}).get("pod_uid") == uid
                    and _during_request(matches[0], begin, finish, offsets)):
                ids.add(matches[0]["request_id"])
        rows.append(dict(batch_tick=rec["batch_tick"], pid=rec["pid"], pod_uid=uid, stage=stage,
                         start_wall=begin.isoformat(), end_wall=finish.isoformat(), request_ids=sorted(ids),
                         complete=(rec.get("batch_complete") is True and bool(ids) and len(ids) == len(members)
                                   and rec.get("outcome") == "ok" and rec.get("batch_changed") is False
                                   and rec.get("dispatched_async") is False and type(rec.get("batch_size")) is int
                                   and rec["batch_size"] == len(members))))
        if len(rows) > limit:
            break
    return {"batch_windows": sorted(rows[:limit], key=lambda r: timestamp(r["start_wall"])),
            "batch_windows_truncated": len(rows) > limit}


def collect_long_stage_hits(
    audit_records: list[dict[str, Any]],
    time_candidates: list[dict[str, Any]],
    eng_start: datetime,
    eng_end: datetime,
    min_stage_duration_ms: float,
    pod: str | None,
    *,
    all_candidates: list[dict[str, Any]] | None = None,
    offsets: tuple[timedelta, timedelta] | None = None,
    issues: set[str] | None = None,
) -> tuple[dict[str, dict[str, Any]], list[dict[str, Any]], bool]:
    index = candidate_index(time_candidates)
    native_index = index if all_candidates is None else candidate_index(all_candidates)
    issues = set() if issues is None else issues
    scoped_pods = {(c.get("pod") or {}).get("pod_uid") for c in time_candidates
                   if isinstance((c.get("pod") or {}).get("pod_uid"), str)}
    scoped_ids = {cand["request_id"] for cand in time_candidates}
    sglang_rid_collision = False
    matched_by_req: dict[str, dict[str, Any]] = {}
    matched_stages: list[dict[str, Any]] = []
    for rec in audit_records:
        stage = rec.get("stage")
        if rec.get("record_kind") in ("sys_audit", "sync_stage_slot", "slot_overflow", "batch_window") or not isinstance(stage, str) or stage not in _DEFAULT_LATENCY_STAGES:
            continue
        span_start, span_end = timestamp(rec.get("start_wall")), timestamp(rec.get("end_wall"))
        cpu_ms = _span_cpu_ms(rec)
        elapsed_ns = rec.get("elapsed_ns")
        elapsed_ms = elapsed_ns / 1_000_000.0 if type(elapsed_ns) is int and elapsed_ns >= 0 else None
        if cpu_ms is not None and cpu_ms >= min_stage_duration_ms:
            metric = "thread_cpu"
        elif stage == "grammar_compile" and elapsed_ms is not None and elapsed_ms >= min_stage_duration_ms:
            metric = "grammar_elapsed"
        else:
            continue
        uid = rec.get("pod_uid")
        if pod and isinstance(uid, str) and uid and uid != pod and uid not in scoped_pods:
            continue
        if span_start is None or span_end is None or span_end < span_start:
            issues.add("invalid_stage_time")
            continue
        if span_start > eng_end or span_end < eng_start:
            continue
        if rec.get("scope", "request") != "request" or rec.get("batch_request_ids"):
            issues.add("non_request_scope")
            continue
        duration_ms = _span_duration_ms(rec, span_start, span_end)
        is_sglang = rec.get("engine") == "sglang"
        matches = resolve_candidates(rec, native_index if is_sglang else index)
        if len(matches) != 1 or not uid or not any(
                c["request_id"] in scoped_ids and (c.get("pod") or {}).get("pod_uid") == uid for c in matches):
            issues.add("unresolved_stage")
        for cand in matches:
            if cand["request_id"] not in scoped_ids:
                continue
            if not _during_request(cand, span_start, span_end, offsets):
                issues.add("stage_outside_request")
                continue
            candidate_uid = (cand.get("pod") or {}).get("pod_uid")
            if candidate_uid and rec.get("pod_uid") != candidate_uid:
                continue
            if not pod_matches_filter(pod, cand.get("pod"), rec.get("pod_uid")):
                continue
            sglang_rid_collision |= is_sglang and len(matches) > 1
            matched_stages.append(
                {
                    "request_id": cand["request_id"], "upstream_request_id": cand["upstream_request_id"],
                    "principal_id": cand["principal_id"], "pod": cand["pod"],
                    "stage": stage, "metric": metric,
                    **{k: rec[k] for k in ("stage_id", "parent_stage_id") if _positive(rec.get(k))},
                    "cpu_ms": round(cpu_ms, 3) if cpu_ms is not None else None,
                    "elapsed_ms": round(elapsed_ms, 3) if elapsed_ms is not None else None,
                    "duration_ms": round(duration_ms, 3),
                    "start_wall": rec.get("start_wall"), "end_wall": rec.get("end_wall"),
                    "input_bytes": rec.get("input_bytes"), "pid": rec.get("pid"), "tid": rec.get("tid"),
                }
            )
            matched_by_req.setdefault(cand["request_id"], cand)
    return matched_by_req, matched_stages, sglang_rid_collision


def build_latency_verdict(
    base_result: dict[str, Any],
    time_candidates: list[dict[str, Any]],
    matched_by_req: dict[str, dict[str, Any]],
    matched_stages: list[dict[str, Any]],
    audit_records: list[dict[str, Any]],
    coverage: dict[str, Any],
    eng_start: datetime,
    *,
    sglang_rid_collision: bool = False,
    stage_issue: str | None = None,
) -> dict[str, Any]:
    clock_ok = base_result["window"].get("clock_state") == "bounded"
    gap_affected = bool(coverage.get("relay_gap_overlap"))
    degraded = coverage_degraded(coverage) or coverage_degraded(base_result.get("gateway_coverage"))
    unknown_pod = [row for row in time_candidates if row.get("pod_scope") == "unknown"]
    degraded = degraded or bool(unknown_pod)
    cpu_corrob = any(s["metric"] == "thread_cpu" for s in matched_stages)
    if len(matched_by_req) == 1 and clock_ok and not degraded and not stage_issue and cpu_corrob and not sglang_rid_collision:
        sole = next(iter(matched_by_req.values()))
        return {
            **base_result,
            "verdict": "sole",
            "sole_request": sole,
            "candidates": [sole],
            "matched_stages": matched_stages,
            "coverage": coverage,
        }
    if len(matched_by_req) >= 1:
        ordered = [matched_by_req[k] for k in sorted(matched_by_req)]
        ordered.extend(row for row in unknown_pod if row["request_id"] not in matched_by_req)
        extra = {}
        if sglang_rid_collision:
            extra["reason"] = "sglang_rid_collision"
        elif stage_issue and clock_ok and not degraded and cpu_corrob:
            extra["reason"] = stage_issue
        elif len(matched_by_req) == 1:
            extra["reason"] = (
                "clock_unknown" if not clock_ok else
                ("relay_gap_overlap" if gap_affected else
                 ("degraded_coverage" if degraded else "elapsed_only_cpu_unconfirmed"))
            )
        return {
            **base_result,
            "verdict": "candidate_set",
            "sole_request": None,
            "candidates": ordered,
            "matched_stages": matched_stages,
            "coverage": coverage,
            **extra,
        }
    oldest_dt = timestamp(coverage.get("oldest_record_wall"))
    insufficient = (oldest_dt is not None and eng_start < oldest_dt) or (
        not audit_records and bool(coverage.get("truncated") or coverage.get("corrupt_lines"))
    )
    return {
        **base_result,
        "verdict": "insufficient_coverage" if insufficient else "time_window_only",
        "sole_request": None,
        "candidates": time_candidates,
        "matched_stages": [],
        "coverage": coverage,
    }


def _read_latency_candidates(gateway_records, gw_start, gw_end, pod, opts):
    """Keep all candidates for collision checks and the scoped subset for display."""
    if isinstance(gateway_records, (str, Path)):
        all_candidates, gateway_coverage = read_gateway_candidates_window(
            gateway_records,
            start_dt=gw_start,
            end_dt=gw_end,
            margin_s=opts.gateway_margin_s,
            max_read_bytes=opts.max_read_bytes,
        )
    else:
        all_candidates = _gateway_window_candidates(gateway_records, gw_start, gw_end, None)
        gateway_coverage = None
    time_candidates = [
        row for row in all_candidates if row.get("pod_scope") == "unknown" or pod_matches_filter(pod, row["pod"])
    ]
    if gateway_coverage is not None:
        gateway_coverage["record_count"] = len(time_candidates)
    return all_candidates, time_candidates, gateway_coverage


def query_stage_latency_window(
    gateway_records: list[dict[str, Any]] | str | Path,
    engine_audit_path: str | Path | None,
    *,
    start_at: str,
    end_at: str,
    min_stage_duration_ms: float = 100.0,
    pod: str | None = None,
    clock_sample: dict[str, Any] | None = None,
    clock_window: IncidentClockWindow | None = None,
    read_options: WindowReadOptions | None = None,
) -> dict[str, Any]:
    """Query stage CPU hits and separate grammar elapsed candidates in a latency window."""
    gw_start, gw_end = timestamp(start_at), timestamp(end_at)
    if gw_start is None or gw_end is None or gw_start > gw_end:
        raise ValueError("start_at and end_at must be valid ISO8601 timestamps with start_at <= end_at")
    if not isfinite(min_stage_duration_ms) or min_stage_duration_ms < 0:
        raise ValueError("min_stage_duration_ms must be finite and non-negative")

    opts = read_options or WindowReadOptions()
    eng_start, eng_end, clock_state = widen_engine_window(gw_start, gw_end, clock_sample)
    gap_window = clock_gap_window(gw_start, gw_end, clock_sample if clock_state == "bounded" else None)
    if clock_window is not None:
        eng_start, eng_end = clock_window.engine_bounds(gw_start, gw_end)
        clock_state = "bounded"
        gap_window = clock_window.gap_bounds(gw_start, gw_end)
    audit_records: list[dict[str, Any]] = []
    coverage: dict[str, Any] | None = None
    if engine_audit_path is not None:
        audit_records, coverage = read_engine_audit_window(
            engine_audit_path,
            start_dt=eng_start,
            end_dt=eng_end,
            margin_s=60.0,
            max_read_bytes=opts.max_read_bytes,
            row_filter=make_stage_latency_filter(min_stage_duration_ms, _DEFAULT_LATENCY_STAGES, timestamp),
            gap_window=gap_window,
        )
    all_candidates, time_candidates, gateway_coverage = _read_latency_candidates(
        gateway_records, gw_start, gw_end, pod, opts,
    )
    public_candidates = [{k: v for k, v in row.items() if k != "sglang_response_rid"} for row in time_candidates]
    base_result: dict[str, Any] = {
        "window": {
            "start_at": gw_start.isoformat(),
            "end_at": gw_end.isoformat(),
            "engine_start_at": eng_start.isoformat(),
            "engine_end_at": eng_end.isoformat(),
            "clock_state": clock_state,
            **({"clock_derivations": list(clock_window.derivations)} if clock_window else {}),
            "min_stage_duration_ms": min_stage_duration_ms,
            "pod": pod,
        },
        "time_window_candidates": public_candidates,
        "gateway_coverage": gateway_coverage,
    }
    if engine_audit_path is None or coverage is None:
        return {
            **base_result,
            "verdict": "time_window_only",
            "sole_request": None,
            "candidates": public_candidates,
            "matched_stages": [],
            "coverage": None,
        }

    offsets = (gw_end - eng_end, gw_start - eng_start) if clock_state == "bounded" else None
    base_result.update(_batch_history(audit_records, all_candidates, eng_start, eng_end, pod, offsets=offsets))
    issues: set[str] = set()
    matched_by_req, matched_stages, collision = collect_long_stage_hits(
        audit_records, time_candidates, eng_start, eng_end, min_stage_duration_ms, pod,
        all_candidates=all_candidates if pod else None, issues=issues, offsets=offsets,
    )
    public_matches = {row["request_id"]: row for row in public_candidates if row["request_id"] in matched_by_req}
    return build_latency_verdict(
        base_result, public_candidates, public_matches, matched_stages, audit_records, coverage, eng_start,
        sglang_rid_collision=collision, stage_issue=min(issues, default=None),
    )
