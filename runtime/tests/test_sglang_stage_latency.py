"""Stage-latency correlation through the SGLang Gateway response receipt."""

from datetime import datetime, timedelta, timezone
import json

import pytest


@pytest.mark.parametrize("journal_on_disk", [False, True])
@pytest.mark.parametrize("case", ["confirmed", "missing", "invalid", "other_engine", "unattempted", "collision", "conflicting_finals"])
def test_stage_latency_uses_only_confirmed_sglang_native_rid(tmp_path, journal_on_disk, case):
    from serving_runtime.observation.plugin_attribution import query_stage_latency_window
    from test_plugin_attribution import _gateway_pair

    base = datetime(2026, 12, 2, tzinfo=timezone.utc)
    gateway_id, native_rid = "1" * 32, "a" * 32

    def at(offset):
        return (base + timedelta(seconds=offset)).isoformat()

    def gateway_pair(gateway_id, pod):
        rows = _gateway_pair(base, request_id=gateway_id, upstream_id=gateway_id,
                             start_s=0, end_s=8, pod_uid=pod)
        for row in rows:
            row["backend_kind"] = "sglang"
        rows[-1]["delivery"]["sglang_response_rid"] = native_rid
        return rows

    rows = gateway_pair(gateway_id, "pod-a")
    if case == "missing":
        rows[-1]["delivery"].pop("sglang_response_rid")
    if case == "invalid":
        rows[-1]["delivery"]["sglang_response_rid"] = native_rid.upper()
    if case == "other_engine":
        rows[-1]["backend_kind"] = "vllm"
    if case == "unattempted":
        rows[-1]["delivery"]["attempted"] = False
    if case == "collision":
        rows += gateway_pair("2" * 32, "pod-b")
    if case == "conflicting_finals":
        duplicate = rows[-1].copy()
        duplicate["delivery"] = {**duplicate["delivery"], "sglang_response_rid": "b" * 32}
        rows.append(duplicate)

    audit_path = tmp_path / "engine.jsonl"
    audit_path.write_text(json.dumps({
        "stage": "tokenize", "engine": "sglang", "request_id": native_rid,
        "start_wall": at(2), "end_wall": at(4), "cpu_ns": 1_500_000_000,
        "pod_uid": "pod-a", "pid": 101, "tid": 101,
    }) + "\n")
    records = rows
    if journal_on_disk:
        records = tmp_path / "gateway.jsonl"
        records.write_text("".join(json.dumps(row) + "\n"
                                   for row in sorted(rows, key=lambda item: item["recorded_at"])))
    clock = {"schema_version": "runtime-node-clock-sample/1.0", "node": "gpu-1",
             "gateway_observation_session_id": "1" * 32, "evidence_sha256": "f" * 64,
             "valid_from": at(0), "sampled_at": at(3), "valid_until": at(8),
             "offset_lower_ms": -1, "offset_upper_ms": 1}
    result = query_stage_latency_window(records, audit_path, start_at=at(1), end_at=at(6),
                                        clock_sample=clock, pod="pod-a", min_stage_duration_ms=500)
    if case in {"confirmed", "collision"}:
        assert [record["request_id"] for record in result["matched_stages"]] == [gateway_id]
        assert "sglang_response_rid" not in json.dumps(result)
    else:
        assert result["matched_stages"] == []
    if case == "confirmed":
        assert result["verdict"] == "sole"
        assert result["sole_request"]["request_id"] == gateway_id
    else:
        assert result["sole_request"] is None
    if case == "collision":
        assert result["verdict"] == "candidate_set"
        assert result["reason"] == "sglang_rid_collision"
