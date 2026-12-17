"""Join stage and membership observations without treating a batch as a cause."""
from datetime import datetime, timedelta, timezone
import json

import pytest

from serving_runtime.observation.stage_latency import query_stage_latency_window
from test_plugin_attribution import _gateway_pair

BASE = datetime(2026, 12, 11, tzinfo=timezone.utc)
A, B = "a"*32, "b"*32


def at(second):
    return (BASE + timedelta(seconds=second)).isoformat()


def query(tmp_path, records, pod=None, *, journal=False, fault=None):
    gateway = []
    for rid in (A, B):
        gateway.extend(_gateway_pair(BASE, request_id=rid, upstream_id="chatcmpl-"+rid,
                                     start_s=0, end_s=9))
    if fault == "repeated":
        gateway.append(dict(gateway[1], principal_id="other"))
    if fault == "early":
        gateway[0]["recorded_at"] = at(6)
    if fault == "missing":
        gateway[1].pop("delivery")
    if journal:
        rows = sorted(gateway, key=lambda row: row["recorded_at"])
        gateway = tmp_path / "gw.jsonl"
        gateway.write_text("".join(json.dumps(row)+"\n" for row in rows))
    audit = tmp_path / "audit.jsonl"
    audit.write_text("".join(json.dumps(row)+"\n" for row in records))
    clock = dict(schema_version="runtime-node-clock-sample/1.0", node="gpu-node-1",
                 gateway_observation_session_id="1"*32, evidence_sha256="a"*64,
                 valid_from=at(0), sampled_at=at(3), valid_until=at(10),
                 offset_lower_ms=-1, offset_upper_ms=1)
    return query_stage_latency_window(gateway, audit, start_at=at(1), end_at=at(8),
                                      clock_sample=clock, pod=pod, min_stage_duration_ms=500)


def stage(rid, **changes):
    return dict(stage="tokenize", request_id="chatcmpl-"+rid, pod_uid="pod-uid-a", pid=21, tid=22,
                start_wall=at(2), end_wall=at(3), cpu_ns=700_000_000, stage_id=4) | changes


def batch(tick, members, **changes):
    return dict(schema_version="engine-audit-batch/1.0", record_kind="batch_window",
                batch_size=len(members), batch_changed=False, dispatched_async=False,
                batch_tick=tick, batch_complete=True, batch_request_ids=members, outcome="ok",
                stage="vllm_execute_model", engine="vllm", pod_uid="pod-uid-a", pid=21, tid=22,
                start_wall=at(tick), end_wall=at(tick+.5)) | changes


@pytest.mark.parametrize("other", [
    stage("f"*32), stage(B, scope="background"), stage(B, scope="startup"),
    stage(A, scope="batch", batch_request_ids=[A, B]), stage(A, end_wall=at(1.5)),
])
def test_unresolved_or_non_request_stage_prevents_sole(tmp_path, other):
    result = query(tmp_path, [stage(A), other])
    assert result["verdict"] == "candidate_set"
    assert result["sole_request"] is None
    assert [s["request_id"] for s in result["matched_stages"]] == [A]


def test_member_changes_are_not_individual_stage_proof(tmp_path):
    result = query(tmp_path, [batch(2, [A, B]), batch(3, [B]), batch(4, [B, "private-engine-id"])])
    assert result["sole_request"] is None and not result["matched_stages"]
    rows = result["batch_windows"]
    assert [r["request_ids"] for r in rows] == [[A, B], [B], [B]]
    assert [r["complete"] for r in rows] == [True, True, False]
    assert "private-engine-id" not in json.dumps(result)


def test_pod_filter_preserves_independent_stage(tmp_path):
    result = query(tmp_path, [stage(A), stage("f"*32, pod_uid="other"),
                              batch(3, [B], pod_uid="other")], pod="vllm-0")
    assert result["verdict"] == "sole"
    assert result["matched_stages"][0]["stage_id"] == 4
    assert result["batch_windows"] == []


@pytest.mark.parametrize("journal", [True, False])
@pytest.mark.parametrize("fault", ["repeated", "early", "missing"])
def test_stage_and_batch_require_consistent_request_interval(tmp_path, journal, fault):
    result = query(tmp_path, [stage(A), batch(2, [A])], journal=journal, fault=fault)
    assert result["sole_request"] is None
    assert not result["batch_windows"][0]["complete"]
    assert not result["batch_windows"][0]["request_ids"]
