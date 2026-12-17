"""Synthetic overlapping Pod events through the incident and request query paths."""
from datetime import datetime, timezone
import json

import pytest

from serving_runtime.observation.query import QueryService
from serving_runtime.observation.store import JsonlStore
from tests.test_plugin_attribution import _gateway_pair, _iso, _tetragon_event


@pytest.mark.parametrize("mismatch", [None, "wrong_uid", "wrong_request", "unconfirmed"])
def test_two_pods_with_identical_process_and_time(tmp_path, mismatch):
    base = datetime(2026, 12, 1, tzinfo=timezone.utc)
    audit = tmp_path / "audit"
    audit.mkdir()
    gateway = JsonlStore(tmp_path / "gateway.jsonl")
    observed = JsonlStore(tmp_path / "events.jsonl")
    service = QueryService(gateway, JsonlStore(tmp_path / "engine.jsonl"), lambda: {},
                           observation_store=observed, engine_audit_path=str(audit))
    events, spans, finals = [], [], []
    for side in ("a", "b"):
        rid, uid = side * 32, "pod-" + side
        start, final = _gateway_pair(base, request_id=rid, upstream_id="chatcmpl-" + rid,
                                     start_s=0, end_s=10, pod_uid=uid)
        final["delivery"]["backend_pod"]["pod_name"] = "engine-" + side
        final["decision"] = {"result": "ALLOWED"}
        final["auth"] = {"state": "authenticated", "principal_id": "actor-" + side,
                         "roles": ["inference"], "method": "bearer_sha256"}
        gateway.append(start)
        finals.append(final)
        event = _tetragon_event(base, event_key=side * 64, at_s=5, pid=1001, tid=1001, pod_uid=uid)
        event["pod"]["pod"] = "engine-" + side
        event["event_type"] = "process_exec"
        event["process"]["parent"] = {"pid": 1000}
        if side == "b" and mismatch == "unconfirmed":
            event["identity"] = {"state": "unavailable", "reason": "event_outside_identity_window"}
        observed.append(event)
        events.append(event)
        reference = "a" * 32 if side == "b" and mismatch == "wrong_request" else rid
        spans.append({
            "schema_version": "engine-audit-event/1.0", "record_kind": "sys_audit",
            "engine": "vllm", "plugin_version": "0.1.0", "plugin_sha256": "b" * 64,
            "audit_event": "subprocess.Popen", "detail": {"executable": "id"},
            "scope": "request", "request_id": "chatcmpl-" + reference,
            "gateway_request_id": reference, "batch_request_ids": None,
            "pod_uid": "pod-a" if mismatch == "wrong_uid" else uid,
            "pid": 1000, "tid": 2003, "mono_ns": 4_000_000_000, "wall": _iso(base, 5),
        })
    for final in reversed(finals):
        gateway.append(final)
    (audit / "engine_audit.jsonl").write_text("".join(json.dumps(row) + "\n" for row in spans))
    projected = service.attribute_observations(events)
    assert len(projected) == 2
    for side, row in zip(("a", "b"), projected):
        request = row["request_attribution"]["request"]
        evidence = request["attribution_evidence"]
        match = evidence["plugin_match"]
        if side == "b" and mismatch:
            assert match is None
            if mismatch == "unconfirmed":
                assert request["reason"] == "actor_identity_unconfirmed"
                assert not request["candidates"]
            continue
        if mismatch == "wrong_uid":
            # Both audit rows claim Pod A, PID 1000 and the same executable
            # at the same instant. B is missing from A's Gateway candidates.
            assert side == "a" and match is None
            assert evidence["tier"] == "plugin_candidates"
            assert evidence["reason"] == "unresolved_audit"
            assert [r["request_id"] for r in evidence["plugin_matches"]] == ["a" * 32]
            continue
        assert evidence["tier"] == "plugin_matched"
        assert match["request_id"] == side * 32
        detail = service.detail(match["request_id"], lambda _: {}, "1" * 32)
        final, = [r for r in detail["gateway_records"] if r["phase"] == "final"]
        assert final["auth"]["principal_id"] == "actor-" + side
        assert final["delivery"]["backend_pod"]["pod_uid"] == "pod-" + side
        entries = detail["tetragon_attribution"]["entries"]
        assert [entry["event_id"] for entry in entries] == ["feed:" + side * 64]
