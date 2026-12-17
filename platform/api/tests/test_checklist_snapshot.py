"""Synthetic Gateway snapshots, including changes during one checklist request."""
from copy import deepcopy
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest

from byul_platform.sources import checklist_snapshot as snapshots
from byul_platform.sources import check_update_evidence as update
from byul_platform.sources.checklist_data import CHECKS
from byul_platform.sources.runtime import RuntimeUnauthorized, RuntimeUnavailable


def gateway():
    now = datetime.now(UTC)
    since = (now - timedelta(minutes=10)).isoformat()
    at = (now - timedelta(seconds=1)).isoformat()
    generation = dict(pod="server", container="engine", pod_uid="uid-a", container_id="engine-a", instance_id="instance-a")
    instance = dict(state="ok", current=generation, observed_at=at, scope_started_at=since)
    verification = dict(state="ok", last_confirmed_at=at)
    active = dict(target_id="target", policy_id="pol", policy_version=7, sha256="a" * 64, loaded_at=since)
    summary = dict(target_id="target", registration="ok", verification=verification, instance=instance, gateway_hold=None)
    registration = dict(engine={"kind": "vllm"}, model={"id": "sample"}, state="ok", target_id="target", kubernetes={"namespace": "test", "container": "engine"})
    status = dict(backend_kind="vllm", collectors={"engine_info": "ok", "target_pods": "ok"},
                  run_id="run", observation_session_id="session", target=summary, policy=active)
    target = dict(registration=registration, instance=instance, verification=verification, gateway_hold=None)
    fresh = dict(state="ok", stale_after_s=30, last_success_at=at)
    collectors = [dict(fresh, source="target_pods", data_origin="kubernetes_api", last_value=dict(instance=generation, state="ok")),
                  dict(fresh, source="engine_info", data_origin="external_backend",
                       last_value={"engine.kind": "vllm", "model.ids": ["sample"]})]
    return {"/api/status": status, "/api/target": deepcopy(target), "/api/policy": dict(current=deepcopy(active)),
            "/api/collectors": dict(collectors=deepcopy(collectors)), "/api/tetragon-status": {}, "/api/phase-timeline": {}}


@pytest.mark.parametrize("case, expected", [
    ("model", "mismatch"), ("mock", "missing"), ("origin", "missing"),
    ("ok", "current"), ("changed", "mismatch"), ("session", "mismatch"),
    ("policy", "mismatch"), ("stale", "expired"), ("future", "mismatch"),
    ("duplicate", "missing"), ("forbidden", "restricted"), ("stopped", "missing"),
    ("expired", "expired"), ("pre_scope", "mismatch"), ("other_pod", "mismatch"),
])
def test_checked_snapshot(case, expected):
    docs = gateway()
    target, policy = docs["/api/target"], docs["/api/policy"]["current"]
    rows = docs["/api/collectors"]["collectors"]
    calls = []
    if case == "model":
        rows[1]["last_value"]["model.ids"] = ["different-model"]
    elif case == "mock":
        docs["/api/status"]["backend_kind"] = "mock"
    elif case == "origin":
        rows[0]["data_origin"] = "synthetic"
    elif case == "policy":
        policy["target_id"] = "other"
    elif case == "expired":
        policy["valid_until"] = policy["loaded_at"]
    elif case == "stale":
        rows[1]["last_success_at"] = (datetime.now(UTC) - timedelta(minutes=2)).isoformat()
    elif case == "duplicate":
        rows.append(rows[0])
    elif case == "future":
        target["instance"]["observed_at"] = (datetime.now(UTC) + timedelta(minutes=2)).isoformat()
    elif case == "pre_scope":
        target["verification"]["last_confirmed_at"] = (datetime.now(UTC) - timedelta(hours=1)).isoformat()
    elif case == "other_pod":
        rows[0]["last_value"]["instance"]["pod_uid"] = "other"

    def read(path):
        calls.append(path)
        value = deepcopy(docs[path])
        if path == "/api/collectors" and case == "forbidden":
            raise RuntimeUnauthorized()
        if calls.count(path) == 2:
            if case == "stopped":
                raise RuntimeUnavailable()
            if case == "changed" and path == "/api/target":
                value["instance"]["current"]["container_id"] = "other"
            if case == "session" and path == "/api/status":
                value["observation_session_id"] = "restarted"
        return value

    state = SimpleNamespace(runtime=SimpleNamespace(mode="live", client=SimpleNamespace(get=read)),
                            update=SimpleNamespace(snapshot=lambda: ([], {})))
    items = deepcopy(CHECKS)
    sample = snapshots._sample(state, items, False)
    assert sample["state"] == expected
    assert bool(sample["since"]) == (expected == "current")
    assert len(calls) <= 8 and calls.count("/api/collectors") == 1
    assert len(items) == 37 and all(row["update_execution"]["state"] != "bound" for row in items)


@pytest.mark.parametrize("case", ["completed", "example", "failed", "future"])
def test_measured_execution_timestamp_is_independent_of_current_binding(case):
    now = datetime.now(UTC)
    at = now - timedelta(days=1) if case != "future" else now + timedelta(days=1)
    execution = dict(started_at=at.isoformat(), finished_at=at.isoformat(),
                     status="COMPLETED" if case != "failed" else "FAILED")
    evidence = dict(data_origin="MEASURED" if case != "example" else "EXAMPLE", execution=execution)
    resolved = dict(evidence=evidence, recorded_verdict="FAIL")
    result = update.projection(next(row for row in CHECKS if not row["update"]["retired"]),
                               reason="EXECUTION_OUTSIDE_CURRENT_GENERATION", resolved=resolved)
    assert result["basis"] == "historical" and result["recorded_verdict"] == "FAIL"
    assert result.get("finished_at") == (at.isoformat() if case == "completed" else None)
    assert result["links"]["evidence"] is None



def test_rolling_restart_downgrades_bound_execution(monkeypatch):
    docs = gateway()
    calls = []

    def read(path):
        calls.append(path)
        result = deepcopy(docs[path])
        if path == "/api/status" and calls.count(path) > 1:
            result["observation_session_id"] = "restarted"
        return result

    def resolved(state, rows, *, snapshot, exporter):
        for row in rows:
            row["update_execution"] = dict(state="bound", basis="current", recorded_verdict="FAIL")

    monkeypatch.setattr(update, "attach", resolved)
    state = SimpleNamespace(runtime=SimpleNamespace(mode="live", client=SimpleNamespace(get=read)))
    rows = deepcopy(CHECKS)
    snapshots.attach(state, rows, exporter=False)
    assert len(calls) == 8 and calls.count("/api/phase-timeline") == 1
    for row in rows:
        assert row["operation"]["state"] == "mismatch"
        assert row["update_execution"]["basis"] == "historical"
        assert row["update_execution"]["recorded_verdict"] == "FAIL"


def test_phase_access_denial_is_local_to_phase_checks():
    docs = gateway()
    calls = []

    def read(path):
        calls.append(path)
        if path == "/api/phase-timeline":
            raise RuntimeUnauthorized()
        return deepcopy(docs[path])

    state = SimpleNamespace(runtime=SimpleNamespace(mode="live", client=SimpleNamespace(get=read)),
                            update=SimpleNamespace(snapshot=lambda: ([], {})))
    rows = deepcopy(CHECKS)
    snapshots.attach(state, rows, exporter=False)
    operations = {r["update"]["id"]: r["operation"] for r in rows}
    assert calls.count("/api/phase-timeline") == 1
    for key in ("OBS-02", "LIF-09"):
        assert operations[key]["state"] == "restricted"
        assert not operations[key]["observed_at"]
    assert operations["LIF-07"]["state"] == "monitoring"


def test_bound_pod_limits_reject_tampering_and_revocation(tmp_path):
    from byul_platform.store import FileDocumentStore
    from byul_platform.contracts import canonical_sha256

    store = FileDocumentStore(tmp_path, "policies")
    now = datetime.now(UTC)
    limits = {"require_non_root": True}
    doc = dict(policy_id="local", policy_version="v1", target_ref="engine", status="CONFIRMED",
               validity=dict(valid_from=(now-timedelta(days=1)).isoformat(),
                             valid_until=(now+timedelta(days=1)).isoformat()),
               verification={"values": {"PLT-01": limits}})
    ref = dict(policy_id="local", policy_version="v1", sha256=canonical_sha256(doc))
    file = dict(role="gateway_policy", applied=True, sha256="a" * 64)
    status = dict(policy_bundle={"policy_ref": ref, "files": [file]},
                  policy=dict(valid=True, approval={"state": "verified"}, loaded=True, gateway_active=True,
                              sha256=file["sha256"],
                  policy_id="local", policy_version="v1", target_id="engine"))
    sample = dict(status=status, target={"registration": {"target_id": "engine"}})
    store.append("local", 1, doc, status="CONFIRMED", label=None)
    assert snapshots.pod_limits(store, sample, now) == limits
    assert snapshots.pod_limits(store, sample, now+timedelta(days=2)) is None
    sample["target"]["registration"]["target_id"] = "other"
    assert snapshots.pod_limits(store, sample, now) is None
    sample["target"]["registration"]["target_id"] = "engine"
    file["applied"] = False
    assert snapshots.pod_limits(store, sample, now) is None
    file["applied"] = True
    original = ref["sha256"]
    ref["sha256"] = "0" * 64
    assert snapshots.pod_limits(store, sample, now) is None
    ref["sha256"] = original
    store.append("local", 2, dict(doc, status="REVOKED"), status="REVOKED", label=None)
    assert snapshots.pod_limits(store, sample, now) is None
