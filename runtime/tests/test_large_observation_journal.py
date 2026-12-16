"""Opt-in 500MB Gateway readiness and RSS regression."""

import json
import os
from pathlib import Path
import resource
import sys
import time
from urllib.request import urlopen

import pytest

from serving_runtime.config.config import MVPConfig
from serving_runtime.devtools.mock_engine import MockEngine
from serving_runtime.gateway.app import GatewayApp
from serving_runtime.policy.policy import load_policy


@pytest.mark.skipif(os.environ.get("BYUL_TEST_LARGE_OBSERVATION_JOURNAL") != "1", reason="allocates 500 MB on disk")
def test_gateway_reaches_ready_below_one_gib_with_large_observation_journal(tmp_path):
    policy = Path(__file__).parents[1] / "examples/mvp/policy.json"
    journal = tmp_path / "observations.jsonl"
    row = (json.dumps({
        "source": "hubble", "observed_at": "2026-12-11T06:00:00+00:00", "metadata": "x" * 548,
    }) + "\n").encode()
    chunk = row * 1000
    with journal.open("wb") as file:
        for _ in range(500_000_000 // len(chunk) + 1):
            file.write(chunk)
    journal.chmod(0o600)
    feed = tmp_path / "feed.jsonl"
    feed.touch(mode=0o600)
    with MockEngine(port=0) as engine:
        config = MVPConfig(
            gateway_port=0, engine_port=0, data_dir=str(tmp_path), observation_feeds=(("hubble", str(feed)),),
        )
        deadline = time.monotonic() + 90
        with GatewayApp(config, load_policy(policy), engine.address) as gateway:
            host, port = gateway.address
            while time.monotonic() < deadline:
                with urlopen(f"http://{host}:{port}/api/status", timeout=5) as response:
                    status = json.load(response)
                if status.get("status") == "ok" and status["collectors"]["record_retention"] == "ok":
                    break
                time.sleep(0.2)
            else:
                pytest.fail("Gateway did not reach ready status with successful startup retention")
    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    peak_bytes = peak if sys.platform == "darwin" else peak * 1024
    assert peak_bytes < 1024**3


@pytest.mark.skipif(os.environ.get("BYUL_TEST_LARGE_OBSERVATION_JOURNAL") != "1", reason="allocates 500 MB on disk")
def test_indexed_incident_keeps_only_marker_across_engine_generation_change(tmp_path):
    from datetime import datetime, timedelta, timezone

    from serving_runtime.observation.event_key_index import EventKeyIndex
    from serving_runtime.observation.store import JsonlStore
    from test_plugin_attribution import _gateway_pair, _tetragon_event
    from tools.tetragon_clock_sample import Bracket, make_clock_sample

    base = datetime(2026, 12, 11, tzinfo=timezone.utc)
    session = "1" * 32
    marked, normal_a, normal_b, prior = (letter * 32 for letter in "abcd")
    audit = tmp_path / "engine-audit"
    audit.mkdir()
    snapshot = tmp_path / "identities.json"
    gateway = JsonlStore(tmp_path / "gateway_records.jsonl")
    observations = JsonlStore(tmp_path / "observations.jsonl")

    def t(seconds):
        return (base + timedelta(seconds=seconds)).isoformat()

    def bracket(seconds):
        point = round(seconds * 1_000_000_000)
        wall = int(base.timestamp()) * 1_000_000_000 + point
        return Bracket(wall - 500_000, wall + 500_000, point, point + 1_000_000,
                       wall, 1, point, "00000000-0000-0000-0000-000000000001")

    samples = [
        make_clock_sample(
            bracket(at), bracket(at + 0.5), node="gpu-node-1", session=session, context="test",
            agent_uid="sensor-generation", gateway={"pod_uid": "gateway-generation"},
        )
        for at in (1, 7.2)
    ]
    snapshot.write_text(json.dumps({
        "schema_version": "runtime-tetragon-identities/1.0", "state": "ok", "context": "test",
        "generated_at": t(8), "records": [], "policies": [], "clock_samples": samples,
    }), encoding="utf-8")
    snapshot.chmod(0o600)
    for label in (marked, normal_a, normal_b, prior):
        completed = label == prior
        for row in _gateway_pair(
            base, request_id=label, upstream_id=f"chatcmpl-{label}",
            start_s=0 if completed else 2.4, end_s=2.5 if completed else 6.5,
            pod_uid="prior-engine-uid" if completed else "pod-uid-a", session=session,
        ):
            gateway.append({**row, "auth": {"principal_id": label[0]}})
    event = _tetragon_event(base, event_key="e" * 64, at_s=4, pid=101, tid=101, session=session)
    event["identity"].pop("clock_sample")
    event.update(event_type="process_exec")
    event["process"]["parent"] = {"pid": 100}
    observations.append(event)
    distant = (json.dumps({"source": "hubble", "observed_at": t(20_000), "metadata": "x" * 550}) + "\n").encode()
    block = distant * 1000
    with observations.path.open("ab") as file:
        for _ in range(500_000_000 // len(block) + 1):
            file.write(block)
    EventKeyIndex(observations).db.close()

    for file_no in range(150):
        matching = file_no == 0
        data = {
            "record_kind": "sys_audit", "scope": "request", "audit_event": "subprocess.Popen",
            "detail": {"executable": "id"}, "request_id": f"chatcmpl-{marked if matching else prior}",
            "pod_uid": "pod-uid-a" if matching else "prior-engine-uid", "pid": 100, "tid": 100, "wall": t(4),
        }
        (audit / f"engine_audit.api.pid{file_no + 100}.jsonl").write_text(json.dumps(data) + "\n")

    config = MVPConfig(
        data_dir=str(tmp_path), engine_audit_dir=str(audit), tetragon_identities_path=str(snapshot),
        kube_context="test", request_deadline_s=300,
    )
    policy = Path(__file__).parents[1] / "examples/mvp/policy.json"
    with MockEngine(port=0) as engine:
        app = GatewayApp(config, load_policy(policy), engine.address)
    edges = {"start_at": t(3.5), "end_at": t(4.5), "pod": "pod-uid-a"}
    result = app.incident_query("attribute", **edges)
    assert result["window"]["clock_state"] == "bounded"
    assert not result["observation_coverage"]["truncated"] and not result["audit_coverage"]["truncated"]
    request, = [row["request_attribution"]["request"] for row in result["events"]]
    assert {candidate["request_id"] for candidate in request["candidates"]} == {marked, normal_a, normal_b}
    match = request["attribution_evidence"]
    assert match["tier"] == "plugin_matched"
    assert [hit["request_id"] for hit in match["plugin_matches"]] == [marked]

    from serving_runtime.enforcement.clock_history import snapshot_clock_resolver
    from serving_runtime.observation.request_attribution import project_request_attribution, project_request_observations

    late_clock = snapshot_clock_resolver(snapshot, lambda: "test", archived=True)
    # The event is outside the recent tail; a selected event still qualifies on
    # the live list path when the indexed incident window is complete.
    listing = project_request_attribution(
        [event], gateway, observation_store=observations, observation_coverage={"truncated": True},
        gateway_margin_s=app.request_deadline_s, engine_audit_path=audit, late_clock=late_clock,
    )
    assert listing[0]["request_attribution"]["request"]["attribution_evidence"]["tier"] == "plugin_matched"
    marked_records = [row for row in gateway.read_all()[0] if row["request_id"] == marked]
    detail = project_request_observations(
        marked, marked_records, observations, gateway, engine_audit_path=audit,
        gateway_margin_s=app.request_deadline_s, late_clock=late_clock,
    )
    assert detail["observation_window"] == "read"
    assert [entry["attribution_evidence"]["tier"] for entry in detail["entries"]] == ["plugin_matched"]

    snapshot.unlink()
    denied = app.incident_query("attribute", **edges)
    assert denied["window"]["clock_state"] == "clock_unknown"
    assert all(row["request_attribution"]["request"]["attribution_evidence"]["tier"] != "plugin_matched"
               for row in denied["events"])

    from serving_runtime.observation.observation_time_index import database_path

    database_path(observations.path).write_bytes(b"corrupt")
    denied = app.incident_query("attribute", **edges)
    assert denied["observation_coverage"]["truncated"] and not denied["events"]
