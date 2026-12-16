"""Replay the previous AWS round without changing its captured inputs."""

from datetime import datetime, timedelta
import gzip
import json
import os
from pathlib import Path
import shutil
import tarfile
from unittest.mock import patch

import pytest

from serving_runtime.cli import main
from serving_runtime.enforcement.clock_history import snapshot_clock_resolver
from serving_runtime.observation.request_attribution import project_request_attribution
from serving_runtime.observation.request_attribution import attribute_incident_window
from serving_runtime.observation.store import JsonlStore
from test_host_collector_bootstrap import collector


def test_previous_field_clock_gate_and_incident_agree(tmp_path, capsys):
    evidence = os.environ.get("BYUL_PREVIOUS_CLOCK_FIELD")
    if not evidence:
        pytest.skip("set BYUL_PREVIOUS_CLOCK_FIELD to the preserved 17-4 directory")
    field = Path(evidence)
    inputs = field / "inputs"
    for name in ("observations", "gateway_records"):
        destination = tmp_path / f"{name}.jsonl"
        with gzip.open(inputs / f"{name}.jsonl.gz", "rb") as raw, destination.open("wb") as dst:
            shutil.copyfileobj(raw, dst)
        destination.chmod(0o600)
    with tarfile.open(inputs / "sensors.tar.gz") as tar:
        tar.extractall(tmp_path, filter="data")
    with tarfile.open(inputs / "engine-audit.tar.gz") as tar:
        tar.extractall(tmp_path, filter="data")
    def saved(name):
        return json.loads((field / name).read_text())
    expected_event, = saved("gate-verdict.json")["operator"]
    key = expected_event["event_key"]
    status = saved("status.json")
    operator = saved("overlap.json")["operator"]
    old_incident = saved("incident.json")
    window = old_incident["window"]
    keys = {row["event_key"].encode() for row in old_incident["events"]}
    events = [json.loads(row) for row in (tmp_path / "observations.jsonl").read_bytes().splitlines()
              if any(ref in row for ref in keys)]
    assert len(events) == len(keys)
    snapshot = tmp_path / "tetragon-identities.json"
    context = "byul-runtime-e1"
    session = status["observation_session_id"]
    resolver = snapshot_clock_resolver(snapshot, lambda: context, session=session, archived=True)
    live = project_request_attribution(
        events, JsonlStore(tmp_path / "gateway_records.jsonl"), late_clock=resolver,
        engine_audit_path=tmp_path / "engine-audit",
    )
    with patch("serving_runtime.cli.version", return_value="source-test"):
        assert main([
            "incident", "attribute", "--start", window["start_at"], "--end", window["end_at"],
            "--pod", operator["pod"], "--gateway-records", str(tmp_path / "gateway_records.jsonl"),
            "--observation-records", str(tmp_path / "observations.jsonl"),
            "--engine-audit-dir", str(tmp_path / "engine-audit"),
            "--clock-snapshot", str(snapshot), "--clock-context", context,
        ]) == 0
    payload = json.loads(capsys.readouterr().out)
    cli, = [row for row in payload["events"] if row.get("event_key") == key]
    archived, = [row for row in saved("tetragon.json")["observations"] if row.get("event_key") == key]
    def verdict(row):
        result = row["request_attribution"]
        request = result["request"]
        return (result["actor_state"], request.get("clock_derivation"), request["clock"],
                request["state"], request["reason"], request["candidates"],
                request["attribution_evidence"]["plugin_match"])
    assert {row["event_key"]: verdict(row) for row in payload["events"]} == {
        row["event_key"]: verdict(row) for row in live
    }
    legacy_clock = verdict(archived)[2]
    # c34620b5 adds the recorded clock-progress uncertainty on both ends
    # of this bridge. The capture's calibration samples are unchanged.
    expected_clock = dict(legacy_clock, bridge_version=2)
    # Independent reference for each retained bridge: maximum monotonic
    # read bracket plus 10 ms uptime resolution and 1 us node precision.
    bracket_ns = {
        "d9c8d0eef0be28ad6d83e2d39f66b818570c04c417f81b42e7c8f3d1a3d80d04": 151_339_719,
        "9adbe579c2384fd5d14f58bb23c5641c6a7aedb6c8561c2d0fbe440dc723089b": 138_010_447,
        "dcc41aa4666f45596601a36aa3533bd82d3c0ea7c2475425a0d5457e170d15da": 93_210_184,
    }[legacy_clock["evidence_sha256"]]
    uncertainty = timedelta(milliseconds=(bracket_ns + 10_001_000 + 999_999) // 1_000_000)
    for field, offset in (("gateway_earliest_at", -uncertainty), ("gateway_latest_at", uncertainty)):
        expected_clock[field] = (datetime.fromisoformat(legacy_clock[field]) + offset).isoformat()
    legacy_verdict = verdict(archived)
    assert verdict(cli) == (*legacy_verdict[:2], expected_clock, *legacy_verdict[3:])
    assert verdict(cli)[:2] == ("confirmed", "bridged")
    assert verdict(cli)[-1] is None
    assert all(row["request_attribution"]["request"]["attribution_evidence"]["plugin_match"] is None
               for row in payload["events"])
    assert collector.operator_exec_samples(tmp_path / "tetragon.jsonl", operator, live, {operator["node"]}, session) == (1, 1)


def test_field_exec_gateway_and_incident_share_windowed_audit_verdict(tmp_path):
    evidence = os.environ.get("BYUL_CLOCK_EXEC_FIELD")
    if not evidence:
        pytest.skip("set BYUL_CLOCK_EXEC_FIELD to the preserved 17-3 directory")
    a, c, marker, _ = _replay_exec(tmp_path, Path(evidence))
    assert a["attribution_evidence"]["tier"] == c["attribution_evidence"]["tier"] == "plugin_matched"
    assert a["attribution_evidence"]["plugin_match"] == c["attribution_evidence"]["plugin_match"]
    assert c["attribution_evidence"]["plugin_match"]["request_id"] == marker


def test_unconfirmed_field_event_does_not_acquire_a_principal(tmp_path):
    evidence = os.environ.get("BYUL_UNCONFIRMED_EXEC_FIELD")
    if not evidence:
        pytest.skip("set BYUL_UNCONFIRMED_EXEC_FIELD to the first 17-3 capture")
    api, cli, _, raw = _replay_exec(tmp_path, Path(evidence))
    assert raw["event_key"] == "1d5ea29dcf8bde6588b6e6f3f0ce360c5a6827f0cd3ea204e76f7f63e0b0350d"
    assert raw["identity"]["reason"] == "event_outside_identity_window"
    for result in (api, cli):
        assert result["reason"] == "actor_identity_unconfirmed"
        assert result["candidates"] == []
        assert result["attribution_evidence"]["tier"] == "time_window_only"
        assert result["attribution_evidence"]["plugin_match"] is None


def _replay_exec(tmp_path, field):
    inputs = field / "inputs"
    incident = json.loads((field / "incident.json").read_text())
    expected, = [row for row in incident["events"] if row.get("kind") == "process_exec"
                 and row.get("binary") == "/usr/bin/id"]
    marker = json.loads((field / "marker.http.json").read_text())["request_id"]
    status = json.loads((field / "status.json").read_text())
    for name in ("observations", "gateway_records"):
        destination = tmp_path / f"{name}.jsonl"
        with gzip.open(inputs / f"{name}.jsonl.gz", "rb") as source, destination.open("wb") as target:
            shutil.copyfileobj(source, target)
        destination.chmod(0o600)
    for filename in ("sensors.tar.gz", "engine-audit.tar.gz"):
        with tarfile.open(inputs / filename) as archive:
            archive.extractall(tmp_path, filter="data")
    key = expected["event_key"]
    raw, = [json.loads(row) for row in (tmp_path / "observations.jsonl").read_bytes().splitlines() if key.encode() in row]
    snapshot = tmp_path / "tetragon-identities.json"
    context = "byul-runtime-e1"
    resolver = snapshot_clock_resolver(snapshot, lambda: context, session=status["observation_session_id"], archived=True)
    api, = project_request_attribution([raw], JsonlStore(tmp_path / "gateway_records.jsonl"),
                                        late_clock=resolver, engine_audit_path=tmp_path / "engine-audit")
    window = incident["window"]
    current = attribute_incident_window(
        gateway_records_path=tmp_path / "gateway_records.jsonl", engine_audit_path=tmp_path / "engine-audit",
        observation_records_path=tmp_path / "observations.jsonl", start_at=window["start_at"],
        end_at=window["end_at"], pod=window["pod"], clock_snapshot_path=snapshot, clock_context=context,
    )
    cli, = [row for row in current["events"] if row.get("event_key") == key]
    a = api["request_attribution"]["request"]
    c = cli["request_attribution"]["request"]
    assert (a["clock"], a["candidates"]) == (c["clock"], c["candidates"])
    return a, c, marker, raw
