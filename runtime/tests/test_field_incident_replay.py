"""Replay sanitized field records through the incident CLI without a Gateway or cluster."""

from collections import Counter
from datetime import datetime, timedelta
import hashlib
from importlib.metadata import PackageNotFoundError, version
from os import link
import json
from pathlib import Path
from shutil import copytree
from unittest.mock import patch
from zipfile import ZipFile

import pytest

from serving_runtime.cli import main
from serving_runtime.enforcement.events import parse_hubble, parse_tetragon
from serving_runtime.observation.request_attribution import _normalize_raw_tetragon_row

FIXTURE = Path(__file__).parent / "data/field_replay/field.zip"


def read_jsonl(path):
    return [json.loads(line) for line in path.read_bytes().splitlines()]


def write_jsonl(path, rows):
    path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")


@pytest.fixture(scope="module")
def replay(tmp_path_factory):
    root = tmp_path_factory.mktemp("field")
    with ZipFile(FIXTURE) as zipped:
        zipped.extractall(root)
    return root, json.loads((root / "cases.json").read_text())


def query(root, case, window, capsys, *, inputs=None, scoped=True, audit_path=None):
    gateway, observation = inputs or (root / "gateway.jsonl", root / case / "tetragon.jsonl")
    args = [
        "incident", "stage-latency" if case == "17-1" else "attribute",
        "--start", window["start"], "--end", window["end"],
        "--gateway-records", str(gateway), "--observation-records", str(observation),
        "--engine-audit-dir", str(audit_path or root / "audit"),
    ]
    if scoped:
        args += ["--pod", window["pod"]]
    if case == "17-1":
        args += ["--min-ms", "100"]
    try:
        version("serving-runtime")
    except PackageNotFoundError:
        # Source-only test environments lack distribution metadata. The CLI
        # uses this string only for --version, not for query processing.
        with patch("serving_runtime.cli.version", return_value="source-test"):
            status = main(args)
    else:
        status = main(args)
    assert status == 0
    result = capsys.readouterr()
    assert result.err == ""
    return json.loads(result.out)


@pytest.mark.parametrize("case", ["17-3", "17-2", "17-4"])
def test_original_attribution_matches_field(replay, case, capsys):
    root, metadata = replay
    window = metadata["cases"][case]
    result = query(root, case, window, capsys)
    counts = Counter()
    for event in result["events"]:
        attr = event["request_attribution"]
        request = attr["request"]
        counts["|".join((event["event_type"], request["state"], request["reason"]))] += 1
        assert request["candidates"] == []
        assert request["attribution_evidence"]["plugin_match"] is None
    assert counts == window["counts"]


def latency_summary(result):
    summary = {key: result[key] for key in ("verdict", "reason", "sole_request") if key in result}
    summary["candidates"] = [row["request_id"] for row in result["candidates"]]
    summary["metrics"] = [
        {key: row[key] for key in ("stage", "metric", "cpu_ms", "elapsed_ms")}
        for row in result["matched_stages"]
    ]
    return summary


@pytest.mark.parametrize("scoped", [True, False])
def test_original_stage_latency_matches_field(replay, scoped, capsys):
    root, metadata = replay
    window = metadata["cases"]["17-1"]
    result = query(root, "17-1", window, capsys, scoped=scoped)
    assert latency_summary(result) == window["scoped" if scoped else "unscoped"]


def test_original_hubble_corroborates_only_the_sensor_flow(replay):
    root, _ = replay
    rows = [parse_hubble(row, data_origin="real") for row in read_jsonl(root / "17-3" / "hubble.jsonl")]
    assert len(rows) == 2
    assert all(row["verdict"] == "dropped" and row["reason"] == "POLICY_DENIED"
               and row["dst"]["port"] == 443 for row in rows)
    for case in ("17-2", "17-4", "17-1"):
        assert read_jsonl(root / case / "hubble.jsonl") == []


def supplemented(replay, case, tmp_path, *, bind_scope=False):
    root, metadata = replay
    window = metadata["cases"][case]
    records = read_jsonl(root / "gateway.jsonl")
    matching = []
    for row in records:
        if row["phase"] != "final" or not row["delivery"]["attempted"]:
            continue
        uid = row["target"]["pod_uid"]
        target = metadata["targets"].get(uid)
        if target is None:
            continue
        row["delivery"]["backend_pod"] = {
            "source": "direct_pod", "namespace": window["namespace"], "pod_uid": uid, **target,
        }
        if target["pod_name"] == window["pod"] and window["start"] <= row["recorded_at"] <= window["end"]:
            matching.append(row)
    (scope,) = {(row["environment"], row["run_id"], row["observation_session_id"]) for row in matching}
    (pod_uid,) = {row["target"]["pod_uid"] for row in matching}
    environment, run_id, session = scope
    node = metadata["targets"][pod_uid]["node"]
    start, end = (datetime.fromisoformat(window[key]) for key in ("start", "end"))
    sample = {
        "schema_version": "runtime-node-clock-sample/1.0", "node": node,
        "gateway_observation_session_id": session, "valid_from": start.isoformat(), "valid_until": end.isoformat(),
        "sampled_at": (start + (end - start) / 2).isoformat(), "offset_lower_ms": 0, "offset_upper_ms": 0,
        "evidence_sha256": hashlib.sha256(f"counterfactual-{case}".encode()).hexdigest(),
    }
    events = read_jsonl(root / case / "tetragon.jsonl")
    observations = []
    sample_attached = False
    for event in events:
        kind = next(key for key in event if key.startswith("process_"))
        pod = event[kind]["process"].get("pod", {})
        if pod.get("name") == window["pod"]:
            assert pod.get("uid", pod_uid) == pod_uid
            assert event["node_name"] == node
            sample_attached = True
            event["identity"] = {
                "state": "confirmed", "node": node, "pod_uid": pod_uid, "clock_sample": sample,
            }
            if bind_scope:
                parse_errors = [0]
                event = _normalize_raw_tetragon_row(event, parse_errors)
                assert parse_errors == [0]
                event.update(environment=environment, run_id=run_id)
        observations.append(event)
    if case == "17-1" and not sample_attached:
        # A separate sample is needed if the archived window has no target Pod event.
        observations.append({"observed_at": sample["sampled_at"], "clock_sample": sample})
    gw_file, obs_file = tmp_path / "gateway.jsonl", tmp_path / "tetragon.jsonl"
    write_jsonl(gw_file, records)
    write_jsonl(obs_file, observations)
    return gw_file, obs_file


def summarize(result, case):
    if case == "17-1":
        return latency_summary(result)
    counts = Counter()
    events = []
    for event in result["events"]:
        request = event["request_attribution"]["request"]
        evidence = request.get("attribution_evidence", {})
        counts["|".join((request["state"], request["reason"], evidence.get("tier", "")))] += 1
        if (event.get("process") or {}).get("binary") in {"/usr/bin/id", "/usr/local/bin/vllm"}:
            events.append({
                "type": event["event_type"], "time": event["observed_at"], "process": event["process"],
                "reason": request["reason"], "candidates": [x["request_id"] for x in request["candidates"]],
                "exclusivity": request.get("exclusivity"), "tier": evidence.get("tier"),
                "evidence_reason": evidence.get("reason"),
                "match": evidence.get("plugin_match"),
            })
    return {"counts": counts, "events": events}


@pytest.mark.parametrize(("case", "bind_scope"), [
    ("17-3", False), ("17-2", False), ("17-4", False), ("17-1", False),
    ("17-3", True), ("17-2", True), ("17-4", True),
])
def test_supplemented_field_inputs(replay, case, bind_scope, capsys, tmp_path):
    root, metadata = replay
    window = metadata["cases"][case]
    inputs = supplemented(replay, case, tmp_path, bind_scope=bind_scope)
    result = query(root, case, window, capsys, inputs=inputs)
    summary = summarize(result, case)
    if case == "17-1":
        assert result["window"]["clock_state"] == "bounded"
        # The archived span predated Pod UID recording; it cannot qualify for this Pod.
        assert summary == {**window["scoped"], "candidates": [
            row["request_id"] for row in result["time_window_candidates"]
        ]}
    elif not bind_scope:
        assert summary["counts"] == {"unknown|event_scope_incomplete|time_window_only": sum(window["counts"].values())}
    elif case == "17-3":
        matched, = (event for event in summary["events"] if event["type"] == "process_exec")
        marker = next(key for key, label in metadata["roles"][case].items() if label == "marker")
        assert matched["tier"] == "plugin_matched"
        assert matched["match"]["request_id"] == marker
        assert matched["match"]["audit_event"] == "subprocess.Popen"
        assert set(matched["candidates"]) == set(metadata["roles"][case])
        assert not any(event["match"] for event in summary["events"] if event["type"] == "process_exit")
    elif case == "17-2":
        assert summary["counts"] == {
            "candidate|time_overlap|time_window_only": 1,
            "unknown|no_time_overlap|time_window_only": 24,
        }
        candidates = next(event for event in summary["events"] if event["reason"] == "time_overlap")
        assert set(candidates["candidates"]) == set(metadata["roles"][case])
        assert candidates["exclusivity"]["reasons"] == ["multiple_candidates"]
    else:
        assert summary["counts"] == {"candidate|time_overlap|time_window_only": 4}
        assert not any(event["match"] for event in summary["events"])
        assert all(set(event["candidates"]) == set(metadata["roles"][case]) and event["exclusivity"] == {
            "state": "unknown", "reasons": ["journal_starts_too_close_to_event"]
        } for event in summary["events"])


def test_audit_pids_and_slots_explain_field_gaps(replay):
    root, metadata = replay
    marker = {case: next(key for key, label in metadata["roles"][case].items() if label == "marker")
              for case in ("17-3", "17-2")}
    audits = [row for path in (root / "audit").glob("engine_audit.*.jsonl*") for row in read_jsonl(path)]
    slots = []
    for path in sorted((root / "audit").glob("*.slots")):
        data = path.read_bytes()
        sidecar = json.loads(Path(str(path) + ".relay.json").read_text())
        assert hashlib.sha256(data).hexdigest() == sidecar["sha256"]
        assert len(data) == sidecar["size"] == 65536
        slots.extend(json.loads(data[i:i + 1024]) for i in range(0, len(data), 1024) if data[i:i + 1024].strip())
    assert len(slots) == 94 and all(row["state"] == "exited" for row in slots)
    raw_exec, = (row for row in read_jsonl(root / "17-3" / "tetragon.jsonl")
              if row.get("process_exec", {}).get("process", {}).get("binary") == "/usr/bin/id"
              and row["process_exec"]["process"].get("pod", {}).get("name") == metadata["cases"]["17-3"]["pod"])
    event = raw_exec["process_exec"]
    assert parse_tetragon(raw_exec, data_origin="real")["process"]["parent"] == {
        "pid": event["parent"]["pod"]["container"]["pid"],
    }
    operator_id, = (row for row in read_jsonl(root / "17-4" / "tetragon.jsonl")
                    if row.get("process_exec", {}).get("process", {}).get("binary") == "/usr/bin/id"
                    and row["process_exec"]["process"].get("pod", {}).get("name") == metadata["cases"]["17-4"]["pod"])
    assert "parent" not in parse_tetragon(operator_id, data_origin="real")["process"]
    marker_audits = [row for row in audits if row.get("gateway_request_id") == "byul-cb-" + marker["17-3"]
                     and row.get("audit_event") in {"subprocess.Popen", "socket.connect"}]
    assert {row["audit_event"] for row in marker_audits} == {"subprocess.Popen", "socket.connect"}
    assert event["parent"]["pid"] != event["parent"]["pod"]["container"]["pid"]
    assert any(row["detail"]["executable"] == "id" and row["pid"] == event["parent"]["pod"]["container"]["pid"]
               for row in marker_audits if row["audit_event"] == "subprocess.Popen")
    assert all((row["pid"], row["tid"]) != (event["process"]["pid"], event["process"]["tid"])
               for row in marker_audits)
    assert not any(marker["17-2"] in (row.get(key) or "") for row in audits + slots
                   for key in ("gateway_request_id", "request_id", "external_request_id"))


@pytest.mark.parametrize("offset_seconds", [-1, 0, 1])
def test_audit_loss_only_blocks_sole_attribution_in_the_query_window(replay, tmp_path, capsys, offset_seconds):
    root, metadata = replay
    case = "17-3"
    window = metadata["cases"][case]
    inputs = supplemented(replay, case, tmp_path, bind_scope=True)
    start, end = (datetime.fromisoformat(window[key]) for key in ("start", "end"))
    at = start - timedelta(seconds=1) if offset_seconds < 0 else (
        end + timedelta(seconds=1) if offset_seconds > 0 else start
    )
    audit_path = tmp_path / "variant-audit"
    copytree(root / "audit", audit_path, copy_function=link)
    write_jsonl(audit_path / "audit-loss.jsonl", [{
        "schema_version": "runtime-audit-span-loss/1.0", "record_kind": "audit_span_loss",
        "start_wall": at.isoformat(), "end_wall": at.isoformat(), "dropped_spans": 2,
    }])
    result = query(root, case, window, capsys, inputs=inputs, audit_path=audit_path)
    matched, = (event for event in summarize(result, case)["events"] if event["type"] == "process_exec")
    if offset_seconds == 0:
        assert result["audit_coverage"]["state"] == "degraded"
        assert result["audit_coverage"]["dropped_span_reports"] == 1
        assert matched["tier"] == "plugin_candidates"
        assert matched["evidence_reason"] == "degraded_coverage"
        assert matched["match"] is None
    else:
        assert not result["audit_coverage"].get("dropped_span_reports")
        assert matched["tier"] == "plugin_matched"


def test_replayed_exit_with_entered_slot_attributes_marker(replay, capsys, tmp_path):
    root, metadata = replay
    case = "17-2"
    window = metadata["cases"][case]
    inputs = supplemented(replay, case, tmp_path, bind_scope=True)
    marker = next(rid for rid, role in metadata["roles"][case].items() if role == "marker")
    raw_exit, = (row for row in read_jsonl(root / case / "tetragon.jsonl")
                 if row.get("process_exit", {}).get("status") == 137
                 and row["process_exit"]["process"].get("binary") == "/usr/local/bin/vllm")
    raw_process = raw_exit["process_exit"]["process"]
    pod = raw_process["pod"]
    container = pod["container"]
    at = datetime.fromisoformat(raw_exit["time"])
    audit_path = tmp_path / "variant-audit"
    copytree(root / "audit", audit_path, copy_function=link)
    slot = {"schema_version": "engine-audit-slot/1.0", "record_kind": "sync_stage_slot",
            "state": "entered", "pod_uid": pod["uid"], "container_name": container["name"],
            "pid": container["pid"], "tid": container["pid"], "stage": "chat_template_render",
            "gateway_request_id": marker, "wall": (at - timedelta(milliseconds=5)).isoformat()}
    # The archive never contained this entry. Add it only to this counterfactual replay.
    slot_path = audit_path / f"engine_audit.synthetic.pid{container['pid']}.slots"
    data = json.dumps(slot).encode().ljust(1023, b" ") + b"\n" + (b" " * 1023 + b"\n") * 63
    slot_path.write_bytes(data)
    Path(str(slot_path) + ".relay.json").write_text(json.dumps({
        "origin_node_time_ns": int((at + timedelta(seconds=1)).timestamp() * 1_000_000_000),
        "sha256": hashlib.sha256(data).hexdigest(), "size": len(data),
    }))
    result = query(root, case, window, capsys, inputs=inputs, audit_path=audit_path)
    terminated, = (row for row in result["events"] if row.get("exit_code") == 137
                   and row.get("binary") == "/usr/local/bin/vllm")
    request = terminated["request_attribution"]["request"]
    evidence = request["attribution_evidence"]
    assert raw_process["pid"] != container["pid"] == terminated["container_pid"]
    assert set(row["request_id"] for row in request["candidates"]) == set(metadata["roles"][case])
    assert evidence["tier"] == "plugin_matched"
    assert evidence["plugin_match"]["request_id"] == marker
    assert evidence["plugin_matches"] == [evidence["plugin_match"]]
