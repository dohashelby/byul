"""Replay the W1 operator event through the installed stream and Gateway."""
from copy import deepcopy
from datetime import datetime
from functools import partial
import gzip
import hashlib
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tarfile
import time
from urllib.request import urlopen
from uuid import UUID

import pytest

from serving_runtime.cli import main
from serving_runtime.config.config import MVPConfig
from serving_runtime.enforcement import attribution
from serving_runtime.gateway.app import GatewayApp
from serving_runtime.policy.policy import load_policy
from test_host_collector_bootstrap import collector


RUNTIME = Path(__file__).resolve().parents[1]
DATA = Path(__file__).with_name("data") / "tetragon_stream_replay"


def jsonl(rows):
    return "".join(json.dumps(row) + "\n" for row in rows)


def field_inputs():
    source = os.environ.get("BYUL_TETRAGON_FIELD")
    if source is None:
        return json.loads((DATA / "field.json").read_text())
    field = Path(source)
    operator = json.loads((field / "operator-id-raw.json").read_text())
    overlap = json.loads((field / "overlap.json").read_text())
    with gzip.open(field / "inputs/gateway_records.jsonl.gz", "rt") as stream:
        records = list(map(json.loads, stream))
    with tarfile.open(field / "inputs/sensors.tar.gz") as archive:
        with archive.extractfile("tetragon-identities.json") as stream:
            identities = json.load(stream)
    return {
        "operator": operator, "overlap": overlap, "records": records, "identities": identities,
        "audit_archive": field / "inputs/engine-audit.tar.gz",
        "export": [json.loads(line) for line in
                   (field / "inputs/tetragon-w1-export.jsonl").read_text().splitlines()],
    }


def wait_for(predicate, *, seconds=8):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        result = predicate()
        if result:
            return result
        time.sleep(0.05)
    pytest.fail("timed out waiting for replay data")


def test_field_operator_and_exit_flow_through_installed_collector(tmp_path, monkeypatch, capsys):
    source = field_inputs()
    raw_id = source["operator"]
    process = raw_id["process_exec"]["process"]
    pod = process["pod"]
    node = raw_id["node_name"]
    identity = source["identities"]
    normal = [row for row in source["records"]
              if row.get("request_id") == source["overlap"]["normal"]["request_id"]]
    session = normal[0]["observation_session_id"]
    assert normal[-1]["delivery"]["backend_pod"]["pod_uid"] == pod["uid"]
    assert normal[-1]["delivery"]["backend_pod"]["source"] == "direct_pod"

    synthetic_exit = {
        "time": "2026-12-04T00:29:09.415Z", "node_name": node,
        "process_exit": {**deepcopy(raw_id["process_exec"]), "status": 137},
    }
    host = deepcopy(raw_id)
    del host["process_exec"]["process"]["pod"]
    unrelated = deepcopy(raw_id)
    unrelated["process_exec"]["process"]["pod"]["pod_labels"]["app"] = "unrelated"
    other_namespace = deepcopy(raw_id)
    other_namespace["process_exec"]["process"]["pod"]["namespace"] = "other"
    for variant, pid in zip((host, unrelated, other_namespace), (99701, 99702, 99703), strict=True):
        variant["process_exec"]["process"]["pid"] = pid
    raw = tmp_path / "raw.jsonl"
    raw.write_text(jsonl([*source["export"], synthetic_exit, host, unrelated, other_namespace]))
    monkeypatch.setenv("BYUL_TETRAGON_RAW", str(raw))
    monkeypatch.setenv("BYUL_TETRAGON_ENGINE_NODE", node)
    monkeypatch.setenv("BYUL_TETRAGON_ENGINE_POD", pod["name"])
    monkeypatch.setenv("PATH", f"{tmp_path}{os.pathsep}{os.environ['PATH']}")
    kubectl = tmp_path / "kubectl"
    kubectl.write_text(f"#!{sys.executable}\n" + (DATA / "kubectl_replay.py").read_text())
    kubectl.chmod(0o700)

    data = tmp_path / "gateway"
    data.mkdir()
    records_path = data / "gateway_records.jsonl"
    records_path.write_text(jsonl(source["records"]))
    audit_path = tmp_path / "engine-audit"
    if archive_path := source.get("audit_archive"):
        with tarfile.open(archive_path) as archive:
            archive.extractall(tmp_path, filter="data")
    identities_path = tmp_path / "identities.json"
    identities_path.write_text(json.dumps(identity))
    identities_path.chmod(0o600)
    spool = tmp_path / "spool"
    unit = collector.render_unit("byul-tetragon-stream.service", "gateway-a", session)
    argv = shlex.split(next(line.removeprefix("ExecStart=") for line in unit.splitlines() if line.startswith("ExecStart=")))
    argv[argv.index("--output") + 1] = str(spool)
    argv[argv.index("--reader-group") + 1] = str(os.getegid())
    # Set the historical writer start while retaining a live heartbeat for the
    # local gateway. The event and measurement timestamps are the field values.
    runner = (
        "from tools import k8s_observation_feed as f, tetragon_stream as t;"
        "previous=f._utc_now;"
        "def_start=iter(['2026-12-04T00:29:00Z']);"
        "f._utc_now=lambda: next(def_start, None) or previous();"
        "raise SystemExit(t.main())"
    )
    with (tmp_path / "stream.log").open("w") as output, subprocess.Popen(
        [sys.executable, "-c", runner, *argv[4:]], stdout=output, stderr=output,
    ) as stream:
        feed_path = spool / "tetragon.jsonl"
        try:
            # The approved named policy produced rows in the old stream too.
            wait_for(lambda: feed_path.exists() and feed_path.stat().st_size)
            def replayed():
                rows = list(map(json.loads, feed_path.read_bytes().split(b"\n")[:-1]))
                collected_exec = [row for row in rows if row.get("time") == raw_id["time"] and "process_exec" in row]
                collected_exit = [row for row in rows if row.get("time") == synthetic_exit["time"] and "process_exit" in row]
                return (rows, collected_exec, collected_exit) if collected_exec and collected_exit else None

            rows, executions, exits = wait_for(replayed, seconds=4)
            assert len(executions) == len(exits) == 1
            assert not any(row.get("process_exec", {}).get("process", {}).get("pid") in {99701, 99702, 99703} for row in rows)
            assert any(row.get("process_kprobe", {}).get("policy_name") == "runtime-tg-health-01-sentinel-v2" for row in rows)

            monkeypatch.setattr(attribution, "read_identities",
                                partial(attribution.read_identities, now=datetime.fromisoformat(identity["generated_at"])))
            policy = RUNTIME / "examples/mvp/policy.json"
            viewer_token = "replay-viewer-local"
            export_token = "replay-evidence-local"
            auth_path = data / "role-test-auth.json"
            auth = json.loads((RUNTIME / "examples/mvp/auth.example.json").read_text())
            auth["principals"].extend([
                {"principal_id": name, "roles": [role], "token_sha256": hashlib.sha256(token.encode()).hexdigest()}
                for name, role, token in (("test-viewer", "viewer", viewer_token),
                                          ("test-exporter", "evidence_exporter", export_token))
            ])
            auth["route_roles"].update({"GET /api/*": ["viewer"], "GET /api/requests/*/evidence": ["evidence_exporter"]})
            auth_path.write_text(json.dumps(auth))
            auth_path.chmod(0o600)
            config = MVPConfig(
                gateway_port=0, data_dir=str(data), policy_path=str(policy), auth_config_path=str(auth_path),
                retention_enforce=False,
                observation_environment=normal[0]["environment"], observation_run_id=normal[0]["run_id"],
                observation_feeds=(("tetragon", str(feed_path)),),
                observation_heartbeats=(("tetragon", str(spool / "tetragon.heartbeat.json")),),
                engine_audit_dir=str(audit_path),
                tetragon_identities_path=str(identities_path), kube_context=identity["context"],
            )
            with monkeypatch.context() as gateway_init:
                gateway_init.setattr("serving_runtime.gateway.app.uuid4", lambda: UUID(hex=session))
                gateway = GatewayApp(config, load_policy(policy), ("127.0.0.1", 1))
            gateway.start()
            try:
                url = "http://%s:%s" % gateway.address
                from urllib.request import Request
                def get(route, token=viewer_token):
                    request = Request(url + route, headers={"Authorization": "Bearer " + token})
                    with urlopen(request, timeout=3) as response:
                        return json.load(response)
                assert get("/api/status")["observation_session_id"] == session

                def events():
                    return get("/api/observations/evidence?source=tetragon", export_token)["observations"]

                observations = wait_for(lambda: [e for e in events() if e.get("binary") == "/usr/bin/id"])
                id_event, = [e for e in observations if e["kind"] == "process_exec"]
                exit_event, = [e for e in observations if e["kind"] == "process_exit"
                               and e["observed_at"].startswith("2026-12-04T00:29:09.415")]
                for event in (id_event, exit_event):
                    assert event["identity"]["state"] == "confirmed", event
                    assert event["identity"]["pod_uid"] == pod["uid"]
                    assert event["identity"]["clock_sample"]["gateway_observation_session_id"] == session
                assert exit_event["container_pid"] == pod["container"]["pid"]
                operator = source["overlap"]["operator"]
                assert collector.operator_exec_samples(feed_path, operator, observations, {node}, session) == (1, 1)

                monkeypatch.setattr("serving_runtime.cli.version", lambda _: "replay-test")
                assert main([
                    "incident", "attribute", "--start", "2026-12-04T00:29:08Z",
                    "--end", "2026-12-04T00:29:15Z", "--pod", pod["name"],
                    "--gateway-records", str(records_path), "--observation-records", str(data / "observations.jsonl"),
                    "--engine-audit-dir", str(audit_path),
                ]) == 0
                incident = json.loads(capsys.readouterr().out)
                matched, = [row for row in incident["events"] if row.get("kind") == "process_exec"
                            and row.get("binary") == "/usr/bin/id"]
                if archive_path:
                    assert incident["audit_coverage"]["record_count"] > 0
                request = matched["request_attribution"]["request"]
                assert request["state"] == "candidate"
                assert normal[0]["request_id"] in [row["request_id"] for row in request["candidates"]]
                assert request.get("attribution_evidence", {}).get("plugin_match") is None
                assert not any(
                    row["request_attribution"]["request"].get("attribution_evidence", {}).get("plugin_match")
                    for row in incident["events"]
                )
                proof_dir = os.environ.get("BYUL_TETRAGON_REPLAY_PROOF")
                if proof_dir:
                    proof = Path(proof_dir)
                    for name, value in (
                        ("gateway-id.json", id_event), ("gateway-synthetic-exit.json", exit_event),
                        ("incident.json", incident), ("stream-argv.json", argv),
                        ("replay-summary.json", {
                            "raw_rows": len(raw.read_bytes().splitlines()), "retained": len(rows),
                            "feed_sha256": hashlib.sha256(feed_path.read_bytes()).hexdigest(),
                            "normal_request_id": normal[0]["request_id"],
                        }),
                    ):
                        (proof / name).write_text(json.dumps(value, indent=2) + "\n")
                    (proof / "tetragon-replayed.jsonl").write_bytes(feed_path.read_bytes())
            finally:
                gateway.stop()
        finally:
            stream.terminate()
            stream.wait(timeout=10)
