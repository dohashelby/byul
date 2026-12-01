"""Asset integrity from a transferred node report (split deployment, G8).

With the Gateway on a CPU node it no longer hashes the model files itself. The
engine node runs the check against the approved manifest and the control-node
relay writes the result as asset-report.json; the Gateway reads that file. The
Gateway still holds the approved manifest and refuses a report that is for
another manifest, stale, unsafe to read, or claims "intact" against its own counts.
"""

from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import threading
import time
from urllib.request import urlopen

import pytest

from serving_runtime.cli import build_parser
from serving_runtime.cli.mvp import _options_from_args
from serving_runtime.config.config import MVPConfig
from serving_runtime.config.node_config import ALIASES
from serving_runtime.devtools.mock_engine import MockEngine
from serving_runtime.gateway.app import GatewayApp
from serving_runtime.policy.policy import load_policy
from serving_runtime.target import assets

ROOT = Path(__file__).resolve().parents[1]
POLICY = ROOT / "examples/mvp/policy.json"
NOW = datetime(2026, 12, 3, 9, 0, 0, tzinfo=timezone.utc)


@pytest.fixture()
def world(tmp_path):
    model = tmp_path / "model"
    (model / "sub").mkdir(parents=True)
    (model / "config.json").write_text('{"a": 1}')
    (model / "sub" / "weights.bin").write_bytes(b"\x00\x01" * 500)
    manifest_path = tmp_path / "assets.json"
    manifest_path.write_text(json.dumps(assets.snapshot(model)))
    return {"model": model, "manifest_path": manifest_path, "report": tmp_path / "asset-report.json", "tmp": tmp_path}


def wrap(result, *, received_at=NOW, node="engine-node-1"):
    return {
        "schema": "runtime-asset-report/1.0", "node": node, "transport": "kubectl-exec",
        "trust": "untrusted_observation", "received_at": received_at.isoformat(),
        "origin_node_time_ns": 1, "report": result,
    }


def write(world, document, mode=0o640):
    path = world["report"]
    path.write_text(json.dumps(document))
    os.chmod(path, mode)
    return path


def fresh_report(world):
    return wrap(assets.check(assets.load_manifest(world["manifest_path"])))


def read(world, now=NOW, max_age_s=180.0):
    return assets.read_node_report(world["report"], assets.load_manifest(world["manifest_path"]), max_age_s=max_age_s, now=now)


def refused(world, code, **kwargs):
    with pytest.raises(ValueError) as caught:
        read(world, **kwargs)
    assert str(caught.value).startswith(code + ":"), str(caught.value)


# --- parse_manifest ------------------------------------------------------------------------

def test_parse_manifest_is_what_load_manifest_does_to_the_file_bytes(world):
    raw = world["manifest_path"].read_bytes()
    assert assets.parse_manifest(raw) == assets.load_manifest(world["manifest_path"])


def test_parse_manifest_rejects_bad_bytes_like_the_file_loader(world):
    for raw in (b"\xff", b"[]", b'{"schema_version": "x"}', b'{"a":1,"a":2}'):
        with pytest.raises(ValueError):
            assets.parse_manifest(raw)


# --- the report reader ---------------------------------------------------------------------

def test_a_good_report_comes_back_as_a_check_result_with_its_origin(world):
    write(world, fresh_report(world))
    result = read(world)
    assert result["intact"] is True and result["counts"]["match"] == 2 and result["total"] == 2
    assert result["source"] == "node_report" and result["node"] == "engine-node-1"
    assert result["transport"] == "kubectl-exec" and result["trust"] == "untrusted_observation"
    assert result["received_at"] == NOW.isoformat()
    assert result["manifest_sha256"] == hashlib.sha256(world["manifest_path"].read_bytes()).hexdigest()


def test_a_changed_file_is_carried_through_for_revalidation(world):
    (world["model"] / "config.json").write_text("tampered")
    write(world, fresh_report(world))
    result = read(world)
    assert result["intact"] is False and result["counts"]["changed"] == 1
    assert [i["path"] for i in result["items"] if i["state"] == "changed"] == ["config.json"]


def test_missing_report(world):
    refused(world, "ASSET_REPORT_MISSING")


def test_a_symlink_a_group_writable_file_and_a_huge_file_are_unsafe(world):
    target = world["tmp"] / "real.json"
    target.write_text(json.dumps(fresh_report(world)))
    os.chmod(target, 0o640)
    os.symlink(target, world["report"])
    refused(world, "ASSET_REPORT_UNSAFE")
    os.unlink(world["report"])
    write(world, fresh_report(world), mode=0o660)
    refused(world, "ASSET_REPORT_UNSAFE")
    write(world, {**fresh_report(world), "pad": "x" * (assets.MAX_REPORT_BYTES + 1)})
    refused(world, "ASSET_REPORT_UNSAFE")


@pytest.mark.parametrize("mutate", [
    lambda d: d.update(schema="other/1.0"),
    lambda d: d.pop("report"),
    lambda d: d.update(report=[]),
    lambda d: d.update(trust="trusted"),
    lambda d: d.update(node=""),
    lambda d: d.update(received_at="not a time"),
    lambda d: d["report"].pop("intact"),
    lambda d: d["report"].update(counts=None),
])
def test_a_malformed_report_is_invalid(world, mutate):
    document = fresh_report(world)
    mutate(document)
    write(world, document)
    refused(world, "ASSET_REPORT_INVALID")


def test_not_json_is_invalid(world):
    world["report"].write_text("{")
    os.chmod(world["report"], 0o640)
    refused(world, "ASSET_REPORT_INVALID")


def test_a_report_for_another_manifest_or_root_is_refused(world):
    document = fresh_report(world)
    document["report"]["manifest_sha256"] = "0" * 64
    write(world, document)
    refused(world, "ASSET_REPORT_MANIFEST_MISMATCH")
    document = fresh_report(world)
    document["report"]["root"] = "/somewhere/else"
    write(world, document)
    refused(world, "ASSET_REPORT_MANIFEST_MISMATCH")


def test_an_old_report_is_stale_and_a_far_future_one_is_invalid(world):
    write(world, wrap(fresh_report(world)["report"], received_at=NOW - timedelta(seconds=181)))
    refused(world, "ASSET_REPORT_STALE")
    assert read(world, now=NOW - timedelta(seconds=2))["intact"] is True  # just received, clock a hair behind
    write(world, wrap(fresh_report(world)["report"], received_at=NOW + timedelta(seconds=120)))
    refused(world, "ASSET_REPORT_INVALID")


def test_intact_cannot_contradict_the_counts_it_comes_with(world):
    (world["model"] / "config.json").write_text("tampered")
    document = fresh_report(world)
    document["report"]["intact"] = True
    write(world, document)
    refused(world, "ASSET_REPORT_INCONSISTENT")
    (world["model"] / "config.json").write_text('{"a": 1}')
    document = fresh_report(world)
    assert document["report"]["intact"] is True
    document["report"]["extra_file_count"] = 3
    write(world, document)
    refused(world, "ASSET_REPORT_INCONSISTENT")


def test_claiming_not_intact_is_always_accepted(world):
    document = fresh_report(world)
    document["report"]["intact"] = False
    write(world, document)
    assert read(world)["intact"] is False


# --- configuration -------------------------------------------------------------------------

def test_the_report_path_needs_the_approved_manifest_and_is_a_cli_option(world):
    with pytest.raises(ValueError, match="asset_report_path requires asset_manifest_path"):
        MVPConfig(policy_path=str(POLICY), data_dir=str(world["tmp"] / "d"), asset_report_path="/x/asset-report.json")
    args = build_parser().parse_args(["mvp", "--policy", str(POLICY), "--asset-manifest", "/m.json", "--asset-report", "/r.json"])
    assert args.asset_report == "/r.json"
    assert _options_from_args(args)["asset_report_path"] == "/r.json"
    assert ALIASES["asset_report_path"] == "asset_report"


# --- the Gateway collector -----------------------------------------------------------------

class ReportFeeder(threading.Thread):
    """Stands in for the relay: re-checks the model and rewrites the report while running."""

    def __init__(self, world, every=0.2):
        super().__init__(daemon=True)
        self.world, self.every, self.stop_flag = world, every, threading.Event()

    def publish(self):
        document = wrap(assets.check(assets.load_manifest(self.world["manifest_path"])), received_at=datetime.now(timezone.utc))
        path = self.world["report"]
        temporary = path.with_name(".tmp")
        temporary.write_text(json.dumps(document))
        os.chmod(temporary, 0o640)
        os.replace(temporary, path)

    def run(self):
        while not self.stop_flag.is_set():
            self.publish()
            self.stop_flag.wait(self.every)


def collector(gateway):
    host, port = gateway.address
    with urlopen(f"http://{host}:{port}/api/collectors", timeout=3) as response:
        return next(i for i in json.load(response)["collectors"] if i["source"] == "asset_integrity")


def until(predicate, seconds=8.0):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(0.05)
    return predicate()


def start_gateway(world, **extra):
    try:
        engine = MockEngine(port=0).start()
    except PermissionError as error:
        pytest.skip(f"local sockets are unavailable: {error}")
    config = MVPConfig(
        gateway_port=0, engine_port=0, policy_path=str(POLICY), data_dir=str(world["tmp"] / "data"),
        asset_manifest_path=str(world["manifest_path"]), asset_interval_s=1.0, **extra,
    )
    gateway = GatewayApp(config, load_policy(POLICY), engine.address).start()
    return engine, gateway


def test_the_gateway_reports_integrity_from_the_node_report_and_notices_tampering(world):
    feeder = ReportFeeder(world)
    feeder.publish()
    feeder.start()
    engine, gateway = start_gateway(world, asset_report_path=str(world["report"]))
    try:
        item = until(lambda: collector(gateway)["state"] == "ok" and collector(gateway))
        assert item["data_origin"] == "node_report" and item["last_value"]["intact"] is True
        assert item["last_value"]["source"] == "node_report"
        (world["model"] / "config.json").write_text("tampered")
        assert until(lambda: collector(gateway)["last_value"]["counts"]["changed"] == 1)
        host, port = gateway.address
        with urlopen(f"http://{host}:{port}/api/revalidation", timeout=3) as response:
            rows = until(lambda: [r for r in json.load(urlopen(f"http://{host}:{port}/api/revalidation", timeout=3))["requests"] if r["trigger"] == "asset_changed"])
        (changed,) = rows
        assert changed["data_origin"] == "node_report" and changed["evidence"]["paths"]["changed"] == ["config.json"]
    finally:
        feeder.stop_flag.set()
        gateway.stop()
        engine.stop()


def test_when_the_reports_stop_arriving_the_collector_turns_to_error_not_ok(world):
    feeder = ReportFeeder(world)
    feeder.publish()
    feeder.start()
    engine, gateway = start_gateway(world, asset_report_path=str(world["report"]))
    try:
        assert until(lambda: collector(gateway)["state"] == "ok")
        feeder.stop_flag.set()
        failed = until(lambda: collector(gateway)["state"] != "ok", seconds=12.0)
        assert failed and "ASSET_REPORT_STALE" in str(collector(gateway)["last_error"])
    finally:
        feeder.stop_flag.set()
        gateway.stop()
        engine.stop()


def test_without_a_manifest_the_collector_is_off_and_says_so(world):
    try:
        engine = MockEngine(port=0).start()
    except PermissionError as error:
        pytest.skip(f"local sockets are unavailable: {error}")
    config = MVPConfig(gateway_port=0, engine_port=0, policy_path=str(POLICY), data_dir=str(world["tmp"] / "data"))
    gateway = GatewayApp(config, load_policy(POLICY), engine.address).start()
    try:
        item = collector(gateway)
        assert item["state"] == "disconnected" and item["last_value"] is None and item["last_success_at"] is None
    finally:
        gateway.stop()
        engine.stop()
