"""Independent check of the running engine image (G8 follow-up).

The engine node's own report covers model files. The running image is read by
the control node from the Kubernetes API and compared with the digest approved in
the target registration. The answer is kept next to, never inside, the engine
node's report. A different image is an integrity failure like a changed file; a
failed read is "unknown" and changes nothing.
"""

import copy
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import subprocess
import threading
import time
from unittest.mock import patch
from urllib.request import urlopen

import pytest

from serving_runtime.config.config import MVPConfig
from serving_runtime.devtools.mock_engine import MockEngine
from serving_runtime.gateway.app import GatewayApp
from serving_runtime.policy.policy import load_policy
from serving_runtime.policy.revalidation import evaluate_asset_integrity
from serving_runtime.target import assets
from serving_runtime.target.image_check import apply_image_check, check_running_image, not_configured
from serving_runtime.target.target import POD_SNAPSHOT_SCHEMA, KubernetesTargetCollector, summarize_pods
from tools.k8s_observation_feed import _reduce_pod

ROOT = Path(__file__).resolve().parents[1]
POLICY = ROOT / "examples/mvp/policy.json"
APPROVED = "sha256:" + "c" * 64
OTHER = "sha256:" + "d" * 64


def pod(name="engine-1", digest=APPROVED, *, running=True, deleting=False, phase="Running", image_id=None):
    metadata = {"name": name, "uid": f"uid-{name}"}
    if deleting:
        metadata["deletionTimestamp"] = "2026-12-03T09:00:00Z"
    return {
        "metadata": metadata,
        "spec": {"nodeName": "engine-node", "containers": [{"name": "engine"}]},
        "status": {
            "phase": phase,
            "containerStatuses": [
                {
                    "name": "engine",
                    "state": {"running": {}} if running else {"waiting": {}},
                    "imageID": image_id if image_id is not None else f"registry.local/engine@{digest}",
                    "containerID": f"containerd://{name}",
                    "restartCount": 0,
                }
            ],
        },
    }


def api(*pods):
    def collect():
        summary = summarize_pods({"items": list(pods)}, "engine")
        return summary, "kubernetes_api"

    return collect


def broken(error):
    def collect():
        raise error

    return collect


def node_report(*, intact=True, changed=0):
    return {
        "source": "node_report", "node": "engine-node-1", "transport": "kubectl-exec",
        "trust": "untrusted_observation", "received_at": "2026-12-03T09:00:00+00:00",
        "checked_at": "2026-12-03T08:59:58+00:00", "root": "/models", "manifest_sha256": "a" * 64,
        "total": 2, "counts": {"match": 2 - changed, "changed": changed, "missing": 0, "unreadable": 0, "symlink": 0},
        "items": [{"path": "a", "state": "match"}, {"path": "b", "state": "changed" if changed else "match"}],
        "extra_files": [], "extra_file_count": 0, "extra_symlinks": [], "extra_symlink_count": 0,
        "walk_errors": [], "walk_error_count": 0, "intact": intact,
    }


# --- reading and comparing -----------------------------------------------------------------

def test_the_approved_image_running_is_a_match_with_its_own_origin_and_time():
    record = check_running_image(APPROVED, api(pod()))
    assert record["state"] == "match" and record["reason"] is None
    assert record["approved_digest"] == APPROVED
    assert record["observed"] == [{"pod": "engine-1", "digest": APPROVED}]
    assert record["origin"] == "kubernetes_api"
    assert datetime.fromisoformat(record["checked_at"]).tzinfo is not None


def test_the_registry_name_and_transport_prefix_around_the_digest_do_not_matter():
    for image_id in (f"docker-pullable://registry.local/engine@{APPROVED}", f"registry.local:5000/a/b@{APPROVED}", APPROVED):
        assert check_running_image(APPROVED, api(pod(image_id=image_id)))["state"] == "match", image_id


def test_a_different_image_is_a_mismatch_that_names_what_runs():
    record = check_running_image(APPROVED, api(pod(digest=OTHER)))
    assert record["state"] == "mismatch" and record["reason"] == "IMAGE_DIGEST_MISMATCH"
    assert record["observed"] == [{"pod": "engine-1", "digest": OTHER}]


def test_one_wrong_replica_among_good_ones_is_a_mismatch():
    record = check_running_image(APPROVED, api(pod("engine-1"), pod("engine-2", OTHER)))
    assert record["state"] == "mismatch"
    assert [row["pod"] for row in record["observed"]] == ["engine-1", "engine-2"]


def test_a_pod_that_is_going_away_or_not_running_is_not_what_runs():
    old = pod("engine-old", OTHER, deleting=True)
    waiting = pod("engine-wait", OTHER, running=False)
    finished = pod("engine-done", OTHER, phase="Succeeded")
    record = check_running_image(APPROVED, api(old, waiting, finished, pod("engine-new")))
    assert record["state"] == "match" and [row["pod"] for row in record["observed"]] == ["engine-new"]


def test_no_running_pod_is_unknown_not_a_match():
    for collect in (api(), api(pod(running=False)), api(pod(deleting=True))):
        record = check_running_image(APPROVED, collect)
        assert (record["state"], record["reason"], record["observed"]) == ("unknown", "NO_RUNNING_POD", [])


def test_an_unreadable_image_id_is_unknown_but_a_known_wrong_one_still_wins():
    unreadable = pod("engine-1", image_id="not-a-digest")
    assert check_running_image(APPROVED, api(unreadable))["state"] == "unknown"
    assert check_running_image(APPROVED, api(unreadable))["reason"] == "IMAGE_DIGEST_UNREADABLE"
    assert check_running_image(APPROVED, api(unreadable, pod("engine-2", OTHER)))["state"] == "mismatch"


@pytest.mark.parametrize(
    "error", [OSError("Pod query failed"), ValueError("Pod response is not valid JSON"), subprocess.TimeoutExpired(["kubectl"], 1)]
)
def test_a_failed_read_is_unknown_and_says_only_what_kind_of_failure(error):
    record = check_running_image(APPROVED, broken(error))
    assert (record["state"], record["reason"]) == ("unknown", "POD_READ_FAILED")
    assert record["error_kind"] == type(error).__name__ and "kubectl" not in json.dumps(record)


def test_a_bug_in_the_reader_is_not_swallowed():
    with pytest.raises(KeyError):
        check_running_image(APPROVED, broken(KeyError("bug")))


def test_not_configured_names_the_missing_piece_and_still_shows_the_approved_digest():
    record = not_configured(APPROVED, "NO_POD_SOURCE")
    assert (record["state"], record["reason"], record["approved_digest"]) == ("not_configured", "NO_POD_SOURCE", APPROVED)
    assert record["observed"] == [] and record["origin"] is None and datetime.fromisoformat(record["checked_at"]).tzinfo is not None


def test_not_configured_never_changes_the_verdict_of_the_record():
    for report in (node_report(), node_report(intact=False, changed=1)):
        result = apply_image_check(report, not_configured(APPROVED, "NO_POD_SOURCE"), "engine")
        assert result["image_check"]["state"] == "not_configured"
        assert {k: v for k, v in result.items() if k != "image_check"} == report


# --- putting it into the asset record --------------------------------------------------------

def test_a_match_adds_the_check_beside_the_node_report_and_changes_nothing_in_it():
    report = node_report()
    before = copy.deepcopy(report)
    result = apply_image_check(report, check_running_image(APPROVED, api(pod())), "engine")
    assert report == before, "the node report is not edited in place"
    assert {k: v for k, v in result.items() if k != "image_check"} == before
    assert result["image_check"]["state"] == "match" and result["image_check"]["origin"] == "kubernetes_api"
    assert "image_check" not in before and result["source"] == "node_report" and result["node"] == "engine-node-1"


def test_a_mismatch_makes_the_record_not_intact_like_a_changed_file():
    result = apply_image_check(node_report(), check_running_image(APPROVED, api(pod(digest=OTHER))), "engine")
    assert result["intact"] is False
    assert result["counts"]["changed"] == 1 and result["counts"]["match"] == 2
    assert result["total"] == 3 and len(result["items"]) == 3
    item = result["items"][-1]
    assert item["path"] == "image:engine" and item["state"] == "changed"
    assert item["expected_digest"] == APPROVED and item["actual_digest"] == OTHER
    assert result["image_check"]["state"] == "mismatch"


def test_the_existing_revalidation_turns_it_into_the_asset_changed_condition():
    result = apply_image_check(node_report(), check_running_image(APPROVED, api(pod(digest=OTHER))), "engine")
    evaluation = evaluate_asset_integrity(result, "node_report")
    (condition,) = evaluation.conditions
    assert evaluation.trigger == "asset_changed" and condition.trigger == "asset_changed"
    assert condition.evidence["paths"]["changed"] == ["image:engine"]
    assert condition.evidence["counts"]["changed"] == 1


def test_a_changed_model_file_and_a_wrong_image_are_both_counted():
    result = apply_image_check(node_report(intact=False, changed=1), check_running_image(APPROVED, api(pod(digest=OTHER))), "engine")
    assert result["counts"]["changed"] == 2 and result["intact"] is False
    assert evaluate_asset_integrity(result, "node_report").conditions[0].evidence["paths"]["changed"] == ["b", "image:engine"]


def test_a_matching_image_never_repairs_a_node_report_that_says_not_intact():
    result = apply_image_check(node_report(intact=False, changed=1), check_running_image(APPROVED, api(pod())), "engine")
    assert result["intact"] is False and result["counts"]["changed"] == 1 and result["total"] == 2


def test_an_unknown_check_is_recorded_and_leaves_the_verdict_alone():
    for report in (node_report(), node_report(intact=False, changed=1)):
        record = check_running_image(APPROVED, broken(OSError("x")))
        result = apply_image_check(report, record, "engine")
        assert result["image_check"]["state"] == "unknown"
        assert {k: v for k, v in result.items() if k != "image_check"} == report


# --- in the Gateway ---------------------------------------------------------------------------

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


@pytest.fixture()
def world(tmp_path):
    model = tmp_path / "model"
    model.mkdir()
    (model / "config.json").write_text('{"a": 1}')
    manifest_path = tmp_path / "assets.json"
    manifest_path.write_text(json.dumps(assets.snapshot(model)))
    target = {
        "schema_version": "runtime-target/1.0", "target_id": "mock-engine-001",
        "engine": {"kind": "mock", "version": "mock-1.0", "image_digest": APPROVED},
        "model": {"id": "test-model"},
        "kubernetes": {"context": "unit-cluster", "namespace": "engine-test", "selector": {"app": "engine"}, "container": "engine"},
    }
    target_path = tmp_path / "target.json"
    target_path.write_text(json.dumps(target))
    return {"tmp": tmp_path, "manifest_path": manifest_path, "target_path": target_path, "report": tmp_path / "asset-report.json", "model": model}


class Relay(threading.Thread):
    """Stands in for the relay: keeps a fresh engine node report in place."""

    def __init__(self, world):
        super().__init__(daemon=True)
        self.world, self.stop_flag = world, threading.Event()

    def publish(self):
        result = assets.check(assets.load_manifest(self.world["manifest_path"]))
        document = {
            "schema": "runtime-asset-report/1.0", "node": "engine-node-1", "transport": "kubectl-exec",
            "trust": "untrusted_observation", "received_at": datetime.now(timezone.utc).isoformat(),
            "origin_node_time_ns": 1, "report": result,
        }
        temporary = self.world["report"].with_name(".tmp")
        temporary.write_text(json.dumps(document))
        os.chmod(temporary, 0o640)
        os.replace(temporary, self.world["report"])

    def run(self):
        while not self.stop_flag.is_set():
            self.publish()
            self.stop_flag.wait(0.2)


def run_gateway(world, running_digest, *, with_report=True, **extra):
    try:
        engine = MockEngine(port=0).start()
    except PermissionError as error:
        pytest.skip(f"local sockets are unavailable: {error}")

    def collect(self):
        if isinstance(running_digest["now"], Exception):
            raise running_digest["now"]
        return summarize_pods({"items": [pod(digest=running_digest["now"])]}, "engine"), "kubernetes_api"

    options = dict(asset_report_path=str(world["report"])) if with_report else {}
    config = MVPConfig(
        gateway_port=0, engine_port=0, policy_path=str(POLICY), data_dir=str(world["tmp"] / "data"),
        asset_manifest_path=str(world["manifest_path"]), asset_interval_s=1.0, target_path=str(world["target_path"]),
        target_pod_status=True, collector_interval_s=0.1, collector_stale_after_s=5, **options, **extra,
    )
    patcher = patch.object(KubernetesTargetCollector, "collect", collect)
    patcher.start()
    gateway = GatewayApp(config, load_policy(POLICY), engine.address).start()
    return engine, gateway, patcher


def test_the_gateway_records_the_image_check_beside_the_node_report(world):
    relay = Relay(world)
    relay.publish()
    relay.start()
    engine, gateway, patcher = run_gateway(world, {"now": APPROVED})
    try:
        item = until(lambda: collector(gateway)["state"] == "ok" and "image_check" in (collector(gateway)["last_value"] or {}) and collector(gateway))
        value = item["last_value"]
        assert item["data_origin"] == "node_report" and value["source"] == "node_report" and value["intact"] is True
        assert value["image_check"]["state"] == "match" and value["image_check"]["origin"] == "kubernetes_api"
        assert value["total"] == 1 and value["counts"]["changed"] == 0
    finally:
        relay.stop_flag.set()
        gateway.stop()
        engine.stop()
        patcher.stop()


def test_a_wrong_running_image_is_an_integrity_failure_the_gateway_revalidates(world):
    relay = Relay(world)
    relay.publish()
    relay.start()
    engine, gateway, patcher = run_gateway(world, {"now": OTHER})
    try:
        item = until(lambda: (collector(gateway)["last_value"] or {}).get("intact") is False and collector(gateway))
        assert item["last_value"]["image_check"]["state"] == "mismatch"
        host, port = gateway.address
        rows = until(
            lambda: [
                r for r in json.load(urlopen(f"http://{host}:{port}/api/revalidation", timeout=3))["requests"]
                if r["trigger"] == "asset_changed"
            ]
        )
        assert rows and rows[0]["evidence"]["paths"]["changed"] == ["image:engine"]
    finally:
        relay.stop_flag.set()
        gateway.stop()
        engine.stop()
        patcher.stop()


def test_an_unreadable_pod_list_is_unknown_and_the_node_report_still_decides(world):
    relay = Relay(world)
    relay.publish()
    relay.start()
    engine, gateway, patcher = run_gateway(world, {"now": OSError("Pod query failed")})
    try:
        item = until(lambda: collector(gateway)["state"] == "ok" and "image_check" in (collector(gateway)["last_value"] or {}) and collector(gateway))
        assert item["last_value"]["image_check"]["state"] == "unknown" and item["last_value"]["intact"] is True
    finally:
        relay.stop_flag.set()
        gateway.stop()
        engine.stop()
        patcher.stop()


def test_without_an_approved_digest_nothing_is_added(world):
    target = json.loads(world["target_path"].read_text())
    del target["engine"]["image_digest"]
    world["target_path"].write_text(json.dumps(target))
    relay = Relay(world)
    relay.publish()
    relay.start()
    engine, gateway, patcher = run_gateway(world, {"now": OTHER})
    try:
        item = until(lambda: collector(gateway)["state"] == "ok" and collector(gateway))
        assert "image_check" not in item["last_value"] and item["last_value"]["intact"] is True
    finally:
        relay.stop_flag.set()
        gateway.stop()
        engine.stop()
        patcher.stop()


def test_the_local_file_check_gets_the_same_independent_image_check(world):
    engine, gateway, patcher = run_gateway(world, {"now": OTHER}, with_report=False)
    try:
        item = until(lambda: (collector(gateway)["last_value"] or {}).get("image_check") and collector(gateway))
        assert item["data_origin"] == "local_file" and item["last_value"]["intact"] is False
        assert item["last_value"]["image_check"]["state"] == "mismatch"
    finally:
        gateway.stop()
        engine.stop()
        patcher.stop()


def run_snapshot_gateway(world, *, mode=0o640, skew_s=0.0):
    """A Gateway reading the Pod list from a host snapshot that says the engine runs the wrong image."""
    snapshot = world["tmp"] / "target-pods.json"
    stop = threading.Event()

    def publish():
        document = {
            "schema": POD_SNAPSHOT_SCHEMA, "context": "unit-cluster", "namespace": "engine-test",
            "selector": {"app": "engine"}, "collected_at": (datetime.now(timezone.utc) + timedelta(seconds=skew_s)).isoformat(),
            "state": "ok", "error": None, "items": [_reduce_pod(pod(digest=OTHER), "engine")],
        }
        temporary = snapshot.with_name(".snap")
        temporary.write_text(json.dumps(document))
        os.chmod(temporary, mode)
        os.replace(temporary, snapshot)

    def keep_fresh():
        while not stop.is_set():
            publish()
            stop.wait(0.2)

    relay = Relay(world)
    relay.publish()
    relay.start()
    publish()
    refresher = threading.Thread(target=keep_fresh, daemon=True)
    refresher.start()
    try:
        engine = MockEngine(port=0).start()
    except PermissionError as error:
        stop.set()
        relay.stop_flag.set()
        pytest.skip(f"local sockets are unavailable: {error}")
    config = MVPConfig(
        gateway_port=0, engine_port=0, policy_path=str(POLICY), data_dir=str(world["tmp"] / "data"),
        asset_manifest_path=str(world["manifest_path"]), asset_interval_s=1.0, target_path=str(world["target_path"]),
        target_pod_snapshot=str(snapshot), collector_interval_s=0.1, collector_stale_after_s=5,
        asset_report_path=str(world["report"]),
    )
    gateway = GatewayApp(config, load_policy(POLICY), engine.address).start()

    def stop_all():
        stop.set()
        relay.stop_flag.set()
        gateway.stop()
        engine.stop()

    return gateway, stop_all


def image_state(gateway, wanted):
    return until(lambda: ((collector(gateway)["last_value"] or {}).get("image_check") or {}).get("state") == wanted and collector(gateway))


def test_with_a_host_snapshot_the_image_is_still_read_from_the_cluster_data_not_the_node_report(world):
    gateway, stop_all = run_snapshot_gateway(world)
    try:
        item = image_state(gateway, "mismatch")
        assert item and item["last_value"]["intact"] is False
        assert item["last_value"]["image_check"]["origin_note"] == "host_snapshot"
    finally:
        stop_all()


@pytest.mark.parametrize("mode, skew_s", [(0o660, 0.0), (0o666, 0.0), (0o620, 0.0), (0o640, 3600.0)])
def test_a_host_snapshot_a_group_could_write_or_dated_in_the_future_is_not_believed(world, mode, skew_s):
    """Its wrong image would otherwise be believed: the file is the only evidence, so it must be trustworthy."""
    gateway, stop_all = run_snapshot_gateway(world, mode=mode, skew_s=skew_s)
    try:
        item = image_state(gateway, "unknown")
        assert item, "the check says unknown instead of judging from an untrustworthy file"
        record = item["last_value"]["image_check"]
        assert (record["reason"], record["error_kind"]) == ("POD_READ_FAILED", "TargetSnapshotInvalidError")
        assert record["observed"] == [] and item["last_value"]["intact"] is True
    finally:
        stop_all()


def test_an_approved_digest_with_no_pod_source_is_shown_as_not_configured_not_left_out(world):
    engine = MockEngine(port=0).start()
    config = MVPConfig(
        gateway_port=0, engine_port=0, policy_path=str(POLICY), data_dir=str(world["tmp"] / "data"),
        asset_manifest_path=str(world["manifest_path"]), asset_interval_s=1.0, target_path=str(world["target_path"]),
        collector_interval_s=0.1, collector_stale_after_s=5,
    )
    gateway = GatewayApp(config, load_policy(POLICY), engine.address).start()
    try:
        item = until(lambda: (collector(gateway)["last_value"] or {}).get("image_check") and collector(gateway))
        record = item["last_value"]["image_check"]
        assert (record["state"], record["reason"]) == ("not_configured", "NO_POD_SOURCE")
        assert record["approved_digest"] == APPROVED and item["last_value"]["intact"] is True
    finally:
        gateway.stop()
        engine.stop()


def test_an_approved_digest_with_no_pod_selector_is_not_configured_for_that_reason(world):
    target = json.loads(world["target_path"].read_text())
    del target["kubernetes"]
    world["target_path"].write_text(json.dumps(target))
    relay = Relay(world)
    relay.publish()
    relay.start()
    engine, gateway, patcher = run_gateway(world, {"now": APPROVED})
    try:
        item = until(lambda: "image_check" in (collector(gateway)["last_value"] or {}) and collector(gateway))
        assert (item["last_value"]["image_check"]["state"], item["last_value"]["image_check"]["reason"]) == ("not_configured", "NO_POD_SELECTOR")
        assert item["data_origin"] == "node_report"
    finally:
        relay.stop_flag.set()
        gateway.stop()
        engine.stop()
        patcher.stop()
