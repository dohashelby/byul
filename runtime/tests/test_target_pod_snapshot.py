"""Host/Gateway tests for runtime-target-pods-snapshot/1.0."""

from __future__ import annotations

from contextlib import redirect_stderr
from datetime import datetime, timedelta, timezone
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from serving_runtime.cli import build_parser, main
from serving_runtime.cli.mvp import _options_from_args
from serving_runtime.gateway.app import GatewayApp
from serving_runtime.observation.collectors import Collector
from serving_runtime.config.config import DEFAULT_COLLECTOR_INTERVAL_S, DEFAULT_COLLECTOR_STALE_AFTER_S, MVPConfig
from serving_runtime.policy.policy import load_policy
from serving_runtime.observation.store import JsonlStore
from serving_runtime.target.target import (
    POD_SNAPSHOT_MAX_BYTES,
    POD_SNAPSHOT_SCHEMA,
    TargetPodSnapshotCollector,
    TargetSnapshotInvalidError,
    TargetRegistry,
    load_target,
    pods_command,
)
from tools import k8s_observation_feed as feed


ROOT = Path(__file__).resolve().parents[1]
POLICY = ROOT / "examples/mvp/policy.json"
NOW = datetime(2026, 10, 26, 12, 0, tzinfo=timezone.utc)


def target_document(*, kubernetes: bool = True) -> dict[str, object]:
    document: dict[str, object] = {
        "schema_version": "runtime-target/1.0",
        "target_id": "mock-engine-001",
        "engine": {"kind": "mock", "version": "mock-1.0"},
        "model": {"id": "test-model"},
    }
    if kubernetes:
        document["kubernetes"] = {
            "context": "kind-runtime-lab",
            "namespace": "serving-lab",
            "selector": {"app": "serving-engine"},
            "container": "engine",
        }
    return document


def raw_pod(uid: str, container_id: str) -> dict[str, object]:
    return {
        "metadata": {
            "name": f"engine-{uid}",
            "uid": uid,
            "labels": {"app": "serving-engine", "generation": "one"},
            "annotations": {"secret.example/token": "must-not-survive"},
        },
        "spec": {
            "nodeName": "gpu-node",
            "containers": [
                {
                    "name": "engine",
                    "args": ["--api-key", "must-not-survive"],
                    "env": [{"name": "SECRET", "value": "must-not-survive"}],
                }
            ],
        },
        "status": {
            "phase": "Running",
            "startTime": "2026-10-26T11:59:00Z",
            "conditions": [{"type": "Ready", "status": "True", "message": "must-not-survive"}],
            "containerStatuses": [
                {
                    "name": "engine",
                    "containerID": container_id,
                    "imageID": "registry/engine@sha256:" + "a" * 64,
                    "image": "registry/engine:0.31.0",
                    "ready": True,
                    "restartCount": 0,
                    "state": {"running": {"startedAt": "2026-10-26T11:59:00Z"}},
                    "allocatedResources": {"nvidia.com/gpu": "1"},
                }
            ],
        },
    }


def snapshot(items: list[object], **updates: object) -> dict[str, object]:
    document: dict[str, object] = {
        "schema": POD_SNAPSHOT_SCHEMA,
        "context": "kind-runtime-lab",
        "namespace": "serving-lab",
        "selector": {"app": "serving-engine"},
        "collected_at": NOW.isoformat(),
        "state": "ok",
        "error": None,
        "items": items,
    }
    document.update(updates)
    return document


class FakeRunner:
    def __init__(self, result: subprocess.CompletedProcess[str]) -> None:
        self.result = result
        self.calls: list[tuple[list[str], dict[str, object]]] = []

    def __call__(self, argv, **kwargs):
        self.calls.append((list(argv), kwargs))
        return self.result


class TargetSnapshotTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.target_path = self.root / "target.json"
        self.target_path.write_text(json.dumps(target_document()), encoding="utf-8")
        self.registration = load_target(self.target_path)
        assert self.registration.kubernetes is not None

    def write_snapshot(self, document: object) -> Path:
        path = self.root / "target-pods.json"
        path.write_text(json.dumps(document), encoding="utf-8")
        return path

    def collector(self, path: Path) -> TargetPodSnapshotCollector:
        return TargetPodSnapshotCollector(
            path,
            self.registration.kubernetes,
            stale_after_s=30,
            now=lambda: NOW,
        )

    def test_host_writer_uses_fixed_argv_atomic_replace_and_reduces_fields(self) -> None:
        path = self.root / "target-pods.json"
        path.write_text("old", encoding="utf-8")
        old_inode = path.stat().st_ino
        runner = FakeRunner(
            subprocess.CompletedProcess([], 0, json.dumps({"items": [raw_pod("uid-1", "containerd://one")]}), "")
        )
        writer = feed.TargetPodSnapshotWriter(
            path,
            self.registration.kubernetes,
            interval_s=feed.DEFAULT_TARGET_INTERVAL_S,
            runner=runner,
        )
        with patch.object(feed, "_reader_gid", None):
            written = writer.collect_once()
        self.assertEqual(written["state"], "ok")
        self.assertNotEqual(path.stat().st_ino, old_inode)
        self.assertFalse(list(self.root.glob(".*.tmp")))
        encoded = path.read_text(encoding="utf-8")
        self.assertNotIn("must-not-survive", encoded)
        stored = json.loads(encoded)
        self.assertEqual(stored["items"][0]["status"]["conditions"], [{"type": "Ready", "status": "True"}])
        self.assertEqual(stored["items"][0]["status"]["containerStatuses"][0]["state"],
                         {"running": {"startedAt": "2026-10-26T11:59:00+00:00"}})
        argv, kwargs = runner.calls[0]
        self.assertEqual(argv, pods_command(self.registration.kubernetes))
        self.assertFalse(kwargs["shell"])
        self.assertEqual(kwargs["timeout"], feed.TARGET_QUERY_TIMEOUT_S)

    def test_host_failure_replaces_good_items_with_error_without_details(self) -> None:
        path = self.write_snapshot(snapshot([raw_pod("old", "containerd://old")]))
        runner = FakeRunner(subprocess.CompletedProcess([], 7, "", "token=must-not-log"))
        writer = feed.TargetPodSnapshotWriter(
            path,
            self.registration.kubernetes,
            interval_s=feed.DEFAULT_TARGET_INTERVAL_S,
            runner=runner,
        )
        with patch.object(feed, "_reader_gid", None):
            writer.collect_once()
        stored = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(stored["state"], "error")
        self.assertEqual(stored["error"], {"class": "KubectlExit", "code": "kubectl_exit"})
        self.assertNotIn("items", stored)
        self.assertNotIn("must-not-log", json.dumps(stored))

    def test_host_timeout_replaces_good_items_with_explicit_error(self) -> None:
        path = self.write_snapshot(snapshot([raw_pod("old", "containerd://old")]))

        def timeout(argv, **kwargs):
            raise subprocess.TimeoutExpired(argv, kwargs["timeout"])

        writer = feed.TargetPodSnapshotWriter(
            path,
            self.registration.kubernetes,
            interval_s=feed.DEFAULT_TARGET_INTERVAL_S,
            runner=timeout,
        )
        with patch.object(feed, "_reader_gid", None):
            writer.collect_once()
        stored = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(stored["state"], "error")
        self.assertEqual(
            stored["error"],
            {"class": "TimeoutExpired", "code": "kubectl_timeout"},
        )
        self.assertNotIn("items", stored)

    def test_gateway_accepts_matching_fresh_snapshot_and_marks_transport(self) -> None:
        path = self.write_snapshot(snapshot([feed._reduce_pod(raw_pod("uid-1", "containerd://one"))]))
        value, origin = self.collector(path).collect()
        self.assertEqual((value["state"], origin), ("ok", "kubernetes_api"))
        self.assertEqual(value["origin_note"], "host_snapshot")
        self.assertEqual(value["instance"]["pod_uid"], "uid-1")

    def test_gateway_confirmation_uses_host_collection_time_without_history_read(self) -> None:
        observed_utc = datetime.now(timezone.utc)
        observed = observed_utc.astimezone(timezone(timedelta(hours=9))).isoformat()
        path = self.write_snapshot(
            snapshot(
                [feed._reduce_pod(raw_pod("uid-1", "containerd://one"))],
                collected_at=observed,
            )
        )
        value, origin = TargetPodSnapshotCollector(
            path, self.registration.kubernetes, stale_after_s=30, now=lambda: observed_utc
        ).collect()
        app = GatewayApp(
            MVPConfig(
                data_dir=str(self.root / "gateway"), target_path=str(self.target_path), target_pod_snapshot=str(path)
            ),
            load_policy(POLICY),
            ("127.0.0.1", 1),
        )
        app._target.observe_kubernetes(value, origin)
        engine = {
            "source": "engine_info",
            "state": "ok",
            "last_value": {"engine.version": "mock-1.0", "model.id": "test-model"},
            "last_success_at": (observed_utc + timedelta(seconds=20)).isoformat(),
        }
        pods = {
            "source": "target_pods",
            "state": "ok",
            "last_value": value,
            "last_success_at": (observed_utc + timedelta(seconds=12)).isoformat(),
        }
        with patch.object(app, "collectors_status", return_value={"collectors": [engine, pods]}):
            self.assertEqual(app._target_inputs()["kubernetes"]["last_success_at"], value["collected_at"])
            with patch.object(app._target.store, "read_all", side_effect=AssertionError("history read")):
                record = app._target_record_context()
            target = app.target_status()
            self.assertEqual(record["last_confirmed_at"], value["collected_at"])
            self.assertEqual(record["verification_state"], target["verification"]["state"])
            self.assertEqual(record["instance_state"], target["instance"]["state"])
            self.assertEqual(target["verification"]["last_confirmed_at"], value["collected_at"])
            pods["state"] = "stale"
            with patch.object(app._target.store, "read_all", side_effect=AssertionError("history read")):
                stale_record = app._target_record_context()
            self.assertEqual(stale_record["last_confirmed_at"], value["collected_at"])
            self.assertEqual(stale_record["verification_state"], "unavailable")
            direct = {key: item for key, item in value.items() if key != "origin_note"}
            pods.update(state="ok", last_value=direct)
            self.assertEqual(app._target_inputs()["kubernetes"]["last_success_at"], pods["last_success_at"])
            self.assertEqual(app.target_status()["verification"]["last_confirmed_at"], pods["last_success_at"])

    def test_last_good_host_snapshot_has_configured_admission_deadline(self) -> None:
        self.assertEqual(MVPConfig().target_stale_grace_s, 600)
        now = datetime.now(timezone.utc)
        item = feed._reduce_pod(raw_pod("uid-1", "containerd://one"))
        path = self.write_snapshot(snapshot([item], collected_at=now.isoformat()))
        value, origin = TargetPodSnapshotCollector(
            path, self.registration.kubernetes, stale_after_s=15, now=lambda: now
        ).collect()
        app = GatewayApp(
            MVPConfig(
                data_dir=str(self.root / "gateway"), target_path=str(self.target_path),
                target_pod_snapshot=str(path), target_stale_grace_s=600,
            ),
            load_policy(POLICY), ("127.0.0.1", 1),
        )
        app._target.observe_kubernetes(value, origin)
        engine = {
            "source": "engine_info", "state": "ok",
            "last_value": {"engine.version": "mock-1.0", "model.id": "test-model"},
            "last_success_at": now.isoformat(),
        }
        pods = {"source": "target_pods", "state": "error", "last_error_kind": "OSError", "last_value": value}
        with patch.object(app, "collectors_status", return_value={"collectors": [engine, pods]}):
            value["collected_at"] = (now - timedelta(seconds=599)).isoformat()
            self.assertIsNone(app._target_hold(app.policy_state.policy.target_id))
            stale_context = app._target_record_context()
            self.assertIs(stale_context["target_snapshot_stale"], True)
            self.assertEqual(stale_context["last_confirmed_at"], value["collected_at"])
            value["collected_at"] = (now - timedelta(seconds=601)).isoformat()
            self.assertEqual(app._target_hold(app.policy_state.policy.target_id)[0], "TARGET_UNAVAILABLE")
            self.assertEqual(app.target_status()["gateway_hold"]["reason_code"], "TARGET_UNAVAILABLE")

        slower = GatewayApp(
            MVPConfig(
                data_dir=str(self.root / "gateway-slower"), target_path=str(self.target_path),
                target_pod_snapshot=str(path), target_stale_grace_s=1200,
            ),
            load_policy(POLICY), ("127.0.0.1", 1),
        )
        slower._target.observe_kubernetes(value, origin)
        with patch.object(slower, "collectors_status", return_value={"collectors": [engine, pods]}):
            self.assertIsNone(slower._target_hold(slower.policy_state.policy.target_id))
        with self.assertRaisesRegex(ValueError, "target_stale_grace_s"):
            MVPConfig(target_stale_grace_s=0)
        parsed = build_parser().parse_args(["mvp", "--target-stale-grace-s", "1200"])
        self.assertEqual(_options_from_args(parsed)["target_stale_grace_s"], 1200)

    def test_gateway_restart_cannot_confirm_a_prestartup_snapshot(self) -> None:
        item = feed._reduce_pod(raw_pod("uid-1", "containerd://one"))
        path = self.write_snapshot(snapshot([item]))
        collector = TargetPodSnapshotCollector(
            path,
            self.registration.kubernetes,
            stale_after_s=30,
            now=lambda: NOW + timedelta(seconds=1),
            not_before=NOW + timedelta(seconds=1),
        )
        with self.assertRaisesRegex(OSError, "predates Gateway startup"):
            collector.collect()
        self.write_snapshot(snapshot([item], collected_at=(NOW + timedelta(seconds=2)).isoformat()))
        self.assertEqual(collector.collect()[0]["state"], "ok")

    def test_host_snapshot_keeps_failed_pod_visible_without_selecting_it(self) -> None:
        failed = raw_pod("failed", "containerd://old")
        failed["status"]["phase"] = "Failed"
        running = raw_pod("current", "containerd://current")
        path = self.root / "target-pods.json"
        runner = FakeRunner(subprocess.CompletedProcess([], 0, json.dumps({"items": [failed, running]}), ""))
        writer = feed.TargetPodSnapshotWriter(
            path,
            self.registration.kubernetes,
            interval_s=feed.DEFAULT_TARGET_INTERVAL_S,
            runner=runner,
        )
        with patch.object(feed, "_reader_gid", None):
            writer.collect_once()
        value, _ = self.collector(path).collect()
        self.assertEqual(value["state"], "ok")
        self.assertEqual(value["instance"]["pod_uid"], "current")
        self.assertEqual({pod["phase"] for pod in value["pods"]}, {"Failed", "Running"})

    def test_gateway_rejects_schema_mismatch_registration_mismatch_and_stale(self) -> None:
        item = feed._reduce_pod(raw_pod("uid-1", "containerd://one"))
        cases = {
            "schema": snapshot([item], schema="runtime-target-pods-snapshot/2.0"),
            "context": snapshot([item], context="another-cluster"),
            "namespace": snapshot([item], namespace="another-namespace"),
            "selector": snapshot([item], selector={"app": "another-engine"}),
            "stale": snapshot([item], collected_at=(NOW - timedelta(seconds=31)).isoformat()),
        }
        for name, document in cases.items():
            with self.subTest(name=name):
                with self.assertRaises((OSError, ValueError)):
                    self.collector(self.write_snapshot(document)).collect()

    def test_gateway_rejects_oversize_and_symlink(self) -> None:
        path = self.root / "oversize.json"
        path.write_bytes(b" " * (POD_SNAPSHOT_MAX_BYTES + 1))
        with self.assertRaisesRegex(TargetSnapshotInvalidError, "4 MiB"):
            self.collector(path).collect()
        real = self.write_snapshot(snapshot([]))
        link = self.root / "link.json"
        os.symlink(real, link)
        with self.assertRaises(TargetSnapshotInvalidError):
            self.collector(link).collect()

    def test_invalid_snapshot_after_success_keeps_last_value_but_is_distinct_from_unavailable(self) -> None:
        item = feed._reduce_pod(raw_pod("uid-1", "containerd://one"))
        path = self.write_snapshot(snapshot([item]))
        collector = Collector("target_pods", self.collector(path).collect, interval_s=1, stale_after_s=30)
        collector.collect()
        good = collector.snapshot()["last_value"]
        cases = [
            snapshot([item], schema="wrong"),
            snapshot([item], context="wrong"),
            snapshot([item], namespace="wrong"),
            snapshot([item], selector={"app": "wrong"}),
            {"not": "a snapshot"},
        ]
        for document in cases:
            with self.subTest(document=document):
                path.write_text(json.dumps(document), encoding="utf-8")
                collector.collect()
                state = collector.snapshot()
                self.assertEqual(state["last_error_kind"], "TargetSnapshotInvalidError")
                self.assertEqual(state["last_value"], good)
        path.write_bytes(b" " * (POD_SNAPSHOT_MAX_BYTES + 1))
        collector.collect()
        self.assertEqual(collector.snapshot()["last_error_kind"], "TargetSnapshotInvalidError")
        path.unlink()
        path.symlink_to(self.root / "somewhere")
        collector.collect()
        self.assertEqual(collector.snapshot()["last_error_kind"], "TargetSnapshotInvalidError")
        path.unlink()
        collector.collect()
        self.assertEqual(collector.snapshot()["last_error_kind"], "FileNotFoundError")

    def test_snapshot_observation_produces_pod_replaced_history(self) -> None:
        path = self.write_snapshot(snapshot([feed._reduce_pod(raw_pod("uid-1", "containerd://one"))]))
        registry = TargetRegistry(
            self.registration,
            data_dir=self.root / "data",
            observation_session_id="snapshot-test",
        )
        first, origin = self.collector(path).collect()
        registry.observe_kubernetes(first, origin)
        self.write_snapshot(snapshot([feed._reduce_pod(raw_pod("uid-2", "containerd://two"))]))
        second, origin = self.collector(path).collect()
        registry.observe_kubernetes(second, origin)
        records, corrupt = JsonlStore(self.root / "data" / "target_snapshots.jsonl").read_all()
        self.assertEqual(corrupt, [])
        self.assertEqual(records[-1]["event"], "instance_changed")
        self.assertEqual(records[-1]["reason"], "pod_replaced")
        self.assertNotEqual(records[0]["instance"]["instance_id"], records[-1]["instance"]["instance_id"])

    def test_snapshot_option_requires_registration_kubernetes_block(self) -> None:
        no_kubernetes = self.root / "no-kubernetes.json"
        no_kubernetes.write_text(json.dumps(target_document(kubernetes=False)), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "kubernetes block"):
            GatewayApp(
                # Construction is enough; no socket is opened.
                MVPConfig(
                    data_dir=str(self.root / "gateway"),
                    target_path=str(no_kubernetes),
                    target_pod_snapshot=str(self.root / "target-pods.json"),
                ),
                load_policy(POLICY),
                ("127.0.0.1", 1),
            )

    def test_cli_target_sources_are_mutually_exclusive(self) -> None:
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as raised:
            main(
                [
                    "mvp",
                    "--target-pod-status",
                    "--target-pod-snapshot",
                    "target-pods.json",
                ]
            )
        self.assertEqual(raised.exception.code, 2)

    def test_default_snapshot_timing_stays_inside_gateway_stale_window(self) -> None:
        parsed = feed.build_parser().parse_args(
            ["--target-namespace", "serving-lab", "--kube-context", "kind-runtime-lab", "--output-dir", str(self.root)]
        )
        self.assertEqual(parsed.target_interval, feed.DEFAULT_TARGET_INTERVAL_S)
        worst_case_age_s = feed.DEFAULT_TARGET_INTERVAL_S + feed.TARGET_QUERY_TIMEOUT_S + DEFAULT_COLLECTOR_INTERVAL_S
        self.assertLess(worst_case_age_s, DEFAULT_COLLECTOR_STALE_AFTER_S)

    def test_cli_rejects_target_interval_above_safe_limit(self) -> None:
        error = io.StringIO()
        with redirect_stderr(error), self.assertRaises(SystemExit) as raised:
            feed.build_parser().parse_args(
                [
                    "--target-namespace",
                    "serving-lab",
                    "--kube-context",
                    "kind-runtime-lab",
                    "--output-dir",
                    str(self.root),
                    "--target-interval",
                    "5.1",
                ]
            )
        self.assertEqual(raised.exception.code, 2)
        self.assertIn("at most 5 seconds", error.getvalue())


if __name__ == "__main__":
    unittest.main()
