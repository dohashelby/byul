from __future__ import annotations

from configparser import ConfigParser
from contextlib import redirect_stderr, redirect_stdout
import copy
from io import StringIO
import json
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.parse import urlsplit

from tools import alert_notifier as notifier

RID1, RID2, RID3 = "1" * 32, "2" * 32, "3" * 32
SECRETS = ("/opt/serving/assets", "serving-engine-def", "198.51.100.10", "/bin/sh", RID1, RID2, RID3, "prompt")


def collectors(**states):
    base = {"engine_health": "ok", "metrics": "disconnected"}
    base.update(states)
    return {
        "collectors": [
            {"source": k, "state": v, "last_error": "free text /opt/serving/assets"} for k, v in base.items()
        ]
    }


def request(rid, at, reason="POLICY_MODEL_NOT_ALLOWED"):
    return {"request_id": rid, "recorded_at": at, "result": "DENIED", "reason_code": reason, "model": "prompt"}


def exec_obs(at, verdict="outside_allowlist", mode="monitor"):
    return {
        "observed_at": at,
        "source": "tetragon",
        "kind": "process_exec",
        "binary": "/bin/sh",
        "pod": {"pod": "serving-engine-def"},
        "rule_id": "TG-EXEC-01",
        "exec_verdict": verdict,
        "action_mode": mode,
        "data_origin": "live",
    }


def file_obs(at, mode="enforce"):
    return {
        "observed_at": at,
        "source": "tetragon",
        "kind": "file_access",
        "path": "/opt/serving/assets/model",
        "rule_id": "TG-ASSET-01",
        "action_mode": mode,
        "data_origin": "live",
    }


def drop_obs(at):
    return {
        "observed_at": at,
        "source": "hubble",
        "kind": "network_flow",
        "verdict": "dropped",
        "dst": {"ip": "198.51.100.10"},
        "reason": "POLICY_DENIED",
        "data_origin": "synthetic",
    }


class FakeGateway:
    def __init__(self):
        self.data = {
            "/api/status": {"status": "ok"},
            "/api/collectors": collectors(),
            "/api/summary": {"record_store": {"ok": True}},
            "/api/requests": {"requests": []},
            "/api/observations?tetragon": {"counts": {"total": 0}, "observations": []},
            "/api/observations?hubble": {"counts": {"total": 0}, "observations": []},
            "/api/tetragon-status": {"state": "ok"},
            "/api/gpu-status": {"state": "not_configured"},
        }
        self.down = False
        self.calls = []

    def get(self, path, params=None):
        self.calls.append((path, params))
        if self.down:
            raise notifier.GatewayUnavailable("UNREACHABLE")
        key = path + ("?" + params["source"] if path == "/api/observations" else "")
        return copy.deepcopy(self.data[key])


class CollectTests(unittest.TestCase):
    def setUp(self):
        self.gateway = FakeGateway()
        self.state = notifier.empty_state()

    def run_once(self):
        alerts = notifier.collect(self.gateway, self.state)
        json.loads(json.dumps(self.state))  # state stays JSON
        return alerts

    def test_first_run_does_not_replay_history_but_reports_current_outage(self):
        self.gateway.data["/api/requests"] = {"requests": [request(RID1, "2026-11-09T01:00:00Z")]}
        self.gateway.data["/api/collectors"] = collectors(engine_health="stale")
        alerts = self.run_once()
        self.assertEqual([a["kind"] for a in alerts], ["health_down"])
        self.assertEqual(alerts[0]["details"]["target"], "collector:engine_health")
        self.assertIn(("/api/requests", {"result": "DENIED", "limit": "200"}), self.gateway.calls)

    def test_new_denied_requests_are_counted_once_including_same_timestamp(self):
        self.gateway.data["/api/requests"] = {"requests": [request(RID1, "2026-11-09T01:00:00Z")]}
        self.run_once()
        self.gateway.data["/api/requests"] = {
            "requests": [
                request(RID3, "2026-11-09T01:00:05Z", "MAX_TOKENS_EXCEEDED"),
                request(RID2, "2026-11-09T01:00:00Z"),
                request(RID1, "2026-11-09T01:00:00Z"),
            ]
        }
        alerts = self.run_once()
        self.assertEqual(len(alerts), 1)
        self.assertEqual((alerts[0]["kind"], alerts[0]["count"]), ("gateway_denied", 2))
        self.assertEqual(
            alerts[0]["details"]["reason_codes"], {"MAX_TOKENS_EXCEEDED": 1, "POLICY_MODEL_NOT_ALLOWED": 1}
        )
        self.assertEqual(self.run_once(), [])

    def test_tetragon_and_hubble_detections_and_blocks(self):
        self.run_once()
        self.gateway.data["/api/observations?tetragon"] = {
            "counts": {"total": 4},
            "observations": [
                exec_obs("2026-11-09T01:00:03Z"),
                exec_obs("2026-11-09T01:00:02Z", "allowed_in_phase"),
                exec_obs("2026-11-09T01:00:01Z", "phase_unknown"),
                file_obs("2026-11-09T01:00:04Z"),
            ],
        }
        self.gateway.data["/api/observations?hubble"] = {
            "counts": {"total": 1},
            "observations": [drop_obs("2026-11-09T01:00:05Z")],
        }
        alerts = {a["kind"]: a for a in self.run_once()}
        self.assertEqual(set(alerts), {"tetragon_exec_detected", "tetragon_file_blocked", "hubble_dropped"})
        self.assertEqual(alerts["tetragon_exec_detected"]["count"], 1)
        self.assertEqual(alerts["tetragon_exec_detected"]["severity"], "warning")
        self.assertEqual(alerts["tetragon_file_blocked"]["severity"], "critical")
        self.assertEqual(alerts["tetragon_file_blocked"]["details"]["rule_ids"], {"TG-ASSET-01": 1})
        text = json.dumps(notifier.payload(list(alerts.values()), "lab", "generic"), ensure_ascii=False)
        for secret in SECRETS:
            self.assertNotIn(secret, text)
        self.assertIn("합성 자료 포함", text)
        self.assertEqual(self.run_once(), [])

    def test_closed_gap_between_healthy_polls_is_delivered_once(self):
        source = "observation_feed_tetragon"
        observed = {
            "source": source,
            "state": "ok",
            "data_origin": "synthetic",
            "last_value": {
                "path": SECRETS[0],
                "writer": {"configured": True, "updated_at": "2026-11-25T23:00:00Z", "last_gap": None},
            },
        }
        self.gateway.data["/api/collectors"]["collectors"].append(observed)
        self.assertEqual(notifier.collect(self.gateway, self.state, health_only=True), [])
        observed["last_value"]["writer"].update(
            updated_at="2026-11-25T23:00:10Z",
            last_gap={
                "opened_at": "2026-11-25T23:00:02Z",
                "closed_at": "2026-11-25T23:00:04Z",
                "backfill": "requested_unverified",
                "gap_id": SECRETS[1],
            },
        )
        alert, = notifier.collect(self.gateway, self.state, health_only=True)
        self.assertEqual(alert["kind"], "observation_gap")
        self.assertEqual(alert["details"]["backfill"], "requested_unverified")
        self.assertEqual(alert["first_at"], "2026-11-25T23:00:02.000000Z")
        self.assertEqual(alert["last_at"], "2026-11-25T23:00:04.000000Z")
        body = notifier.payload([alert], "lab", "generic")
        self.assertIn("합성 자료 포함", body["text"])
        for private in SECRETS[:2]:
            self.assertNotIn(private, json.dumps(body))
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "alert-state.json"
            notifier.save_state(path, self.state)
            self.assertEqual(notifier.collect(self.gateway, notifier.load_state(path), health_only=True), [])

    def test_a_lost_stretch_of_the_relayed_management_stream_is_alerted_once(self):
        source = "observation_feed_management_listener"
        writer = {"configured": True, "updated_at": "2026-12-03T00:00:00Z", "last_gap": None}
        self.gateway.data["/api/collectors"]["collectors"].append(
            {"source": source, "state": "ok", "data_origin": "real", "last_value": {"writer": writer}}
        )
        self.assertEqual(notifier.collect(self.gateway, self.state, health_only=True), [])
        writer.update(
            updated_at="2026-12-03T00:00:10Z",
            last_gap={"opened_at": "2026-12-03T00:00:02Z", "closed_at": "2026-12-03T00:00:04Z",
                      "backfill": "not_available", "gap_id": SECRETS[1]},
        )
        alert, = notifier.collect(self.gateway, self.state, health_only=True)
        self.assertEqual(alert["kind"], "observation_gap")
        self.assertEqual(alert["details"]["target"], "collector:" + source)
        self.assertEqual(alert["details"]["backfill"], "not_available")
        self.assertNotIn(SECRETS[1], json.dumps(alert))
        self.assertEqual(notifier.collect(self.gateway, self.state, health_only=True), [])

    def test_historical_or_invalid_gap_does_not_alert(self):
        writer = {
            "configured": True,
            "updated_at": "2026-11-25T23:00:05Z",
            "last_gap": {
                "opened_at": "2026-11-25T23:00:02Z",
                "closed_at": "2026-11-25T23:00:04Z",
                "backfill": "not_available",
            },
        }
        source = "observation_feed_hubble"
        self.gateway.data["/api/collectors"]["collectors"].append({
            "source": source, "state": "ok", "last_value": {"writer": writer},
        })
        self.assertEqual(notifier.collect(self.gateway, self.state, health_only=True), [])
        self.assertEqual(self.state["closed_gaps"][source], "2026-11-25T23:00:04.000000Z")
        writer["last_gap"]["closed_at"] = "2026-11-25T23:00:20Z"
        self.assertEqual(notifier.collect(self.gateway, self.state, health_only=True), [])
        writer["last_gap"]["closed_at"] = "2026-11-25T23:00:05Z"
        writer["last_gap"]["backfill"] = SECRETS[0]
        self.assertEqual(notifier.collect(self.gateway, self.state, health_only=True), [])
        writer["last_gap"]["backfill"] = "not_available"
        alert, = notifier.collect(self.gateway, self.state, health_only=True)
        self.assertEqual(alert["details"]["backfill"], "not_available")

    def test_health_alerts_are_edge_triggered_with_recovery(self):
        self.run_once()
        self.gateway.data["/api/collectors"] = collectors(engine_health="stale", metrics="disconnected")
        self.gateway.data["/api/gpu-status"] = {"state": "error"}
        down = self.run_once()
        self.assertEqual(sorted(a["details"]["target"] for a in down), ["collector:engine_health", "gpu_status"])
        self.assertEqual(self.run_once(), [])
        self.gateway.data["/api/collectors"] = collectors(engine_health="error")
        self.assertEqual([a["details"]["state"] for a in self.run_once()], ["error"])  # state changed while bad
        self.gateway.data["/api/collectors"] = collectors()
        self.gateway.data["/api/gpu-status"] = {"state": "ok"}
        self.gateway.data["/api/summary"] = {"record_store": {"ok": False}}
        result = {(a["kind"], a["details"]["target"]) for a in self.run_once()}
        self.assertEqual(
            result,
            {
                ("health_recovered", "collector:engine_health"),
                ("health_recovered", "gpu_status"),
                ("health_down", "record_store"),
            },
        )
        self.gateway.data["/api/status"]["status"] = "degraded"
        self.assertEqual(self.run_once()[0]["details"]["state"], "degraded")

    def test_gateway_unreachable_needs_two_failures_and_alerts_once(self):
        self.run_once()
        self.gateway.down = True
        self.assertEqual(self.run_once(), [])
        self.assertEqual([a["kind"] for a in self.run_once()], ["gateway_unreachable"])
        self.assertEqual(self.run_once(), [])
        self.gateway.down = False
        self.assertEqual([a["kind"] for a in self.run_once()], ["gateway_reachable"])

    def test_cursor_survives_outage(self):
        self.run_once()
        self.gateway.down = True
        self.run_once()
        self.gateway.down = False
        self.gateway.data["/api/requests"] = {"requests": [request(RID1, "2026-11-09T02:00:00Z")]}
        self.assertIn("gateway_denied", [a["kind"] for a in self.run_once()])

    def test_mutable_request_attribution_does_not_duplicate_an_observation_alert(self):
        self.run_once()
        event = exec_obs("2026-11-09T02:00:10Z")
        response = self.gateway.data["/api/observations?tetragon"]
        response["observations"] = [event]
        self.assertEqual(len(self.run_once()), 1)
        event["request_attribution"] = {"request": {"state": "candidate", "candidate_count": 2}}
        self.assertEqual(self.run_once(), [])
        event["request_attribution"]["request"]["state"] = "unknown"
        self.assertEqual(self.run_once(), [])

    def test_late_observations_are_counted_once(self):
        self.gateway.data["/api/observations?tetragon"]["observations"] = [exec_obs("2026-11-09T02:00:10Z")]
        self.run_once()
        self.gateway.data["/api/observations?tetragon"]["observations"].append(file_obs("2026-11-09T02:00:05Z"))
        self.assertEqual([(a["kind"], a["count"]) for a in self.run_once()], [("tetragon_file_blocked", 1)])
        self.assertEqual(self.run_once(), [])

    def test_fractional_and_offset_timestamps_do_not_hide_new_requests(self):
        self.gateway.data["/api/requests"] = {"requests": [request(RID1, "2026-11-09T01:00:00Z")]}
        self.run_once()
        self.gateway.data["/api/requests"]["requests"].extend(
            [request(RID2, "2026-11-09T01:00:00.100Z"), request(RID3, "2026-11-09T10:00:01+09:00")]
        )
        alert = self.run_once()[0]
        self.assertEqual(alert["count"], 2)
        self.assertEqual(alert["last_at"], "2026-11-09T01:00:01.000000Z")
        self.assertEqual(self.run_once(), [])

    def test_existing_cursor_upgrade_does_not_replay_same_timestamp(self):
        cursor = {"at": "2026-11-09T01:00:00Z", "keys": [RID1]}
        found, cursor = notifier.denied_alerts({"requests": [request(RID1, cursor["at"])]}, cursor, 200)
        self.assertEqual(found, [])
        found, _ = notifier.denied_alerts(
            {"requests": [request(RID1, cursor["at"]), request(RID2, cursor["at"])]}, cursor, 200
        )
        self.assertEqual(found[0]["count"], 1)

    def test_identifiers_disguised_as_codes_never_leave_host(self):
        self.run_once()
        marker = "private-token-like-identifier"
        self.gateway.data["/api/requests"] = {"requests": [request(RID1, "2026-11-09T01:00:01Z", marker)]}
        event = file_obs("2026-11-09T01:00:02Z")
        event.update(rule_id=marker, data_origin=marker)
        self.gateway.data["/api/observations?tetragon"]["observations"] = [event]
        event = drop_obs("2026-11-09T01:00:03Z")
        event["reason"] = marker
        self.gateway.data["/api/observations?hubble"]["observations"] = [event]
        self.gateway.data["/api/status"]["status"] = marker
        self.state["health"]["gateway"] = marker  # older state files may contain an unsafe code
        self.gateway.data["/api/collectors"]["collectors"].append({"source": marker, "state": "error"})
        body = json.dumps(notifier.payload(self.run_once(), "lab", "generic"))
        self.assertNotIn(marker, body)
        self.assertIn("OTHER", body)


class DeliveryTests(unittest.TestCase):
    def test_failed_send_keeps_pending_and_overflow_is_reported(self):
        state = notifier.empty_state()
        notifier.queue(state, [notifier._alert("x", "info", "t")] * (notifier.MAX_PENDING + 5))
        self.assertEqual((len(state["pending"]), state["dropped"]), (notifier.MAX_PENDING, 5))
        self.assertEqual(notifier.flush(state, lambda part: False), 0)
        self.assertEqual(state["pending"][0]["kind"], "alerts_dropped")
        self.assertEqual(state["pending"][0]["count"], 5)
        sent = []
        self.assertEqual(notifier.flush(state, lambda part: sent.append(part) or True), notifier.MAX_PENDING + 1)
        self.assertEqual(state["pending"], [])

    def test_payload_formats(self):
        alerts = [
            notifier._alert(
                "gateway_denied",
                "warning",
                "Gateway 요청 차단",
                count=2,
                details={"reason_codes": {"X": 2}},
                first_at="a",
                last_at="b",
            )
        ]
        self.assertIn("Gateway 요청 차단 2건", notifier.payload(alerts, "lab", "slack")["text"])
        discord = notifier.payload(alerts, "lab", "discord")
        self.assertEqual(discord["allowed_mentions"], {"parse": []})
        self.assertEqual(notifier.payload(alerts, "lab", "generic")["schema_version"], "runtime-alert/1.0")

    def test_free_text_codes_are_replaced(self):
        self.assertEqual(notifier._code("REQUEST_ALLOWED"), "REQUEST_ALLOWED")
        self.assertEqual(notifier._code("path /opt/x"), "OTHER")
        self.assertEqual(notifier._code(None), "OTHER")

    def test_deliver_uses_opener_and_status(self):
        class Response:
            def __init__(self, status):
                self.status = status

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        class Opener:
            def __init__(self, status):
                self.status, self.requests = status, []

            def open(self, request, timeout):
                self.requests.append(request)
                return Response(self.status)

        ok = Opener(204)
        self.assertTrue(notifier.deliver("https://hooks.example.test/x", {"text": "a"}, opener=ok))
        self.assertEqual(json.loads(ok.requests[0].data), {"text": "a"})
        self.assertFalse(notifier.deliver("https://hooks.example.test/x", {"text": "a"}, opener=Opener(500)))


class ConfigTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)

    def test_env_file_must_be_private(self):
        path = self.root / "alerts.env"
        path.write_text("ALERT_WEBHOOK_URL=https://hooks.example.test/a\nOTHER=1\nRUNTIME_VIEWER_TOKEN='t'\n")
        os.chmod(path, 0o644)
        with self.assertRaises(SystemExit):
            notifier.read_env_file(path)
        os.chmod(path, 0o600)
        self.assertEqual(
            notifier.read_env_file(path),
            {"ALERT_WEBHOOK_URL": "https://hooks.example.test/a", "RUNTIME_VIEWER_TOKEN": "t"},
        )

    def test_webhook_must_be_https_except_loopback(self):
        self.assertTrue(notifier.check_webhook_url("https://hooks.example.test/a"))
        self.assertTrue(notifier.check_webhook_url("http://127.0.0.1:9999/a"))
        for bad in ("http://hooks.example.test/a", "https://user:pw@hooks.example.test/a", "file:///etc/passwd"):
            with self.subTest(bad=bad), self.assertRaises(SystemExit):
                notifier.check_webhook_url(bad)

    def test_malformed_webhook_is_rejected_without_echoing_url(self):
        for bad in (
            "https:///missing-host",
            "https://hooks.example.test:bad/x",
            "https://[broken/x",
            "https://hooks.example.test/x#fragment",
            "https://hooks.example.test/a\nb",
        ):
            with self.subTest(case="malformed"), self.assertRaises(SystemExit) as failure:
                notifier.check_webhook_url(bad)
            self.assertNotIn(bad, str(failure.exception))

    def test_pending_alerts_are_saved_before_delivery_can_fail(self):
        path = self.root / "state.json"
        alert = notifier._alert("gateway_denied", "warning", "Gateway 요청 차단", count=1)
        with (
            patch.object(notifier, "collect", return_value=[alert]),
            patch.object(notifier, "flush", side_effect=RuntimeError("interrupted")),
        ):
            with self.assertRaises(RuntimeError):
                notifier.main(["--gateway-url", "https://gateway.test", "--state", str(path)])
        self.assertEqual(notifier.load_state(path)["pending"], [alert])

    def test_state_file_is_private_and_bad_state_restarts(self):
        path = self.root / "state" / "alert-state.json"
        state = notifier.empty_state()
        state["initialized"] = True
        notifier.save_state(path, state)
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertTrue(notifier.load_state(path)["initialized"])
        path.write_text("{")
        self.assertFalse(notifier.load_state(path)["initialized"])

    def test_optional_health_failure_is_reported_without_losing_other_health(self):
        gateway = FakeGateway()
        state = notifier.empty_state()
        original_get = gateway.get

        def get(path, params=None):
            if path == "/api/gpu-status":
                raise notifier.GatewayUnavailable("HTTP_503")
            return original_get(path, params)

        gateway.get = get
        gateway.data["/api/collectors"] = collectors(observation_feed_tetragon="stale")
        found = notifier.collect(gateway, state, health_only=True)
        self.assertEqual(
            {alert["details"]["target"] for alert in found},
            {"collector:observation_feed_tetragon", "gpu_status"},
        )
        self.assertEqual(state["gateway_failures"], 0)
        self.assertEqual(state["cursors"], {})
        self.assertTrue(all(path not in {"/api/requests", "/api/observations"} for path, _ in gateway.calls))

    def test_service_example_is_opt_in_preview_with_private_state_directory(self):
        unit = Path(__file__).resolve().parents[1] / "deploy/agent/serving-runtime-alerts.service.example"
        config = ConfigParser(interpolation=None)
        self.assertEqual(config.read(unit, encoding="utf-8"), [str(unit)])
        service = config["Service"]
        argv = service["ExecStart"].split()
        self.assertIn("--health-only", argv)
        self.assertNotIn("--send", argv)
        self.assertEqual(argv[argv.index("--state") + 1], "/var/lib/serving-runtime-alerts/preview.json")
        self.assertEqual(service["StateDirectory"], "serving-runtime-alerts")
        self.assertEqual(service["StateDirectoryMode"], "0700")

    def test_health_cli_retries_durable_alert_without_preview_drain_and_recovers_only_on_ok(self):
        gateway = FakeGateway()
        sink_statuses = iter((503, 204, 204))
        attempts = []

        class Response:
            def __init__(self, status, data=None):
                self.status = status
                self.data = data

            def read(self, _limit):
                return json.dumps(self.data).encode()

            def __enter__(self):
                return self

            def __exit__(self, *_):
                return False

        class LocalTransport:
            def open(self, req, timeout):
                endpoint = urlsplit(req.full_url)
                if endpoint.netloc == "127.0.0.1:9998" and req.get_method() == "POST":
                    body = json.loads(req.data)
                    attempts.append(body)
                    return Response(next(sink_statuses))
                if endpoint.netloc == "127.0.0.1:9999" and req.get_method() == "GET":
                    if req.get_header("Authorization") != "Bearer viewer-local":
                        raise HTTPError(req.full_url, 401, "missing viewer token", {}, None)
                    return Response(200, gateway.get(endpoint.path))
                raise AssertionError("unexpected external destination")

        env = self.root / "alerts.env"
        env.write_text("ALERT_WEBHOOK_URL=http://127.0.0.1:9998/alerts\nRUNTIME_VIEWER_TOKEN=viewer-local\n")
        env.chmod(0o600)
        delivery = self.root / "delivery.json"
        preview = self.root / "preview.json"
        base = [
            "--gateway-url",
            "http://127.0.0.1:9999",
            "--env-file",
            str(env),
            "--health-only",
            "--format",
            "generic",
        ]

        def run(path, *mode):
            return notifier.main([*base, "--state", str(path), *mode])

        with (
            patch.object(notifier, "build_opener", return_value=LocalTransport()),
            redirect_stdout(StringIO()) as preview_output,
            redirect_stderr(StringIO()),
        ):
            self.assertEqual(run(delivery, "--send"), 0)
            gateway.data["/api/collectors"] = collectors(observation_feed_tetragon="stale")
            self.assertEqual(run(delivery, "--send"), 1)
            queued = notifier.load_state(delivery)["pending"]
            self.assertEqual([row["kind"] for row in queued], ["health_down"])
            self.assertEqual(run(preview), 0)
            self.assertEqual(notifier.load_state(delivery)["pending"], queued)
            self.assertEqual(len(attempts), 1)
            self.assertIn("health_down", preview_output.getvalue())
            self.assertEqual(run(delivery, "--send"), 0)
            self.assertEqual(attempts[0]["alerts"], attempts[1]["alerts"])
            self.assertEqual(attempts[0]["alert_refs"], attempts[1]["alert_refs"])
            receipts = notifier.load_state(delivery)["delivery_receipts"]
            self.assertEqual([r["outcome"] for r in receipts], ["receiver_unconfirmed", "receiver_accepted"])
            self.assertTrue(all(r["alert_refs"] == attempts[0]["alert_refs"] for r in receipts))
            self.assertFalse(notifier.load_state(delivery)["pending"])
            gateway.data["/api/collectors"] = collectors(observation_feed_tetragon="never")
            self.assertEqual(run(delivery, "--send"), 0)
            self.assertEqual(len(attempts), 2)
            gateway.data["/api/collectors"] = collectors(observation_feed_tetragon="ok")
            self.assertEqual(run(delivery, "--send"), 0)
            self.assertEqual([row["kind"] for row in attempts[-1]["alerts"]], ["health_recovered"])
            self.assertEqual(run(delivery, "--send"), 0)
            self.assertEqual(len(attempts), 3)
        data = json.dumps(attempts)
        for marker in (*SECRETS, "viewer-local", "127.0.0.1", "free text"):
            self.assertNotIn(marker, data)
        self.assertEqual(stat.S_IMODE(delivery.stat().st_mode), 0o600)

    def test_preview_cannot_modify_live_or_legacy_queue(self):
        alert = notifier._alert("gateway_denied", "warning", "Gateway 요청 차단", count=1)
        for mode in ("send", None):
            with self.subTest(mode=mode):
                path = self.root / f"receipt-{mode}.json"
                state = notifier.empty_state()
                notifier.queue(state, [alert])
                if mode is None:
                    state.pop("mode")
                else:
                    state["mode"] = mode
                notifier.save_state(path, state)
                before = path.read_bytes()
                with (patch.object(notifier, "collect", return_value=[alert]),
                      patch.object(notifier, "deliver") as deliver,
                      redirect_stdout(StringIO()) as output,
                      redirect_stderr(StringIO())):
                    self.assertEqual(notifier.main(["--gateway-url", "http://127.0.0.1:1",
                                                    "--state", str(path), "--format", "generic"]), 0)
                    self.assertIn("gateway_denied", output.getvalue())
                    deliver.assert_not_called()
                self.assertEqual(path.read_bytes(), before)

    def test_delivery_status_is_read_only_and_allowlisted(self):
        path = self.root / "status.json"
        state = notifier.empty_state()
        state["mode"] = "send"
        alert = notifier._alert("gateway_denied", "warning", "Gateway 요청 차단", count=1)
        notifier.queue(state, [alert])
        notifier.record_delivery(state, [alert], False, notifier._now())
        state["delivery_receipts"] += [{"outcome": [], "alert_refs": [SECRETS[0]]}]
        notifier.save_state(path, state)
        before = path.read_bytes()
        with (redirect_stdout(StringIO()) as output,
              patch.object(notifier, "GatewayReader") as reader,
              patch.object(notifier, "deliver") as deliver):
            self.assertEqual(notifier.main(["--delivery-status", "--state", str(path)]), 0)
        reader.assert_not_called()
        deliver.assert_not_called()
        self.assertEqual(path.read_bytes(), before)
        status = json.loads(output.getvalue())
        self.assertEqual(status["pending"], 1)
        receipt, = status["recent_delivery_attempts"]
        self.assertEqual(receipt["outcome"], "receiver_unconfirmed")
        self.assertEqual(receipt["alert_refs"], status["pending_alert_refs"])
        self.assertNotIn(SECRETS[0], output.getvalue())

    def test_send_checkpoints_each_accepted_batch_before_next_attempt(self):
        path = self.root / "send.json"
        env = self.root / "local.env"
        env.write_text("ALERT_WEBHOOK_URL=http://127.0.0.1:9998/alerts\n")
        env.chmod(0o600)
        alerts = [notifier._alert("gateway_denied", "warning", "Gateway 요청 차단", count=i)
                  for i in range(21)]
        with (patch.object(notifier, "collect", return_value=alerts),
              patch.object(notifier, "deliver", side_effect=[True, RuntimeError("interrupted")])):
            with self.assertRaises(RuntimeError):
                notifier.main(["--gateway-url", "http://127.0.0.1:1", "--state", str(path),
                               "--send", "--env-file", str(env), "--format", "generic"])
        state = notifier.load_state(path)
        self.assertEqual(state["pending"], alerts[20:])
        found, = state["delivery_receipts"]
        self.assertEqual(found["outcome"], "receiver_accepted")
        self.assertEqual(len(found["alert_refs"]), 20)

    def test_delivery_receipt_history_is_bounded(self):
        state = notifier.empty_state()
        alerts = [notifier._alert("gateway_denied", "warning", "Gateway 요청 차단", count=i)
                  for i in range(notifier.MAX_RECEIPTS + 1)]
        for alert in alerts:
            notifier.record_delivery(state, [alert], True, notifier._now())
        receipts = notifier.delivery_status(state)["recent_delivery_attempts"]
        self.assertEqual(len(receipts), notifier.MAX_RECEIPTS)
        self.assertEqual(receipts[0]["alert_refs"], notifier.payload([alerts[1]], "test", "generic")["alert_refs"])

    def test_send_requires_webhook(self):
        with self.assertRaises(SystemExit):
            notifier.main(["--gateway-url", "http://127.0.0.1:1", "--send", "--state", str(self.root / "s.json")])
        with self.assertRaises(SystemExit):
            notifier.main(["--gateway-url", "http://127.0.0.1:1", "--label", "bad label"])


if __name__ == "__main__":
    unittest.main()


class ChannelTests(unittest.TestCase):
    def test_channel_switch_and_pending_isolation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            catalog = {key: {"url": "https://example.invalid/" + key, "format": key}
                       for key in ("slack", "discord")}
            notifier.save_state(root / "channels.json", catalog)
            notifier.save_state(root / "settings.json", {"channel": "slack"})
            state = notifier.empty_state()
            self.assertEqual(notifier.managed_channel(root, state)[0], "slack")
            state.update(channel="slack", pending=[{"id": "pending"}])
            notifier.save_state(root / "settings.json", {"channel": "discord"})
            self.assertEqual(notifier.managed_channel(root, state)[0], "slack")
            state["pending"].clear()
            self.assertEqual(notifier.managed_channel(root, state)[0], "discord")
            (root / "channels.json").chmod(0o644)
            with self.assertRaises(ValueError):
                notifier.managed_channel(root, state)
