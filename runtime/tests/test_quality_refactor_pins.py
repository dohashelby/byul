"""Behavior-pinning tests added before decomposing existing functions for quality_metrics."""

from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
from pathlib import Path
import tempfile
import time
from types import SimpleNamespace
import unittest

from serving_runtime.cli import mvp as mvp_cli
from serving_runtime.gateway.request_flow import RequestFlow
from serving_runtime.gateway.request_records import RequestRecords
from serving_runtime.gateway.validator import Decision
from serving_runtime.observation import request_attribution as attr
from serving_runtime.policy.policy import load_policy


class MvpFairQueueCliPinTests(unittest.TestCase):
    def test_fair_queue_flags_parsed_with_defaults_and_overrides(self) -> None:
        for cmd_name in ("mvp", "serve"):
            parser = argparse.ArgumentParser()
            sub = parser.add_subparsers(dest="command")
            mvp_cli.add_parser(sub, name=cmd_name)
            default_args = parser.parse_args([cmd_name])
            self.assertEqual(default_args.fair_queue_wait, 0.0)
            self.assertEqual(default_args.fair_queue_max_waiting, 16)
            custom_args = parser.parse_args([cmd_name, "--fair-queue-wait", "2.5", "--fair-queue-max-waiting", "32"])
            self.assertEqual(custom_args.fair_queue_wait, 2.5)
            self.assertEqual(custom_args.fair_queue_max_waiting, 32)


class ContextDecisionPinTests(unittest.TestCase):
    def test_context_decision_records_input_tokens_and_allows_within_limit(self) -> None:
        recorded: list[dict[str, object]] = []
        flow = object.__new__(RequestFlow)
        flow._backend = SimpleNamespace(mapped_model=lambda model: model)
        flow._engine_client = SimpleNamespace(count_input_tokens=lambda *_args, **_kwargs: 42)
        flow._records = SimpleNamespace(set_context=recorded.append)
        allowed = Decision(
            result="ALLOWED",
            http_status=200,
            reason_code="REQUEST_ALLOWED",
            rule_id=None,
            message="ok",
            model="demo-model",
            max_tokens=16,
        )
        result = flow._context_decision(
            "req-1",
            {"messages": [{"role": "user", "content": "hi"}]},
            allowed,
            SimpleNamespace(policy=SimpleNamespace(max_context_tokens=100, profile="default")),
            "chat",
        )
        self.assertIsNone(result)
        self.assertEqual(len(recorded), 1)
        self.assertEqual(recorded[0]["input_tokens"], 42)
        self.assertEqual(recorded[0]["result"], "within_limit")

    def test_start_request_charges_counted_input_plus_output_tokens(self) -> None:
        policy_path = Path(__file__).resolve().parents[1] / "examples/mvp/policy.json"
        charged_rates: list[tuple[object, int]] = []
        charged_flow: list[tuple[str | None, int]] = []
        with tempfile.TemporaryDirectory() as td:
            records = RequestRecords(td, "session-pin", lambda: load_policy(policy_path), "mock")
            flow = object.__new__(RequestFlow)
            flow._backend = SimpleNamespace(mapped_model=lambda model: model)
            flow._engine_client = SimpleNamespace(
                count_input_tokens=lambda *_args, **_kwargs: 42,
                receipt_not_queried=lambda: {"state": "not_queried"},
            )
            flow._records = records
            flow._relay = SimpleNamespace(request_deadline_s=30.0)
            flow._principal_rates = SimpleNamespace(charge_tokens=lambda principal, cost: charged_rates.append((principal, cost)))
            flow._concurrency = SimpleNamespace(charge=lambda pid, cost: charged_flow.append((pid, cost)))

            principal = SimpleNamespace(principal_id="demo-user")
            decision = Decision(
                result="ALLOWED",
                http_status=200,
                reason_code="REQUEST_ALLOWED",
                rule_id=None,
                message="ok",
                model="demo-model",
                max_tokens=16,
            )
            call = SimpleNamespace(response=SimpleNamespace(), request_id="a" * 32, request_kind="chat")
            prepared = SimpleNamespace(
                policy_snapshot=SimpleNamespace(policy=SimpleNamespace(max_context_tokens=100, profile="default")),
                decision=decision,
                document={"messages": [{"role": "user", "content": "hi"}]},
                stream=False,
                cache_salt=None,
                pod_dispatch=None,
                principal=principal,
            )
            ok = flow._start_request(call, prepared, acquired_at=time.monotonic())
            self.assertTrue(ok)
            self.assertEqual(charged_rates, [(principal, 58)])
            self.assertEqual(charged_flow, [("demo-user", 58)])

    def test_start_request_counts_input_tokens_without_context_limit_when_fair_queue_or_budget_active(self) -> None:
        policy_path = Path(__file__).resolve().parents[1] / "examples/mvp/policy.json"
        charged_rates: list[tuple[object, int]] = []
        charged_flow: list[tuple[str | None, int]] = []
        with tempfile.TemporaryDirectory() as td:
            records = RequestRecords(td, "session-pin", lambda: load_policy(policy_path), "mock")
            flow = object.__new__(RequestFlow)
            flow._backend = SimpleNamespace(mapped_model=lambda model: model)
            flow._engine_client = SimpleNamespace(
                count_input_tokens=lambda *_args, **_kwargs: 42,
                receipt_not_queried=lambda: {"state": "not_queried"},
            )
            flow._records = records
            flow._relay = SimpleNamespace(request_deadline_s=30.0)
            flow._principal_rates = SimpleNamespace(charge_tokens=lambda principal, cost: charged_rates.append((principal, cost)))
            flow._concurrency = SimpleNamespace(charge=lambda pid, cost: charged_flow.append((pid, cost)))

            principal = SimpleNamespace(principal_id="demo-user", rate_limit=SimpleNamespace(tokens_per_minute=1000))
            decision = Decision(
                result="ALLOWED",
                http_status=200,
                reason_code="REQUEST_ALLOWED",
                rule_id=None,
                message="ok",
                model="demo-model",
                max_tokens=16,
            )
            call = SimpleNamespace(response=SimpleNamespace(), request_id="b" * 32, request_kind="chat")
            prepared = SimpleNamespace(
                policy_snapshot=SimpleNamespace(policy=SimpleNamespace(max_context_tokens=None, profile="default")),
                decision=decision,
                document={"messages": [{"role": "user", "content": "hi"}]},
                stream=False,
                cache_salt=None,
                pod_dispatch=None,
                principal=principal,
            )
            ok = flow._start_request(call, prepared, acquired_at=time.monotonic())
            self.assertTrue(ok)
            self.assertEqual(charged_rates, [(principal, 58)])
            self.assertEqual(charged_flow, [("demo-user", 58)])


class RequestAttributionPinTests(unittest.TestCase):
    def _base_event(self, **overrides: object) -> dict[str, object]:
        event: dict[str, object] = {
            "data_origin": "real",
            "observation_purpose": "runtime",
            "environment": "lab",
            "run_id": "r1",
            "observed_at": "2026-11-30T00:00:05+00:00",
            "pod": {"namespace": "ns", "pod": "eng-0"},
            "identity": {
                "state": "confirmed",
                "pod_uid": "uid-1",
                "node": "node-1",
            },
        }
        event.update(overrides)
        return event

    def test_non_production_and_unconfirmed_actor_reasons(self) -> None:
        non_real = attr._attribution(self._base_event(data_origin="mock"), {}, {}, "read")
        self.assertEqual(non_real["request"]["reason"], "non_production_event")
        unconfirmed = attr._attribution(
            self._base_event(identity={"state": "unknown"}), {}, {}, "read"
        )
        self.assertEqual(unconfirmed["actor_state"], "unknown")
        self.assertEqual(unconfirmed["request"]["reason"], "actor_identity_unconfirmed")

    def test_missing_clock_sample_and_late_clock_binding(self) -> None:
        missing = attr._attribution(self._base_event(), {}, {}, "read")
        self.assertEqual(missing["request"]["reason"], "clock_sample_missing")

        t0 = datetime(2026, 11, 30, 0, 0, 0, tzinfo=timezone.utc)
        t1 = datetime(2026, 11, 30, 0, 0, 10, tzinfo=timezone.utc)
        sess = "1" * 32
        sample = {
            "schema_version": "runtime-node-clock-sample/1.0",
            "node": "node-1",
            "gateway_observation_session_id": sess,
            "evidence_sha256": "a" * 64,
            "valid_from": t0.isoformat(),
            "sampled_at": t0.isoformat(),
            "valid_until": t1.isoformat(),
            "offset_lower_ms": -5,
            "offset_upper_ms": 5,
        }
        scope = ("lab", "r1", "ns", "eng-0", "uid-1", "node-1")
        intervals = {scope: [(t0, t1, "req-1", "up-1", None, sess)]}
        res = attr._attribution(
            self._base_event(),
            intervals,
            {("lab", "r1"): 1},
            "read",
            late_clock=lambda _node, _at: (sample, {"derivation": "direct", "node_samples": 1}),
        )
        self.assertTrue(res["request"].get("clock_late_bound"))
        self.assertEqual(res["request"]["state"], "candidate")
        self.assertEqual(res["request"]["candidate_count"], 1)
        self.assertEqual(res["request"]["candidates"][0]["request_id"], "req-1")

    def test_no_match_reason_for_unavailable_journal(self) -> None:
        t0 = datetime(2026, 11, 30, 0, 0, 0, tzinfo=timezone.utc)
        t1 = datetime(2026, 11, 30, 0, 0, 10, tzinfo=timezone.utc)
        sample = {
            "schema_version": "runtime-node-clock-sample/1.0",
            "node": "node-1",
            "gateway_observation_session_id": "2" * 32,
            "evidence_sha256": "b" * 64,
            "valid_from": t0.isoformat(),
            "sampled_at": t0.isoformat(),
            "valid_until": t1.isoformat(),
            "offset_lower_ms": -5,
            "offset_upper_ms": 5,
        }
        event = self._base_event(
            identity={"state": "confirmed", "pod_uid": "uid-1", "node": "node-1", "clock_sample": sample}
        )
        res = attr._attribution(event, {}, {}, "unavailable")
        self.assertEqual(res["request"]["state"], "unknown")
        self.assertEqual(res["request"]["reason"], "gateway_journal_unavailable")

    def test_pod_unknown_attempted_request_withholds_sole_in_flight(self) -> None:
        sess = "3" * 32
        t_start = datetime(2026, 11, 30, 0, 0, 0, tzinfo=timezone.utc)
        t_evt = datetime(2026, 11, 30, 0, 6, 5, tzinfo=timezone.utc)
        t_req_start = datetime(2026, 11, 30, 0, 6, 0, tzinfo=timezone.utc)
        t_req_end = datetime(2026, 11, 30, 0, 6, 10, tzinfo=timezone.utc)
        pod_info = {"source": "direct_pod", "namespace": "ns", "pod_name": "eng-0", "pod_uid": "uid-1", "node": "node-1"}
        rows = [
            # Early record so journal starts > 330s before event
            {"phase": "final", "environment": "lab", "run_id": "r1", "observation_session_id": sess, "request_id": "0" * 32, "recorded_at": t_start.isoformat(), "delivery": {"attempted": False}},
            # Both requests start at t_req_start (monotonic journal order)
            {"phase": "started", "environment": "lab", "run_id": "r1", "observation_session_id": sess, "request_id": "1" * 32, "upstream_request_id": "up-1", "backend_kind": "vllm", "recorded_at": t_req_start.isoformat(), "delivery": {"attempted": False}},
            {"phase": "started", "environment": "lab", "run_id": "r1", "observation_session_id": sess, "request_id": "2" * 32, "upstream_request_id": "up-2", "backend_kind": "vllm", "recorded_at": t_req_start.isoformat(), "delivery": {"attempted": False}},
            # Request 1 finishes with known backend_pod; Request 2 attempted delivery with NO backend_pod
            {"phase": "final", "environment": "lab", "run_id": "r1", "observation_session_id": sess, "request_id": "1" * 32, "upstream_request_id": "up-1", "backend_kind": "vllm", "recorded_at": t_req_end.isoformat(), "delivery": {"attempted": True, "backend_pod": pod_info}},
            {"phase": "final", "environment": "lab", "run_id": "r1", "observation_session_id": sess, "request_id": "2" * 32, "upstream_request_id": "up-2", "backend_kind": "vllm", "recorded_at": t_req_end.isoformat(), "delivery": {"attempted": True}},
        ]
        store = SimpleNamespace(read_recent=lambda: (rows, 0, False))
        intervals, counts, window, coverage = attr._request_intervals(store)
        sample = {
            "schema_version": "runtime-node-clock-sample/1.0",
            "node": "node-1",
            "gateway_observation_session_id": sess,
            "evidence_sha256": "c" * 64,
            "valid_from": t_req_start.isoformat(),
            "sampled_at": t_evt.isoformat(),
            "valid_until": t_req_end.isoformat(),
            "offset_lower_ms": -5,
            "offset_upper_ms": 5,
        }
        event = self._base_event(
            observed_at=t_evt.isoformat(),
            identity={"state": "confirmed", "pod_uid": "uid-1", "node": "node-1", "clock_sample": sample},
        )
        res = attr._attribution(event, intervals, counts, window, coverage)
        self.assertEqual(res["request"]["state"], "candidate")
        self.assertEqual(res["request"]["candidate_count"], 1)
        self.assertEqual(res["request"]["exclusivity"]["state"], "unknown")
        self.assertIn("partial_requests_overlap", res["request"]["exclusivity"]["reasons"])


if __name__ == "__main__":
    unittest.main()
