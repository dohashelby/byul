from copy import deepcopy
from io import BytesIO
import json
from email.message import Message
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import Mock

from serving_runtime.enforcement.attribution import CLOCK_SAMPLE_SCHEMA
from serving_runtime.enforcement.events import ObservationQuery, parse_tetragon
from serving_runtime.gateway.http_handler import Handler
from serving_runtime.observation.incident_summary import request_summary
from serving_runtime.observation.query import QueryService
from serving_runtime.observation.store import JsonlStore

from tests.test_tetragon_attribution import sample


_SCOPE = {"environment": "E1-cluster", "run_id": "first-check"}
_ENDPOINT = {"namespace": "serving", "pod_name": "engine", "pod_uid": "uid", "node": "node", "source": "direct_pod"}
_SESSION = "8" * 32
_MEASUREMENT = {
    "schema_version": CLOCK_SAMPLE_SCHEMA,
    "node": _ENDPOINT["node"],
    "gateway_observation_session_id": _SESSION,
    "evidence_sha256": "7" * 64,
    "valid_from": "2026-11-05T23:59:58Z",
    "sampled_at": "2026-11-06T00:00:01Z",
    "valid_until": "2026-11-06T00:00:04Z",
    "offset_lower_ms": 0,
    "offset_upper_ms": 0,
}


def request(
    request_id,
    *,
    endpoint=None,
    scope=None,
    session=_SESSION,
    backend_kind="vllm",
    start="2026-11-05T23:59:59Z",
    end="2026-11-06T00:00:01Z",
):
    common = {
        **(_SCOPE if scope is None else scope),
        "request_id": request_id,
        "upstream_request_id": "byul-cb-" + request_id,
        "observation_session_id": session,
        "backend_kind": backend_kind,
    }
    return [
        {**common, "phase": "started", "recorded_at": start, "delivery": {"attempted": False}},
        {
            **common,
            "phase": "final",
            "decision": {"result": "ALLOWED"},
            "recorded_at": end,
            "delivery": {"attempted": True, "backend_pod": dict(_ENDPOINT if endpoint is None else endpoint)},
        },
    ]


class RequestAttributionTests(TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.gateway = JsonlStore(Path(directory.name) / "gateway_records.jsonl")
        self.query = ObservationQuery(Path(directory.name) / "observations.jsonl")
        self.requests = QueryService(
            self.gateway,
            JsonlStore(Path(directory.name) / "engine.jsonl"),
            lambda: {},
            observation_store=self.query.store,
        )

    def append_request(self, request_id, **kwargs):
        for record in request(request_id, **kwargs):
            self.gateway.append(record)

    def observe(self, *, origin="real", clock_samples=(_MEASUREMENT,), raw_clock_sample=None):
        raw, index = sample()
        index["clock_samples"] = list(clock_samples)
        if raw_clock_sample is not None:
            raw["clock_sample"] = raw_clock_sample
        return parse_tetragon(raw, data_origin=origin, identity_index=index, **_SCOPE)

    def projected(self, observed):
        self.query.store.append(observed)
        return self.requests.attribute_observations(self.query.query({"source": "tetragon"})["observations"])[0][
            "request_attribution"
        ]

    def test_verified_process_and_concurrent_request_candidates_are_distinct(self):
        self.append_request("a" * 32)
        self.append_request("b" * 32)
        self.append_request("c" * 32, endpoint={**_ENDPOINT, "node": "different-node"})
        self.append_request("d" * 32, endpoint={**_ENDPOINT, "pod_uid": "recreated"})
        self.append_request("e" * 32, scope={**_SCOPE, "run_id": "other-run"})
        self.append_request("f" * 32, endpoint={**_ENDPOINT, "source": "service"})
        observed = self.observe()
        projection = self.projected(observed)
        self.assertEqual(projection["actor_state"], "confirmed")
        self.assertEqual(projection["request"]["state"], "candidate")
        self.assertEqual(projection["request"]["candidate_count"], 2)
        self.assertEqual(projection["request"]["counts"], {
            "gateway_interval_count": 5, "same_pod_node_count": 2, "same_session_count": 2,
            "time_overlap_count": 2, "limited_to_read_window": False,
        })
        self.assertEqual(
            projection["request"]["candidates"],
            [
                {
                    "request_id": key * 32,
                    "upstream_request_id": "byul-cb-" + key * 32,
                    "observation_session_id": _SESSION,
                }
                for key in "ab"
            ],
        )
        self.assertEqual(self.query.store.read_all()[0], [observed])

    def test_simultaneous_events_on_two_pods_link_only_their_own_authenticated_requests(self):
        fixtures = []
        for side in ("a", "b"):
            request_id = side * 32
            principal_id = f"principal-{side}"
            pod = {**_ENDPOINT, "pod_name": f"engine-{side}", "pod_uid": f"uid-{side}", "node": f"node-{side}"}
            started, final = request(request_id, endpoint=pod)
            self.gateway.append(started)
            fixtures.append((side, request_id, principal_id, pod, final))
        for _, _, principal_id, _, final in fixtures:
            self.gateway.append({**final, "auth": {
                "state": "authenticated", "method": "bearer_sha256",
                "principal_id": principal_id, "roles": ["inference"],
            }})

        events = []
        for side, _, _, pod, _ in fixtures:
            raw, index = sample()
            raw.update(node_name=pod["node"])
            index["records"][0].update({key: pod[key] for key in ("pod_name", "pod_uid", "node")})
            index["clock_samples"] = [{**_MEASUREMENT, "node": pod["node"]}]
            event = parse_tetragon(raw, data_origin="real", identity_index=index, **_SCOPE)
            self.assertEqual(event["identity"]["state"], "confirmed")
            event["event_key"] = side * 64
            self.query.store.append(event)
            events.append(event)

        projected = self.requests.attribute_observations(events)
        for (side, request_id, principal_id, pod, _), event in zip(fixtures, projected):
            with self.subTest(pod=pod["pod_uid"]):
                result = event["request_attribution"]["request"]
                self.assertEqual(result["state"], "candidate")
                self.assertEqual(result["candidate_count"], 1)
                self.assertEqual([item["request_id"] for item in result["candidates"]], [request_id])
                other_principal = next(row[2] for row in fixtures if row[1] != request_id)
                detail = self.requests.detail(request_id, lambda _: {}, _SESSION)
                self.assertEqual(detail["final_state"]["delivery"]["backend_pod"], pod)
                final, = (row for row in detail["gateway_records"] if row["phase"] == "final")
                self.assertEqual(final["auth"]["principal_id"], principal_id)
                self.assertNotIn(other_principal, json.dumps(detail))
                self.assertNotIn(principal_id, json.dumps(request_summary(detail)))
                self.assertEqual(
                    [entry["event_id"] for entry in detail["tetragon_attribution"]["entries"]],
                    ["feed:" + side * 64],
                )

    def test_unqualified_intervals_and_cross_session_records_do_not_become_candidates(self):
        self.append_request("a" * 32, endpoint={**_ENDPOINT, "source": "service"})
        self.append_request("b" * 32, end="2026-11-05T23:59:59Z")
        self.append_request("c" * 32, endpoint={**_ENDPOINT, "namespace": "other-namespace"})
        self.append_request("d" * 32, scope={**_SCOPE, "environment": "other-cluster"})
        started, final = request("e" * 32)
        self.gateway.append(started)
        self.gateway.append({**final, "observation_session_id": "another-session"})
        self.append_request("f" * 32)
        self.gateway.append(request("f" * 32)[1])
        outcome = self.projected(self.observe())
        self.assertEqual(outcome["actor_state"], "confirmed")
        self.assertEqual(outcome["request"]["state"], "unknown")
        self.assertEqual(outcome["request"]["candidates"], [])

    def test_one_overlap_is_only_a_candidate_and_synthetic_or_unknown_actors_are_skipped(self):
        self.append_request("a" * 32)
        observed = self.observe()
        synthetic = self.observe(origin="synthetic")
        unbound = deepcopy(observed)
        unbound["identity"]["state"] = "unavailable"
        for item in (observed, synthetic, unbound):
            self.query.store.append(item)

        single, fake, unknown = [
            item["request_attribution"]
            for item in self.requests.attribute_observations(self.query.query()["observations"])
        ]
        self.assertEqual(single["request"]["state"], "candidate")
        self.assertEqual(single["request"]["candidate_count"], 1)
        self.assertEqual(fake["request"]["state"], "unknown")
        self.assertEqual(unknown["actor_state"], "unknown")
        self.assertEqual(unknown["request"]["state"], "unknown")

    def test_sglang_counts_two_then_one_and_keeps_missing_clock_unknown(self):
        self.append_request("a" * 32, backend_kind="sglang")
        self.append_request("b" * 32, backend_kind="sglang")
        observed = self.observe()
        result = self.projected(observed)["request"]
        self.assertEqual((result["state"], result["reason"], result["candidate_count"]), ("candidate", "time_overlap", 2))

        self.gateway.path.unlink()
        self.append_request("a" * 32, backend_kind="sglang")
        self.append_request("b" * 32, backend_kind="sglang", end="2026-11-05T23:59:59Z")
        result = self.requests.attribute_observations([observed])[0]["request_attribution"]["request"]
        self.assertEqual((result["state"], result["candidate_count"]), ("candidate", 1))
        self.assertEqual(result["counts"], {
            "gateway_interval_count": 2, "same_pod_node_count": 2, "same_session_count": 2,
            "time_overlap_count": 1, "limited_to_read_window": False,
        })
        unqualified = self.observe(clock_samples=())
        result = self.requests.attribute_observations([unqualified])[0]["request_attribution"]
        self.assertEqual(result["actor_state"], "confirmed")
        self.assertEqual(result["request"]["reason"], "clock_sample_missing")
        self.assertEqual(result["request"]["state"], "unknown")

    def test_corrupt_gateway_tail_leaves_candidate_count_as_a_lower_bound(self):
        self.append_request("a" * 32)
        with self.gateway.path.open("a") as output:
            output.write("broken json\n")
        outcome = self.projected(self.observe())
        self.assertEqual(outcome["request"]["state"], "candidate")
        self.assertEqual(outcome["request"]["gateway_window"], "incomplete")
        self.assertTrue(outcome["request"]["counts"]["limited_to_read_window"])
        details = self.requests.detail("a" * 32, lambda _: {}, _SESSION)["tetragon_attribution"]
        self.assertIn("corrupt_records", details["coverage"]["gateway"]["reasons"])
        self.assertEqual(details["coverage"]["gateway"]["read"]["corrupt_record_count"], 1)
        self.assertEqual(details["coverage"]["observation"]["continuity"], "unverified")

    def test_health_check_has_unknown_request(self):
        self.append_request("a" * 32)
        observed = self.observe()
        observed["observation_purpose"] = "health_check"
        self.assertEqual(self.projected(observed)["request"]["state"], "unknown")

    def test_http_observation_route_exposes_attribution_for_authorized_reads(self):
        self.append_request("a" * 32)
        self.query.store.append(self.observe())
        reply = Mock()
        dependencies = SimpleNamespace(
            observations=self.query,
            queries=self.requests,
            authorize_read=Mock(return_value=None),
        )
        handler = object.__new__(Handler)
        handler.path = "/api/observations?source=tetragon"
        handler.dependencies = dependencies
        handler.headers = Message()
        handler.headers["Authorization"] = "Bearer test-read-token"
        handler._send_json = reply

        handler.do_GET()

        dependencies.authorize_read.assert_called_once_with("Bearer test-read-token")
        status, payload = reply.call_args.args
        self.assertEqual(status, 200)
        self.assertEqual(payload["observations"][0]["attribution_state"], "candidate")

    def test_observation_counts_skip_attribution_and_keep_window(self):
        self.query.store.append(self.observe())
        handler = object.__new__(Handler)
        attribute = Mock(side_effect=AssertionError("counts do not need attribution"))
        handler.dependencies = SimpleNamespace(
            observations=self.query,
            queries=SimpleNamespace(attribute_observations=attribute),
        )
        handler._send_json = Mock()
        handler._observation_list("counts_only=1")
        status, payload = handler._send_json.call_args.args
        self.assertEqual(status, 200)
        self.assertEqual(payload["counts"]["total"], 1)
        self.assertEqual(payload["window"], self.query.query()["window"])
        self.assertNotIn("observations", payload)
        self.assertNotIn("hubble_observations", payload)
        attribute.assert_not_called()

    def test_authorized_request_detail_and_download_preserve_exact_pod_and_only_event_candidates(self):
        request_id = "a" * 32
        other_request = "b" * 32
        self.append_request(request_id)
        self.append_request(other_request)
        self.append_request("c" * 32, endpoint={**_ENDPOINT, "node": "other"})
        verified = self.observe()
        self.query.store.append({**verified, "event_key": "d" * 64})
        self.query.store.append({**self.observe(clock_samples=()), "event_key": "e" * 64})
        self.query.store.append({**self.observe(origin="synthetic"), "event_key": "f" * 64})
        handler = object.__new__(Handler)
        handler.dependencies = SimpleNamespace(
            queries=self.requests,
            receipt_lookup=lambda _request_id: {},
            observation_session_id=_SESSION,
            authorize_read=Mock(return_value=None),
            authorize_evidence_export=Mock(return_value=(403, "FORBIDDEN", "evidence export required")),
        )
        handler.headers = Message()
        handler.headers["Authorization"] = "Bearer test-read-token"
        handler._send_json = Mock()
        handler.send_response = handler.send_header = handler.end_headers = Mock()
        handler.wfile = BytesIO()

        handler.path = f"/api/requests/{request_id}"
        handler.do_GET()
        status, detail = handler._send_json.call_args.args
        self.assertEqual(status, 200)
        self.assertNotIn("backend_pod", detail["final_state"]["delivery"])
        self.assertNotIn("tetragon_attribution", detail)
        handler.path += "/evidence"
        handler._send_read_refusal = Mock()
        handler.do_GET()
        handler._send_read_refusal.assert_called_once_with(403, "FORBIDDEN", "evidence export required")
        self.assertEqual(handler.wfile.getvalue(), b"")

        handler.dependencies.authorize_evidence_export.return_value = None
        handler.headers.replace_header("Authorization", "Bearer test-export-token")
        handler.do_GET()
        export = json.loads(handler.wfile.getvalue())
        projection = export["tetragon_attribution"]
        self.assertEqual(projection["state"], "candidate")
        self.assertEqual(len(projection["entries"]), 1)
        entry = projection["entries"][0]
        self.assertEqual(entry["event_id"], "feed:" + "d" * 64)
        self.assertEqual(entry["actor_state"], "confirmed")
        self.assertEqual(entry["request_state"], "candidate")
        self.assertEqual(entry["candidate_count"], 2)
        self.assertEqual(entry["clock"]["evidence_sha256"], _MEASUREMENT["evidence_sha256"])
        self.assertNotIn(other_request, json.dumps(projection))
        self.assertEqual(export["final_state"]["delivery"]["backend_pod"], _ENDPOINT)
        self.assertNotIn(other_request, json.dumps(export))
        handler.dependencies.authorize_read.assert_called_once_with("Bearer test-read-token")
        handler.dependencies.authorize_evidence_export.assert_called_with("Bearer test-export-token")

        handler.dependencies.authorize_evidence_export.return_value = (401, "AUTH_REQUIRED", "authentication required")
        handler._send_read_refusal = Mock()
        handler.wfile = BytesIO()
        handler.do_GET()
        handler._send_read_refusal.assert_called_once_with(401, "AUTH_REQUIRED", "authentication required")
        self.assertEqual(handler.wfile.getvalue(), b"")

    def test_request_detail_with_unqualified_clock_is_unknown(self):
        request_id = "a" * 32
        self.append_request(request_id)
        self.query.store.append({**self.observe(clock_samples=()), "event_key": "d" * 64})
        detail = self.requests.detail(request_id, lambda _: {}, _SESSION)
        self.assertEqual(detail["tetragon_attribution"]["state"], "unknown")
        self.assertEqual(detail["tetragon_attribution"]["entries"], [])
        self.assertEqual(detail["tetragon_attribution"]["reasons"], ["clock_sample_missing"])
        coverage = detail["tetragon_attribution"]["coverage"]["observation"]
        self.assertEqual((coverage["state"], coverage["continuity"]), ("incomplete", "unverified"))

    def test_unqualified_clock_is_explicitly_unknown_and_raw_event_cannot_supply_it(self):
        self.append_request("a" * 32)
        observed = self.observe(clock_samples=(), raw_clock_sample=dict(_MEASUREMENT))
        self.assertNotIn("clock_sample", observed["identity"])
        projection = self.projected(observed)
        self.assertEqual(projection["actor_state"], "confirmed")
        self.assertEqual(projection["request"]["state"], "unknown")
        self.assertEqual(projection["request"]["clock"], {"state": "unknown"})

    def test_signed_offset_and_entire_uncertainty_window_include_concurrent_candidates(self):
        self.append_request("a" * 32, start="2026-11-06T00:00:01.5Z", end="2026-11-06T00:00:01.9Z")
        self.append_request("b" * 32, start="2026-11-06T00:00:02.1Z", end="2026-11-06T00:00:02.5Z")
        self.append_request("c" * 32)
        measured = {**_MEASUREMENT, "offset_lower_ms": 1500, "offset_upper_ms": 2500}
        request_result = self.projected(self.observe(clock_samples=(measured,)))["request"]
        self.assertEqual([row["request_id"] for row in request_result["candidates"]], ["a" * 32, "b" * 32])
        self.assertEqual(
            request_result["clock"],
            {
                "state": "bounded",
                "evidence_sha256": measured["evidence_sha256"],
                "gateway_earliest_at": "2026-11-06T00:00:01.500000+00:00",
                "gateway_latest_at": "2026-11-06T00:00:02.500000+00:00",
                "gateway_observation_session_id": _SESSION,
            },
        )
        self.query.store.path.unlink()
        self.append_request("d" * 32, start="2026-11-05T23:59:58.1Z", end="2026-11-05T23:59:58.9Z")
        measured = {**_MEASUREMENT, "offset_lower_ms": -2000, "offset_upper_ms": -1000}
        request_result = self.projected(self.observe(clock_samples=(measured,)))["request"]
        self.assertEqual([row["request_id"] for row in request_result["candidates"]], ["c" * 32, "d" * 32])
        self.assertEqual(request_result["clock"]["gateway_earliest_at"], "2026-11-05T23:59:58+00:00")

    def test_stale_bad_or_ambiguous_samples_keep_clock_unknown(self):
        for samples in (
            ({**_MEASUREMENT, "valid_from": "2026-11-06T00:00:01Z"},),
            ({**_MEASUREMENT, "valid_until": "2026-11-06T00:00:41Z"},),
            ({**_MEASUREMENT, "offset_lower_ms": 1},),
            ({**_MEASUREMENT, "offset_lower_ms": False},),
            ({**_MEASUREMENT, "offset_upper_ms": 5001},),
            ({**_MEASUREMENT, "node": "different-node"},),
            ({**_MEASUREMENT, "evidence_sha256": "claimed"},),
            # Two samples that both cover the event but disagree on the offset.
            (_MEASUREMENT, {**_MEASUREMENT, "evidence_sha256": "6" * 64, "offset_lower_ms": 100, "offset_upper_ms": 200}),
        ):
            with self.subTest(samples=samples):
                observation = self.observe(clock_samples=samples)
                self.assertNotIn("clock_sample", observation["identity"])
                verdict = self.requests.attribute_observations([observation])[0]["request_attribution"]["request"]
                self.assertEqual(verdict["clock"], {"state": "unknown"})

    def test_known_clock_sample_cannot_join_a_different_gateway_session(self):
        self.append_request("a" * 32, session="9" * 32)
        result = self.projected(self.observe())["request"]
        self.assertEqual(result["clock"]["state"], "bounded")
        self.assertEqual(result["state"], "unknown")
