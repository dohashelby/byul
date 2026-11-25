from copy import deepcopy
from email.message import Message
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import Mock

from serving_runtime.enforcement.attribution import CLOCK_SAMPLE_SCHEMA
from serving_runtime.enforcement.events import ObservationQuery, parse_tetragon
from serving_runtime.gateway.http_handler import Handler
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
    start="2026-11-05T23:59:59Z",
    end="2026-11-06T00:00:01Z",
):
    common = {
        **(_SCOPE if scope is None else scope),
        "request_id": request_id,
        "upstream_request_id": "byul-cb-" + request_id,
        "observation_session_id": session,
        "backend_kind": "vllm",
    }
    return [
        {**common, "phase": "started", "recorded_at": start, "delivery": {"attempted": False}},
        {
            **common,
            "phase": "final",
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
        self.requests = QueryService(self.gateway, JsonlStore(Path(directory.name) / "engine.jsonl"), lambda: {})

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
        observed = self.observe()
        projection = self.projected(observed)
        self.assertEqual(projection["actor_state"], "confirmed")
        self.assertEqual(projection["request"]["state"], "candidate")
        self.assertEqual(projection["request"]["candidate_count"], 2)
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

    def test_corrupt_gateway_tail_leaves_candidate_count_as_a_lower_bound(self):
        self.append_request("a" * 32)
        with self.gateway.path.open("a") as output:
            output.write("broken json\n")
        outcome = self.projected(self.observe())
        self.assertEqual(outcome["request"]["state"], "candidate")
        self.assertEqual(outcome["request"]["gateway_window"], "incomplete")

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
        self.assertEqual(payload["observations"][0]["request_attribution"]["request"]["state"], "candidate")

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
            (_MEASUREMENT, {**_MEASUREMENT, "evidence_sha256": "6" * 64}),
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
