"""Incident investigation: clock evidence, partial requests, exclusivity, no omission."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import random
from tempfile import TemporaryDirectory
from unittest import TestCase

import jsonschema

from serving_runtime.enforcement.attribution import (
    CLOCK_MAX_DRIFT_PPM,
    CLOCK_SAMPLE_SCHEMA,
    resolve_clock_sample,
    snapshot_clock_resolver,
)
from serving_runtime.observation.query import QueryService
from serving_runtime.observation.request_attribution import (
    _PARTIAL,
    _attribution,
    _request_intervals,
    project_request_attribution,
)
from serving_runtime.observation.store import JsonlStore

from tests.test_request_attribution import _ENDPOINT, _MEASUREMENT, _SCOPE, _SESSION, request
from tests.test_tetragon_attribution import AT, sample as identity_sample
from serving_runtime.enforcement.events import parse_tetragon

ROOT = Path(__file__).resolve().parents[2]


def iso(value: datetime) -> str:
    return value.isoformat().replace("+00:00", "Z")


def clock(start: datetime, end: datetime, lower: int, upper: int, ref: str, *, node="node", session=_SESSION):
    return {
        "schema_version": CLOCK_SAMPLE_SCHEMA,
        "node": node,
        "gateway_observation_session_id": session,
        "evidence_sha256": ref * 64,
        "valid_from": iso(start),
        "sampled_at": iso(start),
        "valid_until": iso(end),
        "offset_lower_ms": lower,
        "offset_upper_ms": upper,
    }


class ClockResolutionTests(TestCase):
    def test_single_sample_is_direct(self):
        sample, resolution = resolve_clock_sample({"clock_samples": [_MEASUREMENT]}, node="node", at=AT)
        self.assertEqual(sample["evidence_sha256"], _MEASUREMENT["evidence_sha256"])
        self.assertEqual(resolution["derivation"], "direct")
        self.assertNotIn("derivation", sample)

    def test_consistent_samples_intersect_and_disagreeing_samples_stay_unknown(self):
        first = clock(AT - timedelta(seconds=2), AT + timedelta(seconds=2), -20, 10, "1")
        second = clock(AT - timedelta(seconds=1), AT + timedelta(seconds=3), -5, 30, "2")
        combined, resolution = resolve_clock_sample({"clock_samples": [first, second]}, node="node", at=AT)
        self.assertEqual((combined["offset_lower_ms"], combined["offset_upper_ms"]), (-5, 10))
        self.assertEqual(combined["derivation"], "intersection")
        self.assertEqual(combined["constituent_evidence_sha256"], ["1" * 64, "2" * 64])
        self.assertEqual(resolution["derivation"], "intersection")
        apart = clock(AT - timedelta(seconds=1), AT + timedelta(seconds=3), 50, 60, "3")
        none, resolution = resolve_clock_sample({"clock_samples": [first, apart]}, node="node", at=AT)
        self.assertIsNone(none)
        self.assertEqual(resolution["reason"], "samples_disagree")

    def test_event_between_two_samples_is_bridged_with_drift_allowance(self):
        before = clock(AT - timedelta(seconds=3), AT - timedelta(seconds=2), -10, 10, "1")
        after = clock(AT + timedelta(seconds=3), AT + timedelta(seconds=4), -12, 8, "2")
        bridged, resolution = resolve_clock_sample({"clock_samples": [after, before]}, node="node", at=AT)
        self.assertEqual(resolution["derivation"], "bridged")
        # 2 s and 3 s at 500 ppm widen by ceil(1.0)+1 and ceil(1.5)+1 ms.
        self.assertEqual((bridged["offset_lower_ms"], bridged["offset_upper_ms"]), (-12, 11))
        self.assertEqual(bridged["valid_from"], (AT - timedelta(seconds=2)).isoformat())
        self.assertEqual(bridged["valid_until"], (AT + timedelta(seconds=3)).isoformat())
        self.assertEqual(bridged["derivation"], "bridged")
        self.assertEqual(CLOCK_MAX_DRIFT_PPM, 500)

    def test_clock_step_between_samples_is_detected(self):
        before = clock(AT - timedelta(seconds=3), AT - timedelta(seconds=2), 0, 10, "1")
        after = clock(AT + timedelta(seconds=3), AT + timedelta(seconds=4), 1000, 1010, "2")
        bridged, resolution = resolve_clock_sample({"clock_samples": [before, after]}, node="node", at=AT)
        self.assertIsNone(bridged)
        self.assertEqual(resolution["reason"], "samples_disagree")

    def test_unbracketed_long_gap_and_rejection_counts(self):
        before = clock(AT - timedelta(seconds=3), AT - timedelta(seconds=2), 0, 10, "1")
        _, resolution = resolve_clock_sample({"clock_samples": [before]}, node="node", at=AT)
        self.assertEqual((resolution["reason"], resolution["rejections"]), ("not_bracketed", {"event_outside_validity": 1}))
        far = clock(AT + timedelta(seconds=40), AT + timedelta(seconds=41), 0, 10, "2")
        _, resolution = resolve_clock_sample({"clock_samples": [before, far]}, node="node", at=AT)
        self.assertEqual(resolution["reason"], "bridge_gap_too_long")
        wide = {**_MEASUREMENT, "offset_upper_ms": 6000}
        forged = {**_MEASUREMENT, "evidence_sha256": "9" * 64, "measurement": {"x": 1}}
        _, resolution = resolve_clock_sample({"clock_samples": [wide, forged]}, node="node", at=AT)
        self.assertEqual(resolution["rejections"], {"offset_too_wide": 1, "digest_mismatch": 1})
        self.assertEqual(resolution["reason"], "not_bracketed")
        _, resolution = resolve_clock_sample({}, node="node", at=AT)
        self.assertEqual(resolution["reason"], "no_samples")

    def test_bound_identity_carries_bridged_clock_and_resolution(self):
        raw, index = identity_sample()
        index["clock_samples"] = [
            clock(AT - timedelta(seconds=3), AT - timedelta(seconds=2), -10, 10, "1"),
            clock(AT + timedelta(seconds=3), AT + timedelta(seconds=4), -12, 8, "2"),
        ]
        event = parse_tetragon(raw, data_origin="real", identity_index=index, **_SCOPE)
        self.assertEqual(event["identity"]["clock_sample"]["derivation"], "bridged")
        self.assertEqual(event["identity"]["clock_sample_resolution"]["derivation"], "bridged")


class GatewayJournalCase(TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)
        self.gateway = JsonlStore(self.directory / "gateway_records.jsonl")

    def append(self, request_id, **kwargs):
        for record in request(request_id, **kwargs):
            self.gateway.append(record)

    def event(self, samples=(_MEASUREMENT,)):
        raw, index = identity_sample()
        index["clock_samples"] = list(samples)
        return parse_tetragon(raw, data_origin="real", identity_index=index, **_SCOPE)

    def attribution(self, event, **kwargs):
        return project_request_attribution([event], self.gateway, **kwargs)[0]["request_attribution"]["request"]


class PartialRequestTests(GatewayJournalCase):
    def test_request_still_in_flight_is_listed_but_never_a_candidate(self):
        started, _final = request("a" * 32)
        self.gateway.append(started)
        result = self.attribution(self.event())
        self.assertEqual((result["state"], result["reason"]), ("unknown", "only_partial_requests_overlap"))
        self.assertEqual(result["possible_partial_requests"], [{"request_id": "a" * 32, "kind": "open", "pod_known": False}])
        self.assertEqual(result["partial_overlap_count"], 1)
        self.assertEqual(result["candidates"], [])

    def test_open_request_blocks_exclusivity_of_a_single_candidate(self):
        self.append("a" * 32)
        started, _final = request("b" * 32)
        self.gateway.append(started)
        result = self.attribution(self.event())
        self.assertEqual((result["state"], result["candidate_count"]), ("candidate", 1))
        self.assertEqual(result["exclusivity"]["state"], "unknown")
        self.assertIn("partial_requests_overlap", result["exclusivity"]["reasons"])

    def test_final_without_start_on_another_pod_does_not_overlap(self):
        self.append("a" * 32)
        _started, final = request("b" * 32, endpoint={**_ENDPOINT, "pod_uid": "other"})
        self.gateway.append(final)
        result = self.attribution(self.event())
        self.assertEqual(result["partial_overlap_count"], 0)

    def test_open_request_from_another_session_is_ignored(self):
        started, _final = request("a" * 32, session="9" * 32)
        self.gateway.append(started)
        result = self.attribution(self.event())
        self.assertEqual(result["partial_overlap_count"], 0)


class ExclusivityTests(GatewayJournalCase):
    def extend_journal(self):
        # Unrelated, finished requests on another Pod that make the retained
        # journal start well before and end after the event.
        other = {**_ENDPOINT, "pod_uid": "elsewhere"}
        self.append("e" * 32, endpoint=other, start=iso(AT - timedelta(seconds=400)), end=iso(AT - timedelta(seconds=399)))
        self.append("a" * 32)
        self.append("f" * 32, endpoint=other, start=iso(AT + timedelta(seconds=10)), end=iso(AT + timedelta(seconds=11)))

    def test_single_candidate_with_a_complete_journal_is_sole_in_flight(self):
        self.extend_journal()
        result = self.attribution(self.event())
        self.assertEqual(result["candidate_count"], 1)
        self.assertEqual(
            result["exclusivity"],
            {"state": "sole_in_flight", "reasons": [], "caveats": ["gateway_journal_continuity_unverified"]},
        )
        self.assertEqual(result["gateway_coverage"]["journal_order"], "nondecreasing")

    def test_short_journal_or_two_candidates_are_not_sole(self):
        self.append("a" * 32)
        result = self.attribution(self.event())
        self.assertEqual(result["exclusivity"]["state"], "unknown")
        self.assertEqual(result["exclusivity"]["reasons"], ["journal_starts_too_close_to_event"])
        self.append("b" * 32)
        result = self.attribution(self.event())
        self.assertEqual(result["exclusivity"], {"state": "not_sole", "reasons": ["multiple_candidates"]})

    def test_corrupt_journal_is_not_sole(self):
        self.extend_journal()
        with self.gateway.path.open("a") as output:
            output.write("broken\n")
        result = self.attribution(self.event())
        self.assertEqual(result["exclusivity"]["state"], "unknown")
        self.assertIn("gateway_window_incomplete", result["exclusivity"]["reasons"])

    def test_request_detail_entry_reports_exclusivity_and_matches_the_schema(self):
        self.extend_journal()
        observations = JsonlStore(self.directory / "observations.jsonl")
        observations.append({**self.event(), "event_key": "d" * 64})
        queries = QueryService(self.gateway, JsonlStore(self.directory / "engine.jsonl"), lambda: {}, observation_store=observations)
        detail = queries.detail("a" * 32, lambda _: {}, _SESSION)["tetragon_attribution"]
        entry = detail["entries"][0]
        self.assertEqual(entry["exclusivity"]["state"], "sole_in_flight")
        self.assertEqual(entry["partial_overlap_count"], 0)
        schema = json.loads((ROOT / "contracts/schemas/runtime-request-detail.schema.json").read_text(encoding="utf-8"))
        item_schema = {"$defs": schema["$defs"], **schema["properties"]["tetragon_attribution"]["properties"]["entries"]["items"]}
        jsonschema.Draft202012Validator(item_schema).validate(entry)


class LateClockTests(GatewayJournalCase):
    def test_query_time_snapshot_can_bound_an_event_collected_without_clock(self):
        self.append("a" * 32)
        unbound = self.event(samples=())
        self.assertNotIn("clock_sample", unbound["identity"])
        samples = [
            clock(AT - timedelta(seconds=3), AT - timedelta(seconds=2), -10, 10, "1"),
            clock(AT + timedelta(seconds=3), AT + timedelta(seconds=4), -12, 8, "2"),
        ]
        late = lambda node, at: resolve_clock_sample({"clock_samples": samples}, node=node, at=at)  # noqa: E731
        result = self.attribution(unbound, late_clock=late)
        self.assertEqual(result["state"], "candidate")
        self.assertTrue(result["clock_late_bound"])
        self.assertEqual(result["clock_derivation"], "bridged")
        self.assertEqual(result["clock_resolution"]["derivation"], "bridged")
        without = self.attribution(unbound)
        self.assertEqual((without["state"], without["reason"]), ("unknown", "clock_sample_missing"))

    def test_snapshot_resolver_reports_an_unavailable_snapshot(self):
        resolver = snapshot_clock_resolver(self.directory / "missing.json", lambda: "kind-test")
        sample, resolution = resolver("node", AT)
        self.assertIsNone(sample)
        self.assertEqual(resolution["reason"], "identity_snapshot_unavailable")
        resolver = snapshot_clock_resolver(self.directory / "missing.json", lambda: None)
        self.assertEqual(resolver("node", AT)[1]["reason"], "identity_context_unavailable")


class NoOmissionPropertyTests(TestCase):
    """Randomized check: the real request is never dropped, and sole means sole."""

    PODS = {
        "p1": {**_ENDPOINT, "pod_name": "engine-1", "pod_uid": "uid-1", "node": "node-1"},
        "p2": {**_ENDPOINT, "pod_name": "engine-2", "pod_uid": "uid-2", "node": "node-2"},
    }

    def event_for(self, pod, node_time, sample):
        return {
            "source": "tetragon",
            "data_origin": "real",
            **_SCOPE,
            "observed_at": node_time.isoformat(),
            "identity": {"state": "confirmed", "pod_uid": pod["pod_uid"], "node": pod["node"], "clock_sample": sample},
            "pod": {"namespace": pod["namespace"], "pod": pod["pod_name"]},
        }

    def test_true_request_is_always_kept_and_exclusivity_is_sound(self):
        rng = random.Random(20261129)
        base = datetime(2026, 11, 29, 3, 0, tzinfo=timezone.utc)
        checked = sole_seen = 0
        for trial in range(400):
            with TemporaryDirectory() as directory:
                store = JsonlStore(Path(directory) / "gateway_records.jsonl")
                truth = []
                # A long-lived old record and a late record let exclusivity be reachable.
                anchor = request("0" * 32, endpoint=self.PODS["p2"], start=iso(base - timedelta(seconds=500)),
                                 end=iso(base - timedelta(seconds=499)))
                rows = list(anchor)
                for index in range(rng.randint(1, 8)):
                    pod_key = rng.choice(("p1", "p2"))
                    start = base + timedelta(milliseconds=rng.randint(0, 20_000))
                    end = start + timedelta(milliseconds=rng.randint(50, 6_000))
                    request_id = f"{index + 1:032x}"
                    started, final = request(request_id, endpoint=self.PODS[pod_key], start=iso(start), end=iso(end))
                    open_request = rng.random() < 0.15
                    truth.append((request_id, pod_key, start, None if open_request else end))
                    rows.append(started)
                    if not open_request:
                        rows.append(final)
                late = request("f" * 32, endpoint=self.PODS["p2"], start=iso(base + timedelta(seconds=60)),
                               end=iso(base + timedelta(seconds=61)))
                rows.extend(late)
                rows.sort(key=lambda row: row["recorded_at"])
                for row in rows:
                    store.append(row)
                request_id, pod_key, start, end = rng.choice(truth)
                horizon = end or start + timedelta(milliseconds=3_000)
                gateway_time = start + (horizon - start) * rng.random()
                offset = rng.randint(-2_000, 2_000)
                node_time = gateway_time - timedelta(milliseconds=offset)
                lower = offset - rng.randint(0, 400)
                upper = offset + rng.randint(0, 400)
                sample = clock(node_time - timedelta(seconds=1), node_time + timedelta(seconds=1), lower, upper,
                               "%x" % (trial % 16), node=self.PODS[pod_key]["node"])
                intervals, counts, window, coverage = _request_intervals(store)
                verdict = _attribution(self.event_for(self.PODS[pod_key], node_time, sample), intervals, counts,
                                       window, coverage)["request"]
                candidates = [row["request_id"] for row in verdict["candidates"]]
                partial = [row["request_id"] for row in verdict.get("possible_partial_requests", [])]
                checked += 1
                self.assertIn(request_id, candidates + partial, f"trial {trial}: true request omitted")
                if verdict.get("exclusivity", {}).get("state") == "sole_in_flight":
                    sole_seen += 1
                    self.assertEqual(candidates, [request_id])
                    earliest = gateway_time + timedelta(milliseconds=lower - offset)
                    latest = gateway_time + timedelta(milliseconds=upper - offset)
                    for other_id, other_pod, other_start, other_end in truth:
                        if other_id == request_id or other_pod != pod_key:
                            continue
                        overlaps = other_start <= latest and (other_end is None or earliest <= other_end)
                        self.assertFalse(overlaps, f"trial {trial}: sole_in_flight while {other_id} overlapped")
        self.assertEqual(checked, 400)
        self.assertGreater(sole_seen, 0, "the randomized cases should reach sole_in_flight sometimes")


if __name__ == "__main__":
    import unittest

    unittest.main()
