import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from serving_runtime.enforcement.events import ObservationQuery
from serving_runtime.observation.incident_summary import observations_summary


class ObservationScopeTests(unittest.TestCase):
    def test_hubble_filter_precedes_response_limit(self):
        with TemporaryDirectory() as temp:
            query = ObservationQuery(Path(temp) / "events.jsonl")
            rows = [("DROPPED", "policy_denied"), ("dropped", "OTHER")] + [("allowed", "POLICY_DENIED")] * 70
            for i, (verdict, reason) in enumerate(rows):
                query.store.append({"source": "hubble", "event_key": f"{i:064x}", "verdict": verdict,
                                    "observed_at": f"2026-12-14T23:00:00.{i:03d}Z", "reason": reason})
            params = {"source": "hubble", "from": "2026-12-15T08:00:00+09:00"}
            result = query.query({**params, "flow": "policy_denied"})
            self.assertEqual(result["counts"]["total"], 1)
            self.assertEqual(observations_summary(result)["observations"][0]["reason_code"], "POLICY_DENIED")
            self.assertEqual(query.query({**params, "flow": "dropped"})["counts"]["total"], 2)
            self.assertEqual(query.query({**params, "flow": "forwarded"})["counts"]["total"], 70)
            self.assertEqual(query.query({**params, "to": params["from"]})["counts"]["total"], 1)

    def test_invalid_scope_and_missing_time(self):
        with TemporaryDirectory() as temp:
            query = ObservationQuery(Path(temp) / "events.jsonl")
            for spec in ({"from": "x"}, {"to": "2026-12-15"}, {"flow": "dropped"}, {"event_id": "feed:x"}):
                with self.assertRaises(ValueError):
                    query.query(spec)
            query.store.append({"source": "tetragon"})
            payload = query.query({"source": "tetragon", "from": "2026-12-15T00:00:00Z"})
            self.assertTrue(payload["window"]["truncated"])
            self.assertEqual(payload["observations"], [])
