from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from serving_runtime.observation.query import QueryService
from serving_runtime.observation.store import JsonlStore


_REQUEST_ID = "a" * 32


def receipt(*, origin="MEASURED", native=True, gpu=True, sealed=True, checkpoint=False, historical=False):
    return {
        "capture_state": "closed" if sealed else "active",
        "session_sealed": sealed,
        "historical_receipt": historical,
        "projection_sha256": "1" * 64,
        "projection": {
            "source_data_origin": origin,
            "gateway_terminated": True,
            "runtime_native_binding": {"state": "bound"},
            "native_termination_verified": native,
            "worker_gpu_release_verified": gpu,
            "native_projection": {"anchor": {"physical_process_binding_verified": True}},
            "closure_basis": "live_checkpoint" if checkpoint else None,
            "checkpoint_coverage_verified": checkpoint,
        },
    }


class TerminationObservationTests(TestCase):
    def query(self, engine, outcome, *, native=None, started_only=False):
        with TemporaryDirectory() as directory:
            gateway = JsonlStore(Path(directory) / "gateway.jsonl")
            engine_store = JsonlStore(Path(directory) / "engine.jsonl")
            common = {
                "request_id": _REQUEST_ID,
                "observation_session_id": "session",
                "backend_kind": engine,
                "backend_cancel": "not_observed",
                "decision": {"result": "ALLOWED"},
            }
            gateway.append({**common, "phase": "started"})
            if not started_only:
                gateway.append(
                    {
                        **common,
                        "phase": "final",
                        "final_outcome": outcome,
                        "delivery": {"attempted": True},
                    }
                )
            service = QueryService(
                gateway,
                engine_store,
                lambda: {},
                native_receipt_lookup=lambda *_: native,
            )
            return service.detail(_REQUEST_ID, lambda _: {"status": "unknown"}, "session")

    def test_disconnect_and_engine_termination_are_independent_for_each_engine(self):
        for engine in ("vllm", "sglang"):
            with self.subTest(engine=engine):
                detail = self.query(engine, "client_disconnected")
                self.assertEqual(detail["termination_observation"]["client_disconnect"], "observed")
                self.assertEqual(detail["termination_observation"]["engine_termination"], "unconfirmed")
                self.assertEqual(detail["final_state"]["backend_cancel"], "not_observed")

                detail = self.query(engine, "client_disconnected", native=receipt(gpu=False))
                observation = detail["termination_observation"]
                self.assertEqual(observation["engine_termination"], "verified")
                self.assertEqual(observation["worker_gpu_release"], "unconfirmed")
                self.assertEqual(observation["evidence_kind"], "source_qualified_native_history")
                self.assertEqual(observation["projection_sha256"], "1" * 64)

    def test_checkpoint_can_verify_gpu_release_without_gateway_client_disconnect(self):
        detail = self.query("vllm", "deadline_exceeded", native=receipt(sealed=False, checkpoint=True))
        observation = detail["termination_observation"]
        self.assertEqual(observation["client_disconnect"], "not_observed")
        self.assertEqual(observation["engine_termination"], "verified")
        self.assertEqual(observation["worker_gpu_release"], "verified")
        self.assertEqual(observation["evidence_kind"], "source_qualified_native_checkpoint")

    def test_simulated_incomplete_or_unsealed_receipt_cannot_establish_engine_termination(self):
        for unqualified in (
            receipt(origin="EXAMPLE"),
            receipt(native=False),
            receipt(sealed=False),
        ):
            with self.subTest(projection=unqualified["projection"]):
                outcome = self.query("sglang", "client_disconnected", native=unqualified)["termination_observation"]
                self.assertEqual(outcome["engine_termination"], "unconfirmed")
                self.assertEqual(outcome["worker_gpu_release"], "unconfirmed")
                self.assertIsNone(outcome["projection_sha256"])

    def test_legacy_buffered_disconnect_is_gateway_evidence_only(self):
        outcome = self.query("sglang", "CLIENT_DISCONNECTED")["termination_observation"]
        self.assertEqual(outcome["client_disconnect"], "observed")
        self.assertEqual(outcome["engine_termination"], "unconfirmed")

    def test_unfinished_gateway_record_has_unknown_disconnect(self):
        outcome = self.query("vllm", None, started_only=True)["termination_observation"]
        self.assertEqual(outcome["client_disconnect"], "unknown")
        self.assertEqual(outcome["engine_termination"], "unconfirmed")
