"""User fairness at the Gateway door: per-principal concurrency, token budget, fair queue."""

from __future__ import annotations

import json
import threading
import time
import unittest

from serving_runtime.config.config import MVPConfig
from serving_runtime.gateway.app import GatewayApp
from serving_runtime.gateway.auth import Principal, PrincipalRateLimit, _parse_rate_limit, token_digest
from serving_runtime.gateway.fair_queue import (
    ANONYMOUS_FLOW,
    REFUSED_QUEUE_FULL,
    REFUSED_QUEUE_TIMEOUT,
    FairSlotPool,
)
from serving_runtime.gateway.rate_limit import (
    REASON_PRINCIPAL_CONCURRENCY,
    REASON_PRINCIPAL_RATE,
    REASON_PRINCIPAL_TOKENS,
    PrincipalRateLimiter,
)
from serving_runtime.policy.policy import load_policy

from test_mvp_auth import INFERENCE_TOKEN, AuthHttpBase, auth_document, chat

SECOND_TOKEN = "lab-test-second-inference-0001"


def principal(name: str, **limits: int) -> Principal:
    rpm = limits.pop("requests_per_minute", 6000)
    burst = limits.pop("burst", 100)
    return Principal(name, ("inference",), "", rate_limit=PrincipalRateLimit(rpm, burst, **limits))


class RateLimitConfigTests(unittest.TestCase):
    def test_two_key_form_keeps_original_meaning(self) -> None:
        limit = _parse_rate_limit({"requests_per_minute": 60, "burst": 2}, "p")
        self.assertEqual(limit, PrincipalRateLimit(60, 2))
        self.assertIsNone(limit.max_concurrent)
        self.assertIsNone(limit.tokens_per_minute)

    def test_optional_fairness_keys(self) -> None:
        limit = _parse_rate_limit(
            {"requests_per_minute": 60, "burst": 2, "max_concurrent": 1, "tokens_per_minute": 4000}, "p"
        )
        self.assertEqual((limit.max_concurrent, limit.tokens_per_minute, limit.token_burst), (1, 4000, 4000))
        limit = _parse_rate_limit(
            {"requests_per_minute": 60, "burst": 2, "tokens_per_minute": 4000, "token_burst": 8000}, "p"
        )
        self.assertEqual(limit.token_burst, 8000)

    def test_invalid_fairness_keys_are_rejected(self) -> None:
        for rules in (
            {"requests_per_minute": 60, "burst": 2, "max_concurrent": 0},
            {"requests_per_minute": 60, "burst": 2, "max_concurrent": True},
            {"requests_per_minute": 60, "burst": 2, "token_burst": 10},
            {"requests_per_minute": 60, "burst": 2, "tokens_per_minute": 1.5},
            {"requests_per_minute": 60, "burst": 2, "weight": 2},
            {"burst": 2, "max_concurrent": 1},
        ):
            with self.subTest(rules=rules), self.assertRaises(ValueError):
                _parse_rate_limit(rules, "p")


class PrincipalConcurrencyTests(unittest.TestCase):
    def test_one_principal_cannot_take_every_slot(self) -> None:
        limiter = PrincipalRateLimiter(lambda: 0)
        heavy, light = principal("heavy", max_concurrent=1), principal("light", max_concurrent=1)
        slots = {"free": 2}

        def take() -> bool:
            if slots["free"] <= 0:
                return False
            slots["free"] -= 1
            return True

        self.assertTrue(limiter.admit_request(heavy, take).admitted)
        refused = limiter.admit_request(heavy, take)
        self.assertEqual((refused.admitted, refused.reason, refused.retry_after), (False, REASON_PRINCIPAL_CONCURRENCY, 1))
        self.assertEqual(slots["free"], 1, "a principal refusal must not take a Gateway slot")
        self.assertTrue(limiter.admit_request(light, take).admitted)
        limiter.release(heavy)
        slots["free"] += 1
        self.assertTrue(limiter.admit_request(heavy, take).admitted)
        self.assertEqual(limiter.status()["in_flight"], {"heavy": 1, "light": 1})

    def test_slot_refusal_returns_reserved_principal_shares(self) -> None:
        limiter = PrincipalRateLimiter(lambda: 0)
        one = principal("one", requests_per_minute=60, burst=1, max_concurrent=1)
        refused = limiter.admit_request(one, lambda: False)
        self.assertEqual((refused.admitted, refused.reason), (False, None))
        self.assertEqual(limiter.status()["in_flight"], {})
        # The single burst credit and the concurrency share are both still available.
        self.assertTrue(limiter.admit_request(one, lambda: True).admitted)
        self.assertEqual(limiter.admit_request(one, lambda: True).reason, REASON_PRINCIPAL_RATE)

    def test_release_without_cap_is_a_no_op_and_underflow_is_reported(self) -> None:
        limiter = PrincipalRateLimiter(lambda: 0)
        limiter.release(principal("free"))
        limiter.release(None)
        with self.assertRaises(RuntimeError):
            limiter.release(principal("capped", max_concurrent=1))

    def test_concurrent_admission_never_exceeds_the_cap(self) -> None:
        limiter = PrincipalRateLimiter(lambda: 0)
        one = principal("one", max_concurrent=3)
        barrier = threading.Barrier(16)
        results: list[bool] = []
        lock = threading.Lock()

        def run() -> None:
            barrier.wait()
            admitted = limiter.admit_request(one, lambda: True).admitted
            with lock:
                results.append(admitted)

        threads = [threading.Thread(target=run) for _ in range(16)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(results.count(True), 3)


class TokenBudgetTests(unittest.TestCase):
    def test_budget_is_charged_and_refills(self) -> None:
        now = 0
        limiter = PrincipalRateLimiter(lambda: now)
        one = principal("one", tokens_per_minute=600, token_burst=1000)
        self.assertTrue(limiter.admit_request(one, lambda: True).admitted)
        limiter.charge_tokens(one, 1200)  # 200 tokens of debt
        refused = limiter.admit_request(one, lambda: True)
        self.assertEqual(refused.reason, REASON_PRINCIPAL_TOKENS)
        # 201 tokens at 10 tokens per second -> 21 seconds, rounded up.
        self.assertEqual(refused.retry_after, 21)
        now = 21 * 1_000_000_000
        self.assertTrue(limiter.admit_request(one, lambda: True).admitted)

    def test_other_principals_are_unaffected(self) -> None:
        limiter = PrincipalRateLimiter(lambda: 0)
        heavy, light = principal("heavy", tokens_per_minute=100), principal("light", tokens_per_minute=100)
        limiter.charge_tokens(heavy, 500)
        self.assertEqual(limiter.admit_request(heavy, lambda: True).reason, REASON_PRINCIPAL_TOKENS)
        self.assertTrue(limiter.admit_request(light, lambda: True).admitted)

    def test_refund_restores_unused_output_up_to_the_burst(self) -> None:
        limiter = PrincipalRateLimiter(lambda: 0)
        one = principal("one", tokens_per_minute=100, token_burst=100)
        limiter.charge_tokens(one, 150)
        self.assertEqual(limiter.admit_request(one, lambda: True).reason, REASON_PRINCIPAL_TOKENS)
        limiter.refund_tokens(one, 60)
        self.assertTrue(limiter.admit_request(one, lambda: True).admitted)
        limiter.refund_tokens(one, 10**6)  # capped at the burst
        limiter.charge_tokens(one, 100)
        self.assertEqual(limiter.admit_request(one, lambda: True).reason, REASON_PRINCIPAL_TOKENS)

    def test_unconfigured_budget_ignores_charges(self) -> None:
        limiter = PrincipalRateLimiter(lambda: 0)
        one = principal("one")
        limiter.charge_tokens(one, 10**9)
        limiter.charge_tokens(None, 10**9)
        self.assertTrue(limiter.admit_request(one, lambda: True).admitted)

    def test_legacy_admit_tuple_reports_new_refusals_with_retry(self) -> None:
        limiter = PrincipalRateLimiter(lambda: 0)
        capped = principal("capped", max_concurrent=1)
        self.assertEqual(limiter.admit(capped, lambda: True), (True, None))
        self.assertEqual(limiter.admit(capped, lambda: True), (False, 1))


class FairSlotPoolTests(unittest.TestCase):
    def wait_for(self, predicate, timeout: float = 2.0) -> None:
        deadline = time.monotonic() + timeout
        while not predicate():
            self.assertLess(time.monotonic(), deadline)
            time.sleep(0.005)

    def test_without_waiting_it_matches_the_original_limiter(self) -> None:
        pool = FairSlotPool(1)
        self.assertFalse(pool.waits)
        self.assertTrue(pool.try_acquire())
        self.assertFalse(pool.try_acquire())
        self.assertIs(pool.acquire_fair("a"), False)
        pool.release()
        self.assertEqual(pool.status(), {"in_flight": 0, "limit": 1})
        with self.assertRaises(RuntimeError):
            pool.release()

    def test_free_slot_goes_to_the_least_served_waiting_principal(self) -> None:
        pool = FairSlotPool(1, wait_s=3.0)
        self.assertIs(pool.acquire_fair("heavy"), True)
        pool.charge("heavy", 5000)
        granted: list[str] = []
        lock = threading.Lock()

        def wait(flow: str, label: str) -> None:
            if pool.acquire_fair(flow) is True:
                with lock:
                    granted.append(label)

        threads = []
        for flow, label in (("heavy", "heavy-1"), ("heavy", "heavy-2"), ("light", "light-1")):
            thread = threading.Thread(target=wait, args=(flow, label))
            thread.start()
            threads.append(thread)
            self.wait_for(lambda n=len(threads): pool.fair_status()["waiting"] == n)
        # The idle light flow is lifted to the heavy flow's counter (no banked credit).
        self.assertEqual(pool.fair_status()["counters"]["light"], 5000)
        pool.release()  # tie: the earlier waiting flow (heavy) goes first
        self.wait_for(lambda: granted == ["heavy-1"])
        pool.charge("heavy", 5000)  # heavy-1 starts and is charged
        pool.release()  # heavy-2 queued before light-1, but light has received less service
        self.wait_for(lambda: granted == ["heavy-1", "light-1"])
        pool.release()
        self.wait_for(lambda: granted == ["heavy-1", "light-1", "heavy-2"])
        for thread in threads:
            thread.join()
        pool.release()
        self.assertEqual(pool.fair_status()["granted_after_wait"], 3)

    def test_idle_flow_is_lifted_and_cannot_bank_credit(self) -> None:
        pool = FairSlotPool(1, wait_s=2.0)
        self.assertIs(pool.acquire_fair("busy"), True)
        pool.charge("busy", 100)
        waiter = threading.Thread(target=pool.acquire_fair, args=("busy",))
        waiter.start()
        self.wait_for(lambda: pool.fair_status()["waiting"] == 1)
        newcomer = threading.Thread(target=pool.acquire_fair, args=("newcomer",))
        newcomer.start()
        self.wait_for(lambda: pool.fair_status()["waiting"] == 2)
        self.assertEqual(pool.fair_status()["counters"]["newcomer"], 100)
        pool.release()
        pool.release()
        waiter.join()
        newcomer.join()

    def test_timeout_and_full_queue_refusals(self) -> None:
        pool = FairSlotPool(1, wait_s=0.05, max_waiting=1)
        self.assertIs(pool.acquire_fair(None), True)
        result: list[object] = []
        waiter = threading.Thread(target=lambda: result.append(pool.acquire_fair("a")))
        waiter.start()
        self.wait_for(lambda: pool.fair_status()["waiting"] == 1)
        self.assertEqual(pool.acquire_fair("b"), REFUSED_QUEUE_FULL)
        waiter.join()
        self.assertEqual(result, [REFUSED_QUEUE_TIMEOUT])
        self.assertEqual(pool.fair_status()["waiting"], 0)
        pool.release()
        self.assertEqual(pool.status()["in_flight"], 0)
        pool.charge(None, 3)
        self.assertEqual(pool.fair_status()["counters"][ANONYMOUS_FLOW], 3)

    def test_newcomer_cannot_jump_ahead_of_waiters(self) -> None:
        pool = FairSlotPool(1, wait_s=1.0)
        self.assertIs(pool.acquire_fair("a"), True)
        waiter = threading.Thread(target=pool.acquire_fair, args=("b",))
        waiter.start()
        self.wait_for(lambda: pool.fair_status()["waiting"] == 1)
        self.assertFalse(pool.try_acquire())
        pool.release()
        waiter.join()
        self.assertEqual(pool.status()["in_flight"], 1)
        pool.release()

    def test_refund_never_drops_a_counter_below_zero(self) -> None:
        pool = FairSlotPool(1, wait_s=1.0)
        pool.charge("a", 10)
        pool.refund("a", 4)
        self.assertEqual(pool.fair_status()["counters"]["a"], 6)
        pool.refund("a", 100)
        self.assertEqual(pool.fair_status()["counters"]["a"], 0)
        pool.refund("unknown", 5)
        self.assertNotIn("unknown", pool.fair_status()["counters"])

    def test_consecutive_slot_handoff_applies_reserved_cost_and_settles(self) -> None:
        pool = FairSlotPool(2, wait_s=1.0)
        self.assertTrue(pool.try_acquire())
        self.assertTrue(pool.try_acquire())
        pool.charge("b", 50)
        granted: list[str] = []
        lock = threading.Lock()

        def wait_flow(name: str, est: int) -> None:
            res = pool.acquire_fair(name, estimated_cost=est)
            if res is True:
                with lock:
                    granted.append(name)

        t_a1 = threading.Thread(target=wait_flow, args=("a", 100))
        t_a2 = threading.Thread(target=wait_flow, args=("a", 100))
        t_b1 = threading.Thread(target=wait_flow, args=("b", 10))
        t_a1.start()
        self.wait_for(lambda: pool.fair_status()["waiting"] == 1)
        t_a2.start()
        self.wait_for(lambda: pool.fair_status()["waiting"] == 2)
        t_b1.start()
        self.wait_for(lambda: pool.fair_status()["waiting"] == 3)

        # Two slots free consecutively before any waiter thread calls charge():
        # 1st goes to a (0 -> reserved 100), 2nd must go to b (50 < 100).
        pool.release()
        pool.release()
        t_a1.join(timeout=2)
        t_b1.join(timeout=2)
        self.assertEqual(set(granted), {"a", "b"})
        self.assertEqual(pool.fair_status()["counters"]["a"], 100)
        self.assertEqual(pool.fair_status()["counters"]["b"], 60)

        # Settle actual costs (refund over-reservation, charge under-reservation).
        pool.settle("a", 100, 60)
        pool.settle("b", 10, 25)
        self.assertEqual(pool.fair_status()["counters"]["a"], 60)
        self.assertEqual(pool.fair_status()["counters"]["b"], 75)

        pool.release()
        t_a2.join(timeout=2)
        pool.release()
        pool.release()

    def test_invalid_settings(self) -> None:
        for kwargs in ({"wait_s": -1}, {"wait_s": float("inf")}, {"max_waiting": -1}):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                FairSlotPool(1, **kwargs)
        with self.assertRaises(ValueError):
            FairSlotPool(0)
        for value in (-0.1, 61.0, float("nan"), True):
            with self.subTest(value=value), self.assertRaises(ValueError):
                MVPConfig(fair_queue_wait_s=value)


def two_principal_auth(rate_limit_a: dict | None, rate_limit_b: dict | None = None) -> dict:
    document = auth_document()
    if rate_limit_a is not None:
        document["principals"][0]["rate_limit"] = rate_limit_a
    document["principals"].append(
        {
            "principal_id": "client-b",
            "roles": ["inference"],
            "token_sha256": token_digest(SECOND_TOKEN),
            "allowed_models": ["test-model"],
            **({"rate_limit": rate_limit_b} if rate_limit_b is not None else {}),
        }
    )
    return document


class FairnessGatewayHttpTests(AuthHttpBase):
    def start_fair(self, auth_path, *, max_concurrent_requests: int = 2, fair_queue_wait_s: float = 0.0):
        config = MVPConfig(
            gateway_port=0,
            engine_port=0,
            policy_path=str(self.policy_path),
            data_dir=str(self.data_dir),
            auth_config_path=str(auth_path),
            max_concurrent_requests=max_concurrent_requests,
            fair_queue_wait_s=fair_queue_wait_s,
        )
        try:
            gateway = GatewayApp(config, load_policy(self.policy_path), self.engine.address).start()
        except PermissionError as error:
            self.skipTest(f"local sockets are unavailable: {error}")
        self.addCleanup(gateway.stop)
        self.gateway = gateway
        return gateway

    def open_stalled_stream(self, token: str):
        from urllib.request import Request, urlopen

        body = dict(json.loads(chat()), stream=True)
        request = Request(
            self.url("/v1/chat/completions"),
            data=json.dumps(body).encode(),
            headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
        )
        response = urlopen(request, timeout=4)
        self.assertEqual(response.status, 200)
        self.assertTrue(response.readline().startswith(b"data: {"))
        return response

    def wait_idle(self) -> None:
        deadline = time.monotonic() + 3
        while self.gateway._concurrency.status()["in_flight"]:
            self.assertLess(time.monotonic(), deadline)
            time.sleep(0.01)

    def test_principal_cap_leaves_a_slot_for_another_principal(self) -> None:
        cap = {"requests_per_minute": 600, "burst": 10, "max_concurrent": 1}
        self.start_fair(self.write_json("auth.json", two_principal_auth(cap, cap)))
        self.engine.stall_after_events = 1
        active = self.open_stalled_stream(INFERENCE_TOKEN)
        try:
            status, headers, body = self.post(chat(), INFERENCE_TOKEN)
            self.assertEqual((status, json.loads(body)["error"]["code"]), (429, "CONCURRENCY_LIMIT"))
            record = self.final_record(headers["X-Request-ID"])
            self.assertEqual(record["decision"]["rule_id"], REASON_PRINCIPAL_CONCURRENCY)
            self.assertEqual(record["auth"]["principal_id"], "client-a")
            self.assertFalse(record["delivery"]["attempted"])
            self.engine.stall_after_events = None
            status, headers, _ = self.post(chat(), SECOND_TOKEN)
            self.assertEqual(status, 200, "client-b keeps a slot while client-a is at its cap")
        finally:
            self.engine.release_stalled_streams()
            active.read()
            active.close()
        self.wait_idle()
        self.assertEqual(self.gateway._request_flow._principal_rates.status()["in_flight"], {})

    def test_token_budget_refuses_after_heavy_use_without_engine_delivery(self) -> None:
        budget = {"requests_per_minute": 600, "burst": 10, "tokens_per_minute": 20}
        self.start_fair(self.write_json("auth.json", two_principal_auth(budget)))
        # input tokens (~7) + max_tokens (8) = ~15 are charged per chat; budget 20 allows two requests and then refuses.
        self.assertEqual(self.post(chat(), INFERENCE_TOKEN)[0], 200)
        self.wait_idle()
        self.assertEqual(self.post(chat(), INFERENCE_TOKEN)[0], 200)
        self.wait_idle()
        before = self.receipts()
        status, headers, body = self.post(chat(), INFERENCE_TOKEN)
        self.assertEqual((status, json.loads(body)["error"]["code"]), (429, "RATE_LIMIT"))
        self.assertGreaterEqual(int(headers["Retry-After"]), 1)
        record = self.final_record(headers["X-Request-ID"])
        self.assertEqual(record["decision"]["rule_id"], REASON_PRINCIPAL_TOKENS)
        self.assertEqual(self.receipts(), before)
        self.assertEqual(self.post(chat(), SECOND_TOKEN)[0], 200)

    def test_reported_completion_tokens_refund_the_output_reservation(self) -> None:
        budget = {"requests_per_minute": 600, "burst": 10, "tokens_per_minute": 20}
        self.start_fair(self.write_json("auth.json", two_principal_auth(budget)))
        completion = json.dumps({"model": "test-model", "prompt": "hello", "max_tokens": 8}).encode()
        # Each completion reserves input + 8 and the mock engine reports 2 generated,
        # so 6 come back: three requests fit where buffered chat (no usage) fit two.
        for _ in range(3):
            self.assertEqual(self.post(completion, INFERENCE_TOKEN, path="/v1/completions")[0], 200)
            self.wait_idle()

    def test_fair_queue_waits_instead_of_refusing(self) -> None:
        self.start_fair(
            self.write_json("auth.json", two_principal_auth(None)),
            max_concurrent_requests=1,
            fair_queue_wait_s=3.0,
        )
        self.engine.stall_after_events = 1
        active = self.open_stalled_stream(INFERENCE_TOKEN)
        outcome: list[int] = []
        waiter = threading.Thread(target=lambda: outcome.append(self.post(chat(), SECOND_TOKEN)[0]))
        self.engine.stall_after_events = None
        waiter.start()
        deadline = time.monotonic() + 2
        while self.gateway._concurrency.fair_status()["waiting"] != 1:
            self.assertLess(time.monotonic(), deadline)
            time.sleep(0.01)
        self.engine.release_stalled_streams()
        active.read()
        active.close()
        waiter.join(timeout=4)
        self.assertEqual(outcome, [200])
        self.assertEqual(self.gateway._concurrency.fair_status()["granted_after_wait"], 1)

    def test_fair_queue_timeout_is_a_recorded_concurrency_refusal(self) -> None:
        self.start_fair(
            self.write_json("auth.json", two_principal_auth(None)),
            max_concurrent_requests=1,
            fair_queue_wait_s=0.2,
        )
        self.engine.stall_after_events = 1
        active = self.open_stalled_stream(INFERENCE_TOKEN)
        try:
            status, headers, body = self.post(chat(), SECOND_TOKEN)
            self.assertEqual((status, json.loads(body)["error"]["code"]), (429, "CONCURRENCY_LIMIT"))
            record = self.final_record(headers["X-Request-ID"])
            self.assertEqual(record["decision"]["rule_id"], REFUSED_QUEUE_TIMEOUT)
            self.assertFalse(record["delivery"]["attempted"])
        finally:
            self.engine.release_stalled_streams()
            active.read()
            active.close()

    def test_fair_queue_rechecks_policy_on_wakeup_and_releases_slot(self) -> None:
        from serving_runtime.policy.policy_state import RevocationState

        self.start_fair(
            self.write_json("auth.json", two_principal_auth(None)),
            max_concurrent_requests=1,
            fair_queue_wait_s=2.0,
        )
        policy = self.gateway.policy_state.policy
        self.engine.stall_after_events = 1
        active = self.open_stalled_stream(INFERENCE_TOKEN)
        result: list[tuple[int, dict, str]] = []
        waiter = threading.Thread(target=lambda: result.append(self.post(chat(), SECOND_TOKEN)))
        self.engine.stall_after_events = None
        waiter.start()
        deadline = time.monotonic() + 2
        while self.gateway._concurrency.fair_status()["waiting"] != 1:
            self.assertLess(time.monotonic(), deadline)
            time.sleep(0.01)
        # Revoke the active policy while the request is waiting in the fair queue.
        revoked = RevocationState(
            state="ok",
            path=None,
            loaded_at="2026-11-30T00:00:00+00:00",
            entries=(
                {
                    "policy_id": policy.policy_id,
                    "policy_version": policy.policy_version,
                    "sha256": self.gateway.policy_state.sha256,
                    "revoked_at": "2026-11-30T00:00:00+00:00",
                    "reason": "revoked while queued",
                },
            ),
        )
        self.gateway._request_flow._revocation_state = lambda: revoked
        self.engine.release_stalled_streams()
        active.read()
        active.close()
        waiter.join(timeout=4)
        self.assertEqual(len(result), 1)
        status, headers, body = result[0]
        self.assertEqual((status, json.loads(body)["error"]["code"]), (503, "POLICY_REVOKED"))
        self.assertFalse(self.final_record(headers["X-Request-ID"])["delivery"]["attempted"])
        # Response delivery can precede the request worker's refund and slot release.
        self.wait_idle()
        self.assertEqual(self.gateway._concurrency.fair_status()["counters"].get("client-b", 0), 0)
        self.assertEqual(self.gateway._concurrency.status()["in_flight"], 0)

    def test_store_unavailable_refunds_reservation_once_without_double_refund(self) -> None:
        policy_doc = json.loads(self.policy_path.read_text(encoding="utf-8"))
        policy_doc["schema_version"] = "runtime-mvp/1.1"
        policy_doc["max_context_tokens"] = 100
        self.policy_path.write_text(json.dumps(policy_doc), encoding="utf-8")
        self.start_fair(
            self.write_json("auth.json", two_principal_auth(None)),
            max_concurrent_requests=1,
            fair_queue_wait_s=1.0,
        )
        # Seed prior counter so a double-refund or unrefunded settle delta is visible.
        self.gateway._concurrency.charge("client-a", 100)
        self.gateway._request_flow._engine_client.count_input_tokens = lambda *_a, **_kw: 12
        self.gateway._records.append = lambda _record: False
        status, _headers, body = self.post(chat(), INFERENCE_TOKEN)
        self.assertEqual((status, json.loads(body)["error"]["code"]), (503, "STORE_UNAVAILABLE"))
        self.wait_idle()
        self.assertEqual(self.gateway._concurrency.fair_status()["counters"]["client-a"], 100)

    def test_input_metering_failure_rejects_with_zero_charge_and_releases_slot(self) -> None:
        from serving_runtime.gateway.engine_client import RequestDeadlineExceeded

        self.start_fair(
            self.write_json("auth.json", two_principal_auth(None)),
            max_concurrent_requests=1,
            fair_queue_wait_s=1.0,
        )
        self.gateway._concurrency.charge("client-a", 100)

        # 1) Tokenize failure without max_context_tokens must fail closed (503), charge 0, release slot.
        self.gateway._request_flow._engine_client.count_input_tokens = lambda *_a, **_kw: (_ for _ in ()).throw(
            RuntimeError("tokenize unavailable")
        )
        status, headers, body = self.post(chat(), INFERENCE_TOKEN)
        self.assertEqual((status, json.loads(body)["error"]["code"]), (503, "CONTEXT_CHECK_UNAVAILABLE"))
        self.assertFalse(self.final_record(headers["X-Request-ID"])["delivery"]["attempted"])
        self.wait_idle()
        self.assertEqual(self.gateway._concurrency.fair_status()["counters"]["client-a"], 100)
        self.assertEqual(self.gateway._concurrency.status()["in_flight"], 0)

        # 2) Deadline exceeded during metering must fail closed (504 ENGINE_DEADLINE), charge 0, release slot.
        self.gateway._request_flow._engine_client.count_input_tokens = lambda *_a, **_kw: (_ for _ in ()).throw(
            RequestDeadlineExceeded("deadline")
        )
        status2, headers2, body2 = self.post(chat(), INFERENCE_TOKEN)
        self.assertEqual((status2, json.loads(body2)["error"]["code"]), (504, "ENGINE_DEADLINE"))
        self.assertFalse(self.final_record(headers2["X-Request-ID"])["delivery"]["attempted"])
        self.wait_idle()
        self.assertEqual(self.gateway._concurrency.fair_status()["counters"]["client-a"], 100)
        self.assertEqual(self.gateway._concurrency.status()["in_flight"], 0)


if __name__ == "__main__":
    unittest.main()
