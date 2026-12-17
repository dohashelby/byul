"""Local-only checks for aggregate admission and shared auth publications."""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import json
import multiprocessing
import os
from pathlib import Path
import sqlite3
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from serving_runtime.config.config import MVPConfig
from serving_runtime.gateway.app import GatewayApp
from serving_runtime.gateway.auth import Principal, PrincipalRateLimit, _parse
from serving_runtime.gateway.rate_limit import PrincipalRateLimiter
from serving_runtime.policy.policy import load_policy
from test_fairness_admission import SECOND_TOKEN, two_principal_auth
from test_mvp_auth import AuthHttpBase, INFERENCE_TOKEN, chat


def member(name, **limits):
    return Principal(name, ("inference",), "", group_id="team", shared_rate_limit=PrincipalRateLimit(**limits))


def group_auth(**limits):
    doc = two_principal_auth(None)
    for row in (doc["principals"][0], doc["principals"][-1]):
        row.update(group_id="team", shared_rate_limit=limits)
    return doc


def test_conflicting_member_limits_and_unbound_shared_limit_are_rejected():
    doc = group_auth(requests_per_minute=60, burst=3)
    doc["principals"][0]["shared_rate_limit"] = {"requests_per_minute": 60, "burst": 4}
    with pytest.raises(ValueError, match="agree"):
        _parse(doc)
    del doc["principals"][0]["group_id"]
    with pytest.raises(ValueError, match="requires group_id"):
        _parse(doc)


@pytest.mark.parametrize("shared", [False, True])
def test_reservations_and_refunds_are_atomic_across_group_and_user(shared, monkeypatch, tmp_path):
    if shared:
        monkeypatch.setenv("BYUL_SHARED_BUDGET_DIR", str(tmp_path))
    else:
        monkeypatch.delenv("BYUL_SHARED_BUDGET_DIR", raising=False)
    now = 0
    limiter = PrincipalRateLimiter(lambda: now)
    a = member("a", requests_per_minute=60, burst=2, max_concurrent=1, tokens_per_minute=60, token_burst=10)
    b = replace(a, principal_id="b")
    assert not limiter.admit_request(a, lambda: False).admitted
    assert limiter.admit_request(a, lambda: True).admitted
    assert limiter.admit_request(b, lambda: True).reason == "group_max_concurrent"
    assert limiter.charge_tokens(a, 8) is None
    limiter.refund_tokens(a, 2)
    limiter.release(a)
    assert limiter.admit_request(b, lambda: True).admitted
    assert limiter.charge_tokens(b, 5).reason == "group_token_budget"
    assert limiter.charge_tokens(b, 4) is None
    limiter.release(b)
    assert limiter.admit_request(a, lambda: True).reason == "group_rate_limit"
    now = 1_000_000_000
    assert limiter.admit_request(a, lambda: True).admitted
    limiter.release(a)


def test_shared_personal_refusal_does_not_spend_group_credit(tmp_path, monkeypatch):
    monkeypatch.setenv("BYUL_SHARED_BUDGET_DIR", str(tmp_path))
    a = replace(member("a", requests_per_minute=1, burst=2), rate_limit=PrincipalRateLimit(1, 1))
    first, second = PrincipalRateLimiter(), PrincipalRateLimiter()
    assert first.admit_request(a, lambda: True).admitted
    first.release(a)
    assert second.admit_request(a, lambda: True).reason == "principal_rate_limit"
    b = replace(a, principal_id="b")
    assert second.admit_request(b, lambda: True).admitted
    second.release(b)


def test_locked_or_replaced_database_and_unsafe_path_never_grant_slots(tmp_path, monkeypatch):
    monkeypatch.setenv("BYUL_SHARED_BUDGET_DIR", str(tmp_path))
    tmp_path.chmod(0o755)
    with pytest.raises(ValueError):
        PrincipalRateLimiter()
    tmp_path.chmod(0o700)
    limiter = PrincipalRateLimiter()
    a = member("a", requests_per_minute=1, burst=5)
    database = tmp_path / "admission.sqlite3"
    with sqlite3.connect(database) as blocker:
        blocker.execute("BEGIN IMMEDIATE")
        assert limiter.admit_request(a, lambda: pytest.fail("slot taken")).reason == "budget_unavailable"
    blocker.close()
    assert limiter.admit_request(a, lambda: True).admitted
    limiter.release(a)
    database.rename(tmp_path / "old")
    database.touch(mode=0o600)
    assert limiter.admit_request(a, lambda: pytest.fail("slot taken")).reason == "budget_unavailable"


def hold_slot(pipe, member):
    limiter = PrincipalRateLimiter()
    pipe.send(limiter.admit_request(member, lambda: True).admitted)
    pipe.poll(10)
    # Simulate an unclean worker exit without returning the reservation.


def test_dead_worker_slot_is_reclaimed_but_its_request_remains_charged(tmp_path, monkeypatch):
    monkeypatch.setenv("BYUL_SHARED_BUDGET_DIR", str(tmp_path))
    a = member("a", requests_per_minute=1, burst=2, max_concurrent=1)
    b = replace(a, principal_id="b")
    ctx = multiprocessing.get_context("spawn")
    parent, child = ctx.Pipe()
    worker = ctx.Process(target=hold_slot, args=(child, a))
    worker.start()
    child.close()
    try:
        assert parent.poll(5) and parent.recv()
        limiter = PrincipalRateLimiter()
        assert limiter.admit_request(b, lambda: True).reason == "group_max_concurrent"
    finally:
        parent.close()
        worker.join(5)
    assert worker.exitcode == 0
    assert limiter.admit_request(b, lambda: True).admitted
    limiter.release(b)
    assert limiter.admit_request(a, lambda: True).reason == "group_rate_limit"


def test_failed_slot_release_is_drained_before_next_admission(tmp_path, monkeypatch):
    monkeypatch.setenv("BYUL_SHARED_BUDGET_DIR", str(tmp_path))
    a = member("a", requests_per_minute=1, burst=3, max_concurrent=1)
    limiter = PrincipalRateLimiter()
    assert limiter.admit_request(a, lambda: True).admitted
    with sqlite3.connect(tmp_path / "admission.sqlite3") as blocker:
        blocker.execute("BEGIN IMMEDIATE")
        limiter.release(a)
    blocker.close()
    assert limiter.admit_request(a, lambda: True).admitted
    limiter.release(a)


def run_gateway(pipe, auth, policy, data, engine):
    config = MVPConfig(gateway_port=0, engine_port=0, auth_config_path=str(auth),
                       policy_path=str(policy), data_dir=str(data))
    gateway = GatewayApp(config, load_policy(policy), engine).start()
    try:
        pipe.send(gateway.address)
        pipe.poll(30)
    finally:
        gateway.stop()


class SharedGatewayTests(AuthHttpBase):
    def child(self, auth, index):
        ctx = multiprocessing.get_context("spawn")
        parent, child = ctx.Pipe()
        process = ctx.Process(target=run_gateway, args=(
            child, auth, self.policy_path, self.data_dir.parent / f"gateway-{index}", self.engine.address,
        ))
        process.start()
        child.close()

        def stop():
            parent.close()
            process.join(5)
            if process.is_alive():
                process.terminate()
                process.join(2)

        self.addCleanup(stop)
        self.assertTrue(parent.poll(10))
        return SimpleNamespace(address=parent.recv())

    def test_two_running_gateways_share_burst_and_reload_same_auth_file(self):
        root = Path(self.temporary.name)
        doc = group_auth(requests_per_minute=1, burst=1)
        auth = self.write_json("auth.json", doc)
        with patch.dict(os.environ, {"BYUL_SHARED_BUDGET_DIR": str(root)}):
            first, second = self.child(auth, 1), self.child(auth, 2)
        def post(endpoint, token):
            client = AuthHttpBase()
            client.gateway = endpoint
            return client.post(chat(), token)[0]

        with ThreadPoolExecutor(2) as pool:
            results = [pool.submit(post, first, INFERENCE_TOKEN), pool.submit(post, second, SECOND_TOKEN)]
            self.assertEqual(sorted(result.result() for result in results), [200, 429])
        self.assertEqual(self.receipts(), 1)
        for row in doc["principals"]:
            row["disabled"] = True
        doc["auth_ref"] = "revoked"
        self.write_json("next.json", doc).replace(auth)
        for endpoint, token in ((first, INFERENCE_TOKEN), (second, SECOND_TOKEN)):
            self.assertEqual(post(endpoint, token), 401)
        self.assertEqual(self.receipts(), 1)

    def test_group_token_limit_is_checked_before_generation(self):
        path = self.write_json("auth.json", group_auth(requests_per_minute=600, burst=10, tokens_per_minute=20))
        self.start(path)
        self.assertEqual(self.post(chat(), INFERENCE_TOKEN)[0], 200)
        code, headers, _ = self.post(chat(), SECOND_TOKEN)
        self.assertEqual(code, 429)
        record = self.final_record(headers["X-Request-ID"])
        self.assertEqual(record["decision"]["rule_id"], "group_token_budget")
        self.assertFalse(record["delivery"]["attempted"])
        self.assertEqual(self.receipts(), 1)


@pytest.mark.parametrize("tokens", [False, True])
def test_retry_after_tracks_conservative_refill_across_rate_increase(tokens):
    from serving_runtime.gateway.shared_budget import BudgetStore

    now = 0
    store = BudgetStore(None, lambda: now)
    slow = member("a", requests_per_minute=60 if tokens else 1, burst=2 if tokens else 1,
                  tokens_per_minute=1, token_burst=1)
    fast = member("b", requests_per_minute=60, burst=6, tokens_per_minute=60, token_burst=6)
    assert store.change(slow, "reserve") is None
    if tokens:
        assert store.change(slow, "tokens", 1) is None
    assert store.change(slow, "release") is None
    reason = "group_token_budget" if tokens else "group_rate_limit"
    now = 1_500_000_000
    assert store.change(fast, "reserve") == (reason, 59)
    if tokens:
        assert store.change(fast, "tokens", 1) == (reason, 59)
    now = 59_999_999_999
    assert store.change(fast, "reserve") == (reason, 1)
    now += 1
    assert store.change(fast, "reserve") is None
    assert store.change(fast, "release") is None
