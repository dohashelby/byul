"""The Gateway receipt can follow Pod readiness without weakening its validation."""

import pytest
from types import SimpleNamespace

from guard.runtime.kubernetes_http import KubernetesBindingError
from guard_sglang.req08_gateway_deployment import Req08GatewayControl, Req08GatewayPostcheckFailed


def _control(call, verify):
    gateway = object.__new__(Req08GatewayControl)
    gateway.routes = SimpleNamespace(
        binding={"gateway": {"namespace": "serving-lab", "pod": "selected", "container": "gateway"}},
        base=SimpleNamespace(_call=call), _verify=verify,
    )
    gateway.prepared = {"session": "a" * 32, "start_sha256": "b" * 64}
    gateway.source = "print('owned')"
    return gateway


def test_exec_failure_and_later_binding_failure_remain_distinct():
    first = KubernetesBindingError()
    later = ValueError("selected Pod restart count changed")
    calls = []

    def fail(*args, **kwargs):
        calls.append("exec")
        raise first

    def verify(**kwargs):
        calls.append("verify")
        if calls.count("verify") == 2:
            raise later

    gateway = _control(fail, verify)
    with pytest.raises(Req08GatewayPostcheckFailed) as caught:
        gateway._await_installed(budget_s=45, clock=lambda: 0.0,
                                 pause=lambda _: pytest.fail("identity change must not be retried"))
    assert caught.value.original_error is first
    assert caught.value.postcheck_error is later
    assert caught.value.__cause__ is first
    assert calls == ["verify", "exec", "verify"]


def test_exec_failure_with_stable_binding_can_retry():
    attempts = []
    def call(*args, **kwargs):
        attempts.append(None)
        if len(attempts) == 1:
            raise KubernetesBindingError()
        return {"original": "sealed"}
    gateway = _control(call, lambda **kwargs: None)
    now = [0.0]
    assert gateway._await_installed(budget_s=1, clock=lambda: now[0],
           pause=lambda seconds: now.__setitem__(0, now[0] + seconds)) == {"original": "sealed"}
    assert len(attempts) == 2


def test_successful_exec_does_not_accept_lost_binding():
    checks = []
    def verify(**kwargs):
        checks.append(None)
        if len(checks) == 2:
            raise ValueError("selected Pod UID changed")
    gateway = _control(lambda *args, **kwargs: {"original": "sealed"}, verify)
    with pytest.raises(ValueError, match="selected Pod UID changed"):
        gateway._request("installed")


def test_installed_receipt_retries_transient_unavailability():
    gateway = object.__new__(Req08GatewayControl)
    attempts = []
    now = [0.0]

    def request(operation):
        attempts.append(operation)
        if len(attempts) < 3:
            raise KubernetesBindingError()
        return {"original": "sealed"}

    gateway._request = request
    result = gateway._await_installed(
        budget_s=2, clock=lambda: now[0], pause=lambda seconds: now.__setitem__(0, now[0] + seconds)
    )
    assert result == {"original": "sealed"}
    assert attempts == ["installed"] * 3


def test_installed_receipt_still_fails_after_bound():
    gateway = object.__new__(Req08GatewayControl)
    now = [0.0]
    gateway._request = lambda _: (_ for _ in ()).throw(KubernetesBindingError())
    with pytest.raises(KubernetesBindingError):
        gateway._await_installed(
            budget_s=1, clock=lambda: now[0], pause=lambda seconds: now.__setitem__(0, now[0] + seconds)
        )
    assert now[0] == 1.0


def test_installed_receipt_does_not_retry_invalid_contract():
    gateway = object.__new__(Req08GatewayControl)
    gateway._request = lambda _: (_ for _ in ()).throw(ValueError("invalid receipt"))
    with pytest.raises(ValueError, match="invalid receipt"):
        gateway._await_installed(budget_s=1, clock=lambda: 0.0, pause=lambda _: pytest.fail("retried"))
