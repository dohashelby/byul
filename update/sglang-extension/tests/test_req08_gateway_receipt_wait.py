"""The Gateway receipt can follow Pod readiness without weakening its validation."""

import pytest

from guard.runtime.kubernetes_http import KubernetesBindingError
from guard_sglang.req08_gateway_deployment import Req08GatewayControl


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
