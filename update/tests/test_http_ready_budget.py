"""Deterministic readiness checks without container or network access."""
from types import SimpleNamespace

import pytest

from guard.executors import http_common


@pytest.mark.parametrize("duration,expected", [(0.5, [0.5]), (2.5, [2.0, 0.25])])
def test_ready_probe_and_sleep_share_remaining_time(monkeypatch, duration, expected):
    now = [0.0]
    calls = []

    def advance(seconds):
        now[0] += seconds

    def probe(network, requests, timeout):
        calls.append(timeout)
        advance(0.25)
        return [{"outcome": 503}]

    monkeypatch.setattr(http_common, "time", SimpleNamespace(monotonic=lambda: now[0], sleep=advance))
    target = {"engine": {"ready_timeout": duration, "trusted_url": "http://example.invalid"},
              "origins": {"trusted": {"network": "test"}}}
    with pytest.raises(RuntimeError, match="not ready"):
        http_common.wait_engine(target, probe, None)
    assert calls == expected
    assert now[0] == duration


def test_late_health_reply_does_not_authorize_startup(monkeypatch):
    now = [0.0]

    def probe(*args):
        now[0] += 0.75
        return [{"outcome": 200}]

    monkeypatch.setattr(http_common, "time", SimpleNamespace(monotonic=lambda: now[0]))
    target = {"engine": {"ready_timeout": 0.5, "trusted_url": "http://example.invalid"},
              "origins": {"trusted": {"network": "test"}}}
    with pytest.raises(RuntimeError, match="not ready"):
        http_common.wait_engine(target, probe, None)
