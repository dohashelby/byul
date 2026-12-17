"""SGLang extension test setup.

The Guard product default for new judgments became binary-v3 on 2026-12-09 (update
DECISIONS.md). These tests were written against the binary-v2 default: a result that is not
proven PASS is FAIL and keeps its reasons in ``security_failure_tags``. Like
update/tests/conftest.py, keep them on the binary-v2 path; binary-v3 itself is covered by
update/tests/test_verdict_binary_v3.py. Tests marked ``current_verdict_default`` run with the
real product default.
"""
import pytest


def pytest_configure(config):
    config.addinivalue_line(
        "markers", "current_verdict_default: run with the product default verdict version (binary-v3) unpinned")


@pytest.fixture(autouse=True)
def _binary_v2_verdict_default(request, monkeypatch):
    """Pin the Guard default verdict to binary-v2 for the existing SGLang assertions."""
    if request.node.get_closest_marker("current_verdict_default"):
        yield
        return
    from guard.core import judge
    monkeypatch.setattr(judge, "DEFAULT_VERDICT_MODE", judge.VERDICT_V2)
    yield
