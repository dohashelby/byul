import pytest

from serving_runtime.observation.incident_summary import event_summary


@pytest.mark.parametrize("reason, code", [
    ("POLICY_DENIED", "POLICY_DENIED"), ("synthetic-other-text", "OTHER"), (None, None),
])
def test_hubble_viewer_uses_fixed_drop_reason(reason, code):
    event = event_summary(dict(source="hubble", kind="network_flow", verdict="dropped",
                               reason=reason, dst={"pod": "fixture-hidden"}))
    assert event.get("reason_code") == code
    assert "reason" not in event and "dst" not in event
