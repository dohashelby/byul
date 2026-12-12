"""Pin the retained Gateway bundle used by the SGLang no-temperature request."""

from copy import deepcopy
import json
from pathlib import Path
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from req13_gateway_policy_preflight import verify_normal_policy_projection


def test_retained_11_policy_accepted_for_no_temperature_and_new_rule_rejected():
    source = Path(__file__).resolve().parents[4] / "output" / "sglang-main-sprint-20261208" / "req13-native-thread-20261208" / "req13-policy-diagnostic-20261208.json"
    projection = json.loads(source.read_bytes())
    expected = {side: {"bundle_id": value["bundle_id"],
                       "bundle_sha256": value["bundle_sha256"],
                       "gateway_policy_sha256": value["policy_sha256"]}
                for side, value in projection["read_result"].items()}
    accepted = verify_normal_policy_projection(projection, expected)
    assert accepted["request_profile"] == "sglang-req13-no-temperature/1"

    narrowed = deepcopy(projection)
    for value in narrowed["read_result"].values():
        value["extra_field_names"] = ["temperature"]
        value["temperature_rule"] = {"mode": "validate", "type": "number", "min": 0, "max": 0}
    with pytest.raises(ValueError, match="REQ13_GATEWAY_NORMAL_REQUEST_UNSUPPORTED:0.5.23"):
        verify_normal_policy_projection(narrowed, expected)
    expected["baseline"]["bundle_sha256"] = "0" * 64
    with pytest.raises(ValueError, match="REQ13_GATEWAY_POLICY_BUNDLE_CHANGED:0.5.22"):
        verify_normal_policy_projection(projection, expected)
