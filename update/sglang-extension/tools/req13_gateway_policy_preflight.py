"""Fail closed when a retained REQ-13 Gateway bundle rejects the normal probe.

The projection is metadata captured from the actual worker bundle. It is not
an approval, a replacement policy, or evidence that a Gateway loaded it.
"""

import argparse
import json
from pathlib import Path
import re


_SIDES = {"candidate": "0.5.23", "baseline": "0.5.22"}
_SHA = re.compile(r"[0-9a-f]{64}\Z")
def verify_normal_policy_projection(projection, expected_bundles):
    """Pin the retained bundle for the SGLang request created without temperature."""
    if (type(projection) is not dict
            or projection.get("schema") != "guard-sglang-req13-gateway-policy-diagnostic/1"
            or type(projection.get("read_result")) is not dict
            or set(projection["read_result"]) != set(_SIDES)
            or type(expected_bundles) is not dict or set(expected_bundles) != set(_SIDES)):
        raise ValueError("REQ13_GATEWAY_POLICY_PROJECTION_INVALID")
    if projection.get("deployment_changes") != 0 or projection.get("inference_requests") != 0:
        raise ValueError("REQ13_GATEWAY_POLICY_PROJECTION_SCOPE_CHANGED")
    checked = {}
    for side, version in _SIDES.items():
        actual = projection["read_result"][side]
        expected = expected_bundles[side]
        if (type(actual) is not dict or type(expected) is not dict
                or set(expected) != {"bundle_id", "bundle_sha256", "gateway_policy_sha256"}
                or any(type(expected[key]) is not str for key in expected)
                or not _SHA.fullmatch(expected["bundle_sha256"])
                or not _SHA.fullmatch(expected["gateway_policy_sha256"])
                or actual.get("bundle_present") is not True
                or actual.get("policy_present") is not True
                or actual.get("bundle_id") != expected["bundle_id"]
                or actual.get("bundle_sha256") != expected["bundle_sha256"]
                or actual.get("policy_sha256") != expected["gateway_policy_sha256"]
                or actual.get("bundle_file_roles", {}).get("gateway_policy") != expected["gateway_policy_sha256"]):
            raise ValueError(f"REQ13_GATEWAY_POLICY_BUNDLE_CHANGED:{version}")
        if actual.get("extra_field_names") != [] or actual.get("temperature_rule") is not None:
            raise ValueError(f"REQ13_GATEWAY_NORMAL_REQUEST_UNSUPPORTED:{version}")
        checked[side] = {"version": version, **expected}
    return {"schema": "guard-sglang-req13-gateway-policy-preflight/1",
            "compatible": True, "request_profile": "sglang-req13-no-temperature/1", "sides": checked,
            "limitation": "Metadata compatibility only; live loaded policy and response require field evidence."}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("projection", type=Path)
    parser.add_argument("expected_bundles", type=Path)
    args = parser.parse_args()
    projection = json.loads(args.projection.read_bytes())
    expected = json.loads(args.expected_bundles.read_bytes())
    print(json.dumps(verify_normal_policy_projection(projection, expected), sort_keys=True))


if __name__ == "__main__":
    main()
