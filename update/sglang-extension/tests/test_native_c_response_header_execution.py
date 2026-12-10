"""Selected client header observation; no live Gateway or engine claim."""
from copy import deepcopy
import json
import time

import pytest
from guard.models import canonical_json, sha256_hex
from guard.adapters.openai_engine import SGLangAdapter
from tests.test_kubernetes_routes import GENERAL
from guard.adapters import vllm_lifecycle_sensor as base
from test_native_c_response_gateway_probe import selection
from guard_sglang.native_c.response_gateway_probe import prepare_response_gateway_observer
from guard_sglang.native_c.role_probe import PROBE_SHA256
from guard_sglang.native_c.response_execution import PROFILE
from guard_sglang.native_c.response_wire import ObservedResponseContentExecutor
from guard_sglang.native_c.response_header_execution import bind_response_header, ARTIFACT


@pytest.mark.parametrize("version", ["0.5.22", "0.5.23"])
@pytest.mark.parametrize("state", ["normal", "missing_header"])
def test_selected_header_original_is_bound_and_fail_closed(tmp_path, version, state):
    args, world = selection(tmp_path, version)
    descriptor = prepare_response_gateway_observer(**args)
    context = base._context()
    recordings = []
    for i, case in enumerate(descriptor["gateway_cases"], 1):
        key = sha256_hex(format(i, "032x").encode())
        status = 400 if case == "safe_error" else 200
        now = time.monotonic_ns()
        recordings.append({"monitor_installed": True,
                           "accounting": {"calls": 1, "returns": 1, "open_calls": 0,
                                          "metadata_losses": 0, "function_code_unchanged": True,
                                          "producer_authenticated": False},
                           "receipt": {"schema": "guard-sglang-role-probe-receipt/1",
                                       "scope_sha256": descriptor["scope_sha256"],
                                       "source_sha256": PROBE_SHA256, "context": context,
                                       "logical_id_sha256": sha256_hex(case.encode()),
                                       "started_ns": now, "finished_ns": now+2,
                                       "management_request_id_sha256": None,
                                       "header": {"request_header_sha256": key,
                                                  "response_header_sha256": key,
                                                  "request_id_origin": "RESPONSE_HEADER",
                                                  "header_id_count": 1, "status": status,
                                                  "received_monotonic_ns": now+1,
                                                  "received_wall_ns": time.time_ns(),
                                                  "local_endpoint_sha256": None,
                                                  "peer_endpoint_sha256": None,
                                                  "channel_kind": None},
                                       "returned_outcome": status,
                                       "producer_authenticated": False,
                                       "independent_clock_calibrated": False,
                                       "whole_check_verified": False}})
    bodies = {"policy": canonical_json(args["policy"].to_dict()),
              "plan": canonical_json(args["plan"].to_dict()),
              "target": canonical_json(args["target"]),
              "route": canonical_json(args["route_target"]),
              "protocol": args["protocol_raw"]}
    for name, body in bodies.items():
        (tmp_path / name).write_bytes(body)
    cfg = {"profile": PROFILE, "policy": str(tmp_path / "policy"),
           "policy_sha256": sha256_hex(bodies["policy"]),
           "selected_plan": str(tmp_path / "plan"),
           "selected_plan_raw_sha256": sha256_hex(bodies["plan"]),
           "target_raw_sha256": sha256_hex(bodies["target"]),
           "target_sha256": sha256_hex(canonical_json(args["target"])),
           "protocol_source": str(tmp_path / "protocol"),
           "protocol_source_sha256": sha256_hex(bodies["protocol"]),
           "attempt_id": args["attempt_id"],
           "route_target_raw_sha256": sha256_hex(bodies["route"]),
           "upstream": {"target": str(tmp_path / "target"), "endpoint": args["endpoint"],
                        "request_timeout": 1, "route_target": str(tmp_path / "route"),
                        "allowed_key_env": "OWN_EXAMPLE_KEY"}}
    selected = {sha256_hex(case.encode()): receipt
                for case, receipt in zip(descriptor["gateway_cases"], recordings)}
    executor = None

    def runner(argv, **kwargs):
        result = world.runner(argv, **kwargs)
        binding = executor._response_header_binding
        if binding.program in argv:
            requests = json.loads(kwargs["input_bytes"])["requests"]
            rows = json.loads(result["stdout_bytes"])
            for request, row in zip(requests, rows):
                receipt = deepcopy(selected[sha256_hex(request["id"].encode())])
                receipt["receipt"]["header"]["status"] = row["outcome"]
                receipt["receipt"]["returned_outcome"] = row["outcome"]
                if state == "missing_header":
                    receipt["receipt"]["header"] = None
                row["sglang_auth_receipt"] = receipt
            result = {**result, "stdout_bytes": canonical_json(rows)}
        return result

    executor = ObservedResponseContentExecutor(cfg, runner=runner, environ={"OWN_EXAMPLE_KEY": GENERAL})
    bind_response_header(executor)
    draft = executor.run(args["check"], args["env"], args["policy"].values["REQ-13"],
                         SGLangAdapter(), tmp_path / "capture")
    header, = [a for a in draft.artifacts if a.name == ARTIFACT]
    packet = json.loads(header.path.read_bytes())
    assert len(packet["rows"]) == (len(descriptor["gateway_cases"]) if state == "normal" else 0)
    assert not packet["gateway_decision_observed"]
    assert packet["collection_complete"] is (state == "normal")
    assert not packet["whole_check_verified"]
