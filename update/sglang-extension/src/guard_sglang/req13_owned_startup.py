"""Connect the pinned REQ-13 launch and mailbox to the selected Guard run."""

from contextlib import contextmanager
from copy import deepcopy
from dataclasses import replace

from guard.store import Store

from .catalog import RELEASES
from .field_preparation import prepared_scope
from .req13_launch import prepare_req13_launch
from .req13_run import Req13Target, execute_req13_run


def execute_req13_owned_startup(store_path, plan_ref, *, attempt_id, side_inputs, activate,
                               first_normal_only=False, first_normal_both=False):
    """Enter an approved owner context that stages assets, yields the Ready target and cleans up."""
    keys = {"endpoint", "output_directory", "startup_output_directory", "rendered_deployment", "workload_entry"}
    if (not callable(activate) or type(side_inputs) is not dict or set(side_inputs) != set(RELEASES)
            or any(type(inputs) is not dict or set(inputs) != keys for inputs in side_inputs.values())):
        raise ValueError("SGLANG_REQ13_OWNED_STARTUP_REQUIRED")
    store = Store.read_only(store_path)

    @contextmanager
    def open_target(side, selected_plan, attempt):
        label = side.value
        _, _, env = prepared_scope(store, selected_plan, label, ("REQ-13",), supported=("REQ-13",))
        assets, launch = prepare_req13_launch(env, **side_inputs[label])
        if "deployment" not in launch:
            raise ValueError("SGLANG_REQ13_DEPLOYMENT_INPUT_UNBOUND")
        with activate(
            side=side, plan_ref=selected_plan, attempt_id=attempt,
            deployment=launch["deployment"], assets=assets, preparation=deepcopy(launch),
        ) as chosen:
            if (type(chosen) is not Req13Target or chosen.startup_request is not None or chosen.open_native is not None
                    or type(chosen.target) is not dict or chosen.target.get("lab") is not True
                    or chosen.target.get("environment_ref") != env.ref().model_dump(mode="json")
                    or type(chosen.target.get("engine")) is not dict
                    or chosen.target["engine"].get("command") != launch["command"]):
                raise ValueError("SGLANG_REQ13_OWNED_TARGET_UNBOUND")
            yield replace(chosen, startup_request=launch["startup_request"])

    return execute_req13_run(
        store_path, plan_ref, attempt_id=attempt_id, open_target=open_target, require_native=True, require_startup=True,
        first_normal_only=first_normal_only, first_normal_both=first_normal_both,
    )
