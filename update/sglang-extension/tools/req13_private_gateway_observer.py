"""Arm and close the observer in an already bound private REQ-13 Gateway."""

from contextlib import contextmanager
from pathlib import Path
from secrets import token_hex
from time import monotonic, sleep

from guard.models import canonical_json, sha256_hex
from guard.runtime.bounded import strict_json
from guard.runtime.kubernetes_http import KubernetesBindingError
from guard.runtime.kubernetes_routes import KubernetesRoutesHTTP
from guard_sglang import req13_gateway_observer_entry as entry
from guard_sglang.native_a.sglang_reuse_a_gateway_image_sources import IMAGE_REFERENCE
from guard_sglang.native_c import gateway_auth_monitor, gateway_loaded_auth
from guard_sglang.native_c import gateway_req13_inference_monitor, gateway_wrapper_origin
from guard_sglang.native_c.asset_sources import asset_bytes
from guard_sglang.native_c.gateway_req13_inference import prepare_response_inference_launch, validate_req13_preparation


ENTRY = "req13_gateway_observer_entry.py"


def _gateway_runtime_source(gateway):
    expected_digest = IMAGE_REFERENCE.rpartition("@")[2]
    image_id = gateway.get("image_id")
    if (gateway.get("image") != IMAGE_REFERENCE or type(image_id) is not str
            or image_id.rpartition("@")[2] != expected_digest):
        raise ValueError("REQ13_GATEWAY_RUNTIME_IMAGE_UNREVIEWED")
    # This fixed Seoul Gateway image carries the reviewed CRLF source bytes.
    return gateway_auth_monitor.checked_runtime_sources(
        gateway_auth_monitor.RUNTIME_SOURCE_VARIANTS["reviewed_main_crlf"],
    )


def observer_sources():
    modules = (gateway_auth_monitor, gateway_req13_inference_monitor, gateway_wrapper_origin, gateway_loaded_auth)
    sources = {name: Path(module.__file__).read_bytes() for name, module in zip(entry.ASSETS[1:], modules, strict=True)}
    return {**sources, entry.ASSETS[0]: asset_bytes("vllm_lifecycle_sensor.py"), ENTRY: Path(entry.__file__).read_bytes()}


class _GatewayMailbox:
    def __init__(self, transport, gateway, external):
        if transport.binding["gateway"] != gateway or transport.binding["external_probe"] != external:
            raise ValueError("REQ13_GATEWAY_MAILBOX_ROUTE_CHANGED")
        self.transport = transport
        self.gateway = gateway

    def exchange(self, operation, body=None):
        stage = "REQ13_GATEWAY_MAILBOX_" + operation.upper()
        self._verify_binding(stage + "_BINDING_BEFORE_EXEC_FAILED")
        gateway = self.gateway
        command = ["--namespace=" + gateway["namespace"], "exec"]
        if body is not None:
            command.append("-i")
        command.extend([gateway["pod"], "--container=" + gateway["container"], "--", "python3", "-I",
                        "/guard-req13/" + ENTRY, "transfer", operation])
        try:
            result = self.transport.base._call(command, payload=canonical_json(body) if body is not None else None,
                                               cap=2 * 1024**2, budget=15)
        except KubernetesBindingError as error:
            try:
                self.transport._verify()
            except KubernetesBindingError:
                raise ValueError(stage + "_EXEC_AND_BINDING_AFTER_EXEC_FAILED") from error
            raise ValueError(stage + "_EXEC_FAILED") from error
        self._verify_binding(stage + "_BINDING_AFTER_EXEC_FAILED")
        return result

    def _verify_binding(self, code):
        try:
            self.transport._verify()
        except KubernetesBindingError as error:
            raise ValueError(code) from error

    def wait(self, operation, receipt, extra):
        deadline = monotonic() + 35
        while monotonic() < deadline:
            value = self.exchange(operation)
            if value is not None:
                if (type(value) is not dict or value.keys() != receipt.keys() | extra
                        or any(value[key] != expected for key, expected in receipt.items())):
                    raise ValueError("REQ13_GATEWAY_MAILBOX_RECEIPT_UNVERIFIED")
                return value
            if self.exchange("error") is not None:
                raise ValueError("REQ13_GATEWAY_OWNER_REPORTED_FAILURE")
            sleep(0.25)
        raise TimeoutError("REQ13_GATEWAY_MAILBOX_RECEIPT_TIMEOUT")


def _checkpoint(value, prepared, subjects, phase):
    scope = prepared["scope"]
    if (type(value) is not dict or value.get("schema") != "guard-sglang-gateway-loaded-auth-checkpoint/1"
            or value.get("phase") != phase or value.get("scope_sha256") != prepared["scope_sha256"]
            or value.get("context") != scope["context"] or value.get("runtime_source") != prepared["runtime_source"]
            or value.get("approved_auth_config_sha256") != scope["approved_auth_config_sha256"]
            or type(value.get("monotonic_ns")) is not int
            or not scope["window_ns"]["start_ns"] <= value["monotonic_ns"] <= scope["window_ns"]["end_ns"]
            or value.get("same_process_context_checked") is not True or value.get("readiness_only") is not True):
        raise ValueError("REQ13_GATEWAY_LOADED_CHECKPOINT_UNVERIFIED")
    cases = value.get("cases")
    if (type(cases) is not list or len(cases) != len(subjects)
            or {row["case"]: row["subject"] for row in cases} != subjects
            or any(row["route"] != entry.ROUTE or row["roles"] != ["inference"]
                   or row["principal_sha256"] != scope["subjects"]["general"]["principal_sha256"] for row in cases)):
        raise ValueError("REQ13_GATEWAY_LOADED_CASE_CHECKPOINT_UNVERIFIED")


@contextmanager
def open_private_gateway_observer(selection, descriptor, *, side, gateway, external, approved_auth,
                                  runner, preserve):
    """Ready only after the current Gateway itself acknowledges the source registration."""
    from guard_sglang.native_c.response_gateway_execution import GatewayObservation

    env, policy = selection["env"], selection["policy"]
    transport = KubernetesRoutesHTTP(selection["route_target"], env, duration=300, runner=runner)
    mailbox = _GatewayMailbox(transport, gateway, external)
    runtime_source = _gateway_runtime_source(gateway)
    assets, metadata = prepare_response_inference_launch(
        selection=selection, session=token_hex(16), approved_auth_config_sha256=approved_auth["approved_auth_config_sha256"],
        principal=approved_auth["subjects"]["general"], window_duration_ns=420 * 10**9,
        max_calls=len(descriptor["gateway_cases"]), runtime_source=runtime_source,
    )
    if metadata["response_descriptor"] != descriptor:
        raise ValueError("REQ13_GATEWAY_MAILBOX_SELECTION_CHANGED")
    launch = assets["req13-inference-launch.json"]
    identity = {"pod_uid": gateway["pod_uid"], "request_sha256": metadata["request_sha256"]}
    receipt = {"schema": entry.RECEIPT, **identity}
    command = {"schema": entry.COMMAND, **identity}
    subjects = metadata["expected_subjects"]
    if mailbox.exchange("arm", {**command, "request": strict_json(launch, limit=65536), "case_subjects": subjects}) != {}:
        raise ValueError("REQ13_GATEWAY_MAILBOX_ARM_WRITE_UNVERIFIED")
    armed = mailbox.wait("armed", receipt, {"prepared", "checkpoint"})
    prepared = armed["prepared"]
    scope = validate_req13_preparation(prepared, env=env, policy=policy)
    if (prepared["runtime_source"] != runtime_source or prepared["session"] != strict_json(launch, limit=65536)["session"]
            or any(scope.get(key) != expected for key, expected in descriptor["scope"].items() if key != "schema")):
        raise ValueError("REQ13_GATEWAY_MAILBOX_PREPARATION_CHANGED")
    _checkpoint(armed["checkpoint"], prepared, subjects, "BEFORE_REQUESTS")
    preserve(side=side, kind="req13-gateway-armed-original", raw=canonical_json(armed))

    def before_capture():
        if mailbox.exchange("close", command) != {}:
            raise ValueError("REQ13_GATEWAY_MAILBOX_CLOSE_WRITE_UNVERIFIED")
        closed = mailbox.wait("closed", receipt, {"checkpoint", "native_sha256", "companion_sha256"})
        _checkpoint(closed["checkpoint"], prepared, subjects, "AFTER_REQUESTS")
        if closed["checkpoint"]["monotonic_ns"] < armed["checkpoint"]["monotonic_ns"]:
            raise ValueError("REQ13_GATEWAY_MAILBOX_CHECKPOINT_ORDER_CHANGED")
        companion = mailbox.exchange("companion")
        if type(companion) is not dict or sha256_hex(canonical_json(companion)) != closed["companion_sha256"]:
            raise ValueError("REQ13_GATEWAY_MAILBOX_COMPANION_CHANGED")
        preserve(side=side, kind="req13-gateway-closed-original", raw=canonical_json(closed))
        preserve(side=side, kind="req13-gateway-wrapper-original", raw=canonical_json(companion))
        return closed["checkpoint"]

    yield GatewayObservation(prepared, subjects, before_capture=before_capture)
