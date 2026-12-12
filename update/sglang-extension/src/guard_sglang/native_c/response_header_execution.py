"""Selected REQ-13 client header receipts from the existing owned probe.

This observes the returned Gateway request ID in the separate probe process.
It does not claim an in-process Gateway decision or actor authorization.
"""
from contextlib import contextmanager
from copy import deepcopy
from pathlib import Path

from guard.executors.base import DraftArtifact
from guard.executors.http_common import incomplete_artifact_capture
from guard.models import canonical_json, sha256_hex
from guard.runtime.bounded import strict_json

from .response_gateway_probe import prepare_response_gateway_observer
from .role_probe import build_program, observed_transport, read_probe_receipt
from .log_collection import prepare_log_outputs, publish_log_original


ARTIFACT = "sglang-response-client-header-links.json"


class ResponseHeaderBinding:
    def __init__(self):
        self.selection = None
        self.descriptor = None
        self.transport = None
        self.program = None
        self.preparation_sha256 = None
        self.links = []

    def wrap_parent(self, parent, *, check, env, policy, plan, target, prepared, protocol_raw):
        from guard.executors.kubernetes_response_content import route_target_bytes

        routes = strict_json(route_target_bytes(parent.cfg["route_target"]), limit=262144)
        selection = dict(check=check, env=env, policy=policy, plan=plan, target=target,
                         route_target=routes, attempt_id=prepared["attempt_id"],
                         endpoint=prepared["endpoint"], protocol_raw=protocol_raw)
        descriptor = prepare_response_gateway_observer(**selection)
        if self.descriptor is not None and self.descriptor != descriptor:
            raise ValueError("C_RESPONSE_HEADER_SELECTED_ATTEMPT_CHANGED")
        self.selection, self.descriptor = selection, descriptor
        self.preparation_sha256 = sha256_hex(canonical_json(prepared))
        self.program = build_program(descriptor["scope"], require_monitor=False)
        binding = self

        class SelectedParent(type(parent)):
            def _gateway_transport(instance, actual, selected_env, *, bounded=False):
                actual_routes, _ = super()._gateway_transport(actual, selected_env, bounded=bounded)
                if actual_routes != routes or actual != target:
                    raise ValueError("C_RESPONSE_HEADER_SELECTED_TARGET_CHANGED")
                transport = observed_transport(routes, selected_env, scope=descriptor["scope"],
                                               runner=instance._kubectl_runner,
                                               duration=instance.cfg.get("max_duration_seconds", 120),
                                               binary=instance.cfg.get("kubectl_binary", "kubectl"))
                binding.transport = transport
                return actual_routes, transport

        return SelectedParent(parent.cfg, runner=parent._kubectl_runner, environ=parent._environ,
                              expected_target_sha256=parent._expected_target_sha256,
                              expected_route_target_sha256=parent._expected_route_target_sha256)

    @contextmanager
    def open(self):
        if self.selection is None:
            raise ValueError("C_RESPONSE_HEADER_SELECTION_REQUIRED")
        yield

    def record_response(self, request, response, wire_row):
        parsed = read_probe_receipt(response.get("sglang_auth_receipt"), self.descriptor["scope"])
        receipt = parsed["receipt"]
        if (not parsed["source_receipt_closed"] or receipt is None or receipt["header"] is None
                or receipt["logical_id_sha256"] != sha256_hex(request["id"].encode())
                or receipt["header"]["request_id_origin"] != "RESPONSE_HEADER"
                or receipt["header"]["status"] != response["outcome"]):
            raise ValueError("C_RESPONSE_HEADER_CLIENT_SOURCE_REQUIRED")
        if any(row["case"] == request["id"] for row in self.links):
            raise ValueError("C_RESPONSE_HEADER_CASE_REUSED")
        self.links.append({"case": request["id"], "request_fixture_sha256": wire_row["request_fixture_sha256"],
                           "request_header_sha256": receipt["header"]["response_header_sha256"],
                           "outcome": response["outcome"],
                           "receipt_recording_sha256": sha256_hex(canonical_json(response["sglang_auth_receipt"])),
                           "receipt_recording": deepcopy(response["sglang_auth_receipt"])})

    def collect(self, draft, *, recorder, workdir):
        cases = self.descriptor["gateway_cases"]
        complete = (self.transport is not None and recorder.loss == 0
                    and len(self.links) == len(cases)
                    and {row["case"] for row in self.links} == set(cases)
                    and self.transport.base.losses == 0)
        if not complete:
            draft = incomplete_artifact_capture(draft)
            draft.abort_reason = (draft.abort_reason + "; " if draft.abort_reason else "") + "SGLANG_RESPONSE_CLIENT_HEADER_COLLECTION_INCOMPLETE"
        packet = {"schema": "guard-sglang-response-client-header-links/1",
                  "preparation_sha256": self.preparation_sha256,
                  "scope": deepcopy(self.descriptor["scope"]),
                  "scope_sha256": self.descriptor["scope_sha256"],
                  "probe_program_sha256": sha256_hex(self.program.encode()),
                  "rows": deepcopy(self.links), "metadata_failures": recorder.loss + self.transport.base.losses if self.transport else recorder.loss,
                  "collection_complete": complete, "gateway_decision_observed": False,
                  "actual_actor_authority_verified": False, "whole_check_verified": False}
        path = prepare_log_outputs(workdir, [ARTIFACT])[ARTIFACT]
        publish_log_original(path, canonical_json(packet))
        draft.artifacts.append(DraftArtifact(name=ARTIFACT, path=path, collector="sglang-response-client-header/1"))
        return draft


def bind_response_header(executor):
    from .response_wire import ObservedResponseContentExecutor

    if (not isinstance(executor, ObservedResponseContentExecutor) or getattr(executor, "_used", False)
            or getattr(executor, "_response_gateway_binding", None) is not None
            or getattr(executor, "_response_header_binding", None) is not None):
        raise ValueError("C_RESPONSE_HEADER_FRESH_SELECTED_EXECUTOR_REQUIRED")
    executor._response_header_binding = ResponseHeaderBinding()
    return executor


def recipe_files():
    from .response_gateway_probe import recipe_files as parent
    return parent() | {Path(__file__)}
