"""Selected REQ-08 transport over the existing verified Kubernetes routes."""

import base64
from contextlib import nullcontext
from dataclasses import dataclass, field
from pathlib import Path
import re
from threading import Lock

from guard.models import canonical_json, sha256_hex
from guard.runtime.bounded import strict_json
from guard.runtime.kubernetes_http import KubernetesBindingError
from guard.runtime.kubernetes_routes import KubernetesRoutesHTTP

from .native_a.sglang_reuse_a_field_inputs import (
    prepare_field_inputs, token_fixture_from_original, tokenizer_control_request,
)
from .native_a.sglang_reuse_a_field_review import SglangReuseAFieldCapture, case_binding
from .native_a.sglang_reuse_a_gateway_case_binding import HEADER
from .native_a.sglang_reuse_a_reused_collection import (
    SglangReuseAFieldCaseOriginal, SglangReuseAPrivateFieldRequest,
)
from .req08_field import _scope, bound_req08_observation
from .req08_env_s_gateway import Req08EnvironmentSGateway
from .req08_http_wire import AUTHORIZATION, MAX_BODY, REQUEST_ID


_HASH = re.compile(r"[0-9a-f]{64}")
_WIRE_PATH = Path(__file__).with_name("req08_http_wire.py")


@dataclass(frozen=True)
class _Response:
    status: int
    received_wall_ns: int
    body: bytes = field(repr=False)
    response_ids: tuple = field(repr=False)

    def receipt(self):
        return {
            "status": self.status,
            "received_wall_ns": self.received_wall_ns,
            "response_body_sha256": sha256_hex(self.body),
            "response_bytes": len(self.body),
            "response_id_sha256": [sha256_hex(value.encode()) for value in self.response_ids],
        }


def _response(value):
    if (type(value) is not dict or set(value) != {"status", "received_wall_ns", "body", "response_ids"}
            or type(value["status"]) is not int or not 100 <= value["status"] <= 599
            or type(value["received_wall_ns"]) is not int or value["received_wall_ns"] <= 0
            or type(value["response_ids"]) is not list or len(value["response_ids"]) > 2
            or any(type(item) is not str or not REQUEST_ID.fullmatch(item) for item in value["response_ids"])):
        raise KubernetesBindingError()
    try:
        body = base64.b64decode(value["body"], validate=True)
    except (TypeError, ValueError):
        raise KubernetesBindingError() from None
    if len(body) > MAX_BODY:
        raise KubernetesBindingError()
    return _Response(value["status"], value["received_wall_ns"], body, tuple(value["response_ids"]))


def _journal(response, request_id):
    if response.status != 200:
        return b""
    try:
        exported = strict_json(response.body, limit=MAX_BODY)
    except ValueError:
        return b""
    if (type(exported) is not dict or exported.get("request_id") != request_id
            or exported.get("same_observation_session") is not True
            or type(exported.get("window")) is not dict
            or exported["window"].get("gateway_search_complete") is not True):
        return b""
    rows = exported.get("gateway_records")
    if (type(rows) is not list or not 1 <= len(rows) <= 2
            or any(type(row) is not dict or row.get("request_id") != request_id
                   or row.get("upstream_request_id") != request_id for row in rows)):
        return b""
    # This view is the authorized Runtime export, with canonical records for A's parser.
    return b"\n".join(canonical_json(row) for row in rows)


class Req08KubernetesTransport:
    """Private sources and two approved credentials are supplied by the launcher.

    The protected preservation callback receives HTTP metadata and, on a
    matching decision lookup, the separate Runtime API response and row view.
    Inference and tokenizer response contents stay transient.
    """

    def __init__(self, routes, scopes, *, check, values, expected, engine_window,
                 inference_authorization, journal_authorization,
                 qualify_gateway, qualify_tokenizer, preserve, authorize_start=None, permit_relay=None):
        if (not all(type(value) is str and AUTHORIZATION.fullmatch(value)
                    for value in (inference_authorization, journal_authorization))
                or not all(callable(value) for value in (qualify_gateway, qualify_tokenizer, preserve))):
            raise ValueError("SGLANG_REQ08_PROTECTED_TRANSPORT_REQUIRED")
        self._routes = routes
        self._scope = dict(next(iter(scopes.values())))
        first = self._scope["attempt_id"]
        self._scope["attempt_id"] = first.rsplit("/", 1)[0]
        self._normal_cases = frozenset(scopes)
        self._all_cases = self._normal_cases | {
            name.removesuffix("-before") + "-challenge"
            for name in self._normal_cases if name.endswith("-before")
        }
        self._tokenizer_request = tokenizer_control_request(self._scope, model_alias=routes.api_model)
        self._check, self._values, self._expected = check, values, expected
        self._engine_window = engine_window
        self._field_plan = None
        self._inference_authorization = inference_authorization
        self._journal_authorization = journal_authorization
        self._qualify_gateway = qualify_gateway
        self._qualify_tokenizer = qualify_tokenizer
        self._preserve = preserve
        self._authorize_start = authorize_start
        self._permit_relay = permit_relay
        self._source = _WIRE_PATH.read_text(encoding="utf-8")
        self._source_sha256 = sha256_hex(self._source.encode())
        self._attempted = set()
        self._lock = Lock()

    @property
    def model_alias(self):
        return self._routes.api_model

    def _reserve(self, name):
        with self._lock:
            if name in self._attempted:
                raise ValueError("SGLANG_REQ08_WIRE_ALREADY_ATTEMPTED")
            self._attempted.add(name)

    def _send(self, operation, *, body=None, headers, request_id=None):
        tokenizer = operation == "tokenizer"
        endpoint = self._routes.engine if tokenizer else self._routes.gateway
        role = "probe" if tokenizer else "external_probe"
        base = self._routes.base
        self._routes._verify()
        remaining = min(25.0, base.deadline - base.clock())
        if remaining <= 0:
            raise KubernetesBindingError()
        payload = canonical_json({
            "host": endpoint.hostname, "port": endpoint.port, "operation": operation,
            "headers": headers, "request_id": request_id,
            "body": base64.b64encode(body).decode("ascii") if body is not None else None,
        })
        try:
            if not tokenizer and isinstance(self._routes, Req08EnvironmentSGateway):
                raw = self._routes.gateway_call(self._source, payload, remaining, 2 * MAX_BODY)
            else:
                pod = self._routes.binding[role]
                raw = base._call(
                    ["--namespace=" + pod["namespace"], "exec", "-i", pod["pod"],
                     "--container=" + pod["container"], "--", "python3", "-c", self._source, str(remaining)],
                    payload=payload, cap=2 * MAX_BODY, budget=remaining,
                )
        finally:
            self._routes._verify()
        return _response(raw)

    def _receipt(self, operation, response, *, case_id, request_body_sha256=None):
        return {
            "schema": "guard-sglang-req08-http-receipt/1",
            "operation": operation, "case_id": case_id, "attempt_id": self._scope["attempt_id"],
            "target_sha256": self._routes.target_sha256, "wire_source_sha256": self._source_sha256,
            "request_body_sha256": request_body_sha256, **response.receipt(),
        }

    def dispatch_case(self, spec, body, headers):
        plan = self._field_plan
        if (plan is None or type(spec) is not SglangReuseAPrivateFieldRequest or spec.case_id not in self._all_cases
                or spec.method != "POST" or spec.path != "/v1/chat/completions"
                or type(body) is not bytes or body != canonical_json(plan.build_body(spec.case_id))
                or body != canonical_json(spec.body) or spec.case_binding_sha256 != case_binding(plan, spec.case_id, self._expected)
                or spec.body_sha256 != sha256_hex(body) or spec.body.get("model") != self._routes.api_model
                or type(headers) is not dict
                or set(headers) != ({HEADER} if spec.case_id in self._normal_cases else set())):
            raise ValueError("SGLANG_REQ08_WIRE_CASE_INVALID")
        self._reserve(spec.case_id)
        requires_permit = self._permit_relay is not None and spec.case_id in self._normal_cases
        with self._permit_relay.forward(spec.case_id) if requires_permit else nullcontext():
            response = self._send("inference", body=body,
                                  headers={**headers, "Authorization": self._inference_authorization})
        client = self._receipt("inference", response, case_id=spec.case_id,
                               request_body_sha256=spec.body_sha256)
        self._preserve(client)
        if len(response.response_ids) != 1:
            return SglangReuseAFieldCaseOriginal(b"")
        request_id, = response.response_ids
        exported = self._send("journal", request_id=request_id,
                              headers={"Authorization": self._journal_authorization})
        journal = _journal(exported, request_id)
        readback = self._receipt("journal", exported, case_id=spec.case_id)
        readback.update(response_request_id_sha256=sha256_hex(request_id.encode()),
                        journal_sha256=sha256_hex(journal) if journal else None)
        self._preserve(readback, decision_original=journal or None,
                       decision_export=exported.body if journal else None)
        if not journal:
            return SglangReuseAFieldCaseOriginal(b"")
        if requires_permit:
            permit = self._permit_relay.receipts.get(spec.case_id)
            if (permit is None or permit["request_sha256"] != readback["response_request_id_sha256"]
                    or permit["registration_sha256"] != sha256_hex(journal.splitlines()[0])):
                return SglangReuseAFieldCaseOriginal(journal)
        origin = self._qualify_gateway(
            case=spec, client_receipt=client, journal_receipt=readback, journal=journal,
        )
        if type(origin) is not str or not _HASH.fullmatch(origin):
            return SglangReuseAFieldCaseOriginal(journal)
        capture = SglangReuseAFieldCapture(
            case_binding_sha256=spec.case_binding_sha256, journal_sha256=sha256_hex(journal),
            request_id_sha256=readback["response_request_id_sha256"],
            gateway_source_sha256=self._scope["gateway_source_sha256"],
            verification_receipt_sha256=origin, case_attempt_sha256=sha256_hex(canonical_json({
                "attempt_id": self._scope["attempt_id"], "target_sha256": self._routes.target_sha256,
                "case_binding_sha256": spec.case_binding_sha256, "case_id": spec.case_id,
            })),
            response_status=response.status, response_complete=True,
            response_receipt_sha256=sha256_hex(canonical_json(client)),
        )
        return SglangReuseAFieldCaseOriginal(journal, capture)

    def send_tokenizer_control(self, request):
        if request != self._tokenizer_request:
            raise ValueError("SGLANG_REQ08_WIRE_TOKENIZER_CONTROL_INVALID")
        self._reserve("tokenizer")
        if isinstance(self._routes, Req08EnvironmentSGateway):
            ready = self._send("ready", headers={"Authorization": self._journal_authorization})
            self._preserve(self._receipt("ready", ready, case_id="tokenizer"))
            if (ready.status != 200 or not callable(self._authorize_start)
                    or self._authorize_start(self._routes, self._routes.qualify_ready(ready.body, self._expected)) is not True):
                raise ValueError("SGLANG_REQ08_CURRENT_READY_REQUIRED")
        body = canonical_json(request["body"])
        response = self._send("tokenizer", body=body, headers={})
        client = self._receipt("tokenizer", response, case_id="tokenizer",
                               request_body_sha256=sha256_hex(body))
        self._preserve(client)
        source = self._qualify_tokenizer(request=request, client_receipt=client)
        if type(source) is not str or not _HASH.fullmatch(source):
            raise ValueError("SGLANG_REQ08_WIRE_TOKENIZER_UNQUALIFIED")
        receipt = {
            "schema": "guard-sglang-owned-tokenizer-receipt/1",
            "version": self._scope["version"], "scope_sha256": request["scope_sha256"],
            "method": request["method"], "path": request["path"], "status": response.status,
            "request_body_sha256": sha256_hex(body), "response_body_sha256": sha256_hex(response.body),
            "response_bytes": len(response.body), "response_complete": True, "source_receipt_sha256": source,
        }
        fixture = token_fixture_from_original(response.body, self._scope, model_alias=self.model_alias,
                                              receipt=receipt, expected_engine_window=self._engine_window)
        self._field_plan = prepare_field_inputs(self._check, self._values, self._scope,
                                               model_alias=self.model_alias, token_fixture=fixture)
        return response.body, receipt


def prepare_req08_transport(store, plan_ref, side, target, observer, *, expected, engine_window, inference_authorization,
                            journal_authorization, qualify_gateway, qualify_tokenizer, preserve,
                            runner=None, opened_gateway=None, authorize_start=None, permit_relay=None):
    """Bind the transport to the sealed observer and four existing pod generations."""
    env, scopes = bound_req08_observation(store, plan_ref, side, observer)
    _, policy, _, check = _scope(store, plan_ref, side)
    if "req08_gateway" in target:
        from .req08_permit_relay import Req08PermitRelay

        if (type(opened_gateway) is not Req08EnvironmentSGateway or not callable(authorize_start)
                or type(permit_relay) is not Req08PermitRelay
                or opened_gateway.target_sha256 != sha256_hex(canonical_json(target))
                or opened_gateway.base.environment_ref != env.ref().model_dump(mode="json")):
            raise ValueError("SGLANG_REQ08_OPEN_ENV_S_GATEWAY_REQUIRED")
        routes = opened_gateway
    else:
        routes = KubernetesRoutesHTTP(target, env, runner=runner)
    base_digest = sha256_hex(canonical_json(routes.base.binding))
    if (target.get("lab") is not True
            or any(scope["target_sha256"] != routes.target_sha256 or scope["binding_sha256"] != base_digest
                   for scope in scopes.values())):
        raise ValueError("SGLANG_REQ08_WIRE_TARGET_CHANGED")
    return Req08KubernetesTransport(
        routes, scopes, check=check, values=policy.values[check.id], expected=expected, engine_window=engine_window,
        inference_authorization=inference_authorization,
        journal_authorization=journal_authorization, qualify_gateway=qualify_gateway,
        qualify_tokenizer=qualify_tokenizer, preserve=preserve, authorize_start=authorize_start, permit_relay=permit_relay,
    )
