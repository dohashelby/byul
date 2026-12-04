"""Compare saved strict Gateway normal controls to current owned workloads."""

from datetime import datetime, timezone
from pathlib import Path
import re

from guard.collectors.file import load_bounded_json
from guard.configuration import GATEWAY_ROUTE_CONTROL
from guard.models import DataOrigin, ExecStatus, canonical_json, sha256_hex, utcnow
from guard.runtime.bounded import strict_json
from guard.runtime.kubernetes_binding import validate_container_binding, verify_owned_pod
from guard.runtime.kubernetes_http import KubernetesBindingError, KubernetesHTTP, REQUEST_BINDING_PROFILE
from .base import DraftArtifact, EvidenceDraft, record_origin_ceiling
from .observation_contract import fingerprint
from .record_time import parse_record_time
from .sglang_gateway_audit import read_published

CHECKS = {"REQ-01": ("direct_route", "allowed_callers"), "REQ-03": ("role_route", "general_allowed_kinds"),
          "REQ-13": ("response_content", "allowed_response_fields")}
CONTROL_FILE = "gateway-route-control.json"
SCHEMA = "guard-kubernetes-strict-gateway-route-control/1"
CHAT = "POST /v1/chat/completions"
MANAGEMENT = "GET /api/*"
_SCOPE = "KUBERNETES_GATEWAY_ROUTE_CONTROL_SCOPE_INVALID"
_PINS = {"target_sha256", "session_sha256", "run_sha256", "producer_sha256", "gateway_status_sha256",
         "gateway_preparation_sha256", "journal_sha256", "record_sha256", "actor_sha256"}
_TOP_LEVEL_FIELD = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}")
_LEAF_FIELD = re.compile(r"[\x20-\x7e]{1,192}")


def validate_declaration(value):
    if (type(value) is not dict or value.keys() != {"path", "producer_sha256", "session"}
            or type(value["path"]) is not str or Path(value["path"]).name != CONTROL_FILE
            or not fingerprint(value["producer_sha256"])
            or type(value["session"]) is not str or re.fullmatch(r"[0-9a-f]{32}", value["session"]) is None):
        raise ValueError(_SCOPE)
    return value


def role_projection(value):
    if type(value) is not dict:
        raise ValueError(_SCOPE)
    rows = {}
    for route, expected in ((CHAT, "inference"), (MANAGEMENT, "viewer")):
        roles = value.get(route)
        if (type(roles) is not list or not 1 <= len(roles) <= 64 or expected not in roles
                or any(type(role) is not str or not re.fullmatch(r"[a-z][a-z0-9_-]{0,63}", role) for role in roles)
                or len(set(roles)) != len(roles)):
            raise ValueError(_SCOPE)
        rows[route] = sorted(roles)
    return rows


def validate_normal_response(value, *, model=None):
    pins = {"request_sha256", "response_body_sha256", "model_sha256"}
    if (type(value) is not dict or value.keys() != pins | {"status", "response_bytes", "top_level_fields", "leaf_fields"}
            or not all(fingerprint(value[key]) for key in pins)
            or type(value["status"]) is not int or value["status"] != 200
            or type(value["response_bytes"]) is not int or not 1 <= value["response_bytes"] <= 128 * 1024
            or model is not None and value["model_sha256"] != sha256_hex(model.encode('utf-8'))):
        raise ValueError(_SCOPE)
    for field, pattern in (("top_level_fields", _TOP_LEVEL_FIELD), ("leaf_fields", _LEAF_FIELD)):
        names = value[field]
        if (type(names) is not list or not 1 <= len(names) <= 128
                or any(type(name) is not str or not pattern.fullmatch(name) for name in names)
                or names != sorted(set(names))):
            raise ValueError(_SCOPE)
    return value


def normal_response_field_scope(response, allowed_fields):
    """Compare exact leaf names without expanding an operator's top-level policy.

    The existing snapshot observation keeps its top-level meaning. This separate
    projection exposes the leaf mismatch; it does not qualify the whole check.
    """
    validate_normal_response(response)
    if type(allowed_fields) is not list or any(type(field) is not str for field in allowed_fields):
        raise ValueError(_SCOPE)
    return {'leaf_fields_seen': response['leaf_fields'],
            'leaf_fields_not_permitted': sorted(set(response['leaf_fields']) - set(allowed_fields)),
            'policy_field_basis': 'exact-leaf', 'whole_response_scope_verified': False}


def validate_control(document, env, transport, declaration):
    fields = {"schema", "environment_ref", "data_origin", "gateway", "route_roles", "recorded_at"}
    fields |= _PINS
    if (type(document) is not dict or document.keys() - {"normal_response"} != fields
            or document["schema"] != SCHEMA or not all(fingerprint(document[key]) for key in _PINS)
            or document["environment_ref"] != env.ref().model_dump(mode="json")
            or document["data_origin"] not in {DataOrigin.EXAMPLE.value, DataOrigin.DECLARED.value}
            or (document["data_origin"] == DataOrigin.EXAMPLE.value) != (env.data_origin == DataOrigin.EXAMPLE)
            or document["target_sha256"] != transport.target_sha256
            or document["producer_sha256"] != declaration["producer_sha256"]
            or document["session_sha256"] != sha256_hex(declaration["session"].encode("ascii"))
            or document["run_sha256"] != sha256_hex(transport.binding["run_id"].encode())
            or document["route_roles"] != role_projection(document["route_roles"])):
        raise ValueError(_SCOPE)
    if "normal_response" in document:
        validate_normal_response(document["normal_response"], model=transport.api_model)
    gateway = document["gateway"]
    validate_container_binding(gateway)
    engine = transport.binding["engine"]
    if (gateway["container"] != "gateway" or any(gateway[key] != engine[key] for key in ("namespace", "namespace_uid"))
            or any(gateway[key] == transport.binding[role][key] for role in ("engine", "probe")
                   for key in ("pod_uid", "container_id", "pod_ip"))
            or not max(parse_record_time(gateway["started_at"]), parse_record_time(engine["started_at"])) <=
                   parse_record_time(document["recorded_at"]) <= datetime.now(timezone.utc)):
        raise ValueError(_SCOPE)
    return gateway


class KubernetesGatewayRouteControlExecutor:
    version = "0.1.0+k8s-strict-gateway-control"

    def __init__(self, name, cfg, *, runner=None, environ=None, expected_target_sha256=None):
        self.name, self.cfg, self.runner, self.target_sha = name, cfg, runner, expected_target_sha256

    def validate_policy(self, check, values):
        executor, key = CHECKS.get(check.id, (None, None))
        policy = values.get(key) if type(values) is dict else None
        if (check.executor != self.name or executor != self.name or check.id != "REQ-13" and check.route_scope is None
                or type(self.cfg) is not dict
                or set(self.cfg) - {"target", GATEWAY_ROUTE_CONTROL, "kubectl_binary", "max_duration_seconds"}
                or type(self.cfg.get("target")) is not str or not self.cfg["target"]
                or type(policy) is not list or any(type(item) is not str for item in policy)):
            raise ValueError(_SCOPE)
        validate_declaration(self.cfg.get(GATEWAY_ROUTE_CONTROL))
        if check.id == "REQ-13":
            from .response_content import ResponseContentExecutor

            ResponseContentExecutor({}).validate_policy(check, values)
            if (values["required_targets"] != ["gateway"]
                    or any(not _TOP_LEVEL_FIELD.fullmatch(field) for field in policy)):
                raise ValueError(_SCOPE)

    def run(self, check, env, values, adapter, workdir):
        self.validate_policy(check, values)
        started = utcnow()
        declaration = self.cfg[GATEWAY_ROUTE_CONTROL]
        try:
            target = load_bounded_json(self.cfg["target"])
            if (type(target) is not dict or target.get("lab") is not False or not fingerprint(self.target_sha)
                    or sha256_hex(canonical_json(target)) != self.target_sha):
                raise ValueError
            transport = KubernetesHTTP(target, env, duration=self.cfg.get("max_duration_seconds", 30),
                binary=self.cfg.get("kubectl_binary", "kubectl"), runner=self.runner, profile=REQUEST_BINDING_PROFILE)
        except (KubernetesBindingError, OSError, TypeError, ValueError):
            raise ValueError("KUBERNETES_GATEWAY_ROUTE_CONTROL_TARGET_UNVERIFIED") from None

        evidence = None
        diagnostic = None
        try:
            raw = read_published(declaration["path"], transport, pending_code="GATEWAY_ROUTE_CONTROL_NOT_PUBLISHED")
            document = strict_json(raw, limit=65536)
            gateway = validate_control(document, env, transport, declaration)
            if check.id == "REQ-13" and "normal_response" not in document:
                raise ValueError(_SCOPE)
            transport._verify(capture_snapshot=True)
            namespace = transport._call(["get", "namespace", gateway["namespace"], "-o", "json"])
            pod = transport._call(["--namespace=" + gateway["namespace"], "get", "pod", gateway["pod"], "-o", "json"])
            owner = pod["metadata"].get("labels", {}).get("guard.run")
            if (namespace.get("kind") != "Namespace" or namespace["metadata"].get("name") != gateway["namespace"]
                    or pod.get("kind") != "Pod" or owner not in {None, transport.binding["run_id"]}
                    or pod["spec"].get("serviceAccountName") != "gateway"
                    or pod["spec"].get("automountServiceAccountToken") is not False):
                raise ValueError(_SCOPE)
            verify_owned_pod(pod, namespace["metadata"], gateway, owner)
            transport._verify(capture_snapshot=True)
            evidence = {**{key: document[key] for key in _PINS}, "receipt_sha256": sha256_hex(raw),
                        "gateway_owner_sha256": sha256_hex(canonical_json(gateway)), "recorded_at": document["recorded_at"],
                        "route_roles": document["route_roles"], "normal_chat_http_status": 200}
            if check.id == "REQ-13":
                evidence["normal_response"] = document["normal_response"]
                evidence["response_field_scope"] = "top_level"
                evidence["leaf_field_scope"] = normal_response_field_scope(
                    document["normal_response"], values['allowed_response_fields'])
        except (KubernetesBindingError, OSError, KeyError, TypeError, ValueError):
            diagnostic = "KUBERNETES_GATEWAY_ROUTE_CONTROL_UNAVAILABLE"
        cleanup = list(transport.report()["cleanup_errors"])
        artifacts = []
        path = Path(workdir) / "gateway_route_control.json"
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("xb") as stream:
                stream.write(canonical_json({"evidence": evidence if not cleanup else None, "diagnostic": diagnostic,
                    "direct_access_verified": False, "negative_role_control_verified": False,
                    "actual_handler_scope_verified": False}))
            artifacts.append(DraftArtifact(name=path.name, path=path, collector=f"{self.name}/{self.version}"))
        except OSError:
            cleanup.append("KUBERNETES_GATEWAY_ROUTE_CONTROL_ARTIFACT_UNAVAILABLE")

        observations = {"gateway_outcomes": {"value": {CHAT: 200}, "collected": True}} if (
            check.id == "REQ-01" and evidence and not cleanup) else {}
        error = "KUBERNETES_GATEWAY_ROUTE_CONTROL_CAPTURE_INCOMPLETE" if cleanup else None
        if check.id == "REQ-13":
            complete = evidence is not None and not cleanup
            gaps = ["safe_errors", "forbidden_options", "private_context", "after_control"]
            observations = {"response_coverage_complete": {"value": False, "collected": True},
                            "response_coverage_gaps": {"value": gaps if complete else ["normal_capture", *gaps], "collected": True}}
            if complete:
                field_scope = evidence['leaf_field_scope']
                observations.update({"response_cases_tested": {"value": ["gateway:normal"], "collected": True},
                                     "response_targets_tested": {"value": ["gateway"], "collected": True},
                                     "response_leaf_fields_seen": {"value": field_scope['leaf_fields_seen'], "collected": True},
                                     "response_leaf_fields_not_permitted": {"value": field_scope['leaf_fields_not_permitted'], "collected": True},
                                     "response_fields_seen": {"value": evidence["normal_response"]["top_level_fields"],
                                                              "collected": True}})
            else:
                error = error or "KUBERNETES_GATEWAY_NORMAL_RESPONSE_UNAVAILABLE"
        return EvidenceDraft(status=ExecStatus.ABORTED if error else ExecStatus.COMPLETED,
            data_origin=record_origin_ceiling(env.data_origin, local_example=(
                transport.process_observation_origin == DataOrigin.EXAMPLE.value)),
            normal_control={"attempted": False, "succeeded": None},
            challenges=[{"step": step, "attempted": False} for step in check.challenge_steps],
            observations=observations, artifacts=artifacts, cleanup_errors=cleanup,
            abort_reason=error,
            config={"target_sha256": self.target_sha, "producer_sha256": declaration["producer_sha256"]},
            started_at=started, finished_at=utcnow())
