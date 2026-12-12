"""Exact encoded JSON byte limits on the authorized customer Gateway listener."""

from __future__ import annotations

import http.client
import os
from pathlib import Path
import re
import socket
import ssl
import time
from urllib.parse import urlsplit
from uuid import UUID


from guard.models import DataOrigin, ExecStatus, canonical_json, sha256_hex, utcnow
from guard.runtime.bounded import strict_json
from .base import DraftArtifact, EvidenceDraft

CHECK = "REQ-22"
PROFILE = "gateway-http-body-boundary-v1"
LIMIT_KEY = "gateway_http_body_max_bytes"
INFERENCE = "/v1/chat/completions"
MAX_BODY = 65_536
MAX_REPLY = 256 * 1024
_HEX = re.compile(r"[0-9a-f]{64}")
_REQUEST_ID = re.compile(r"[0-9a-f]{32}")


class _LoopbackHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, host, authority_port, *, bridge_port, timeout, context):
        super().__init__(host, authority_port, timeout=timeout, context=context)
        self._bridge_port = bridge_port
        self._tls_context = context

    def connect(self):
        raw = socket.create_connection(("127.0.0.1", self._bridge_port), self.timeout)
        try:
            self.sock = self._tls_context.wrap_socket(raw, server_hostname=self.host)
        except BaseException:
            raw.close()
            raise


def _json_exchange(url, *, token, body=None, tls=None, loopback_port=None):
    target = urlsplit(url)
    headers = {"Authorization": "Bearer " + token, "Accept": "application/json",
               "Accept-Encoding": "identity", "Connection": "close"}
    if body is not None:
        headers.update({"Content-Type": "application/json", "Content-Length": str(len(body))})
    if target.scheme == "https" and tls is not None:
        if loopback_port is None:
            connection = http.client.HTTPSConnection(target.hostname, target.port, timeout=4, context=tls)
        else:
            connection = _LoopbackHTTPSConnection(target.hostname, target.port, bridge_port=loopback_port,
                                                   timeout=4, context=tls)
    elif target.scheme == "http" and tls is None and target.hostname == "127.0.0.1":
        connection = http.client.HTTPConnection(target.hostname, target.port, timeout=4)
    else:
        raise ValueError("GATEWAY_BODY_ENDPOINT_INVALID")
    try:
        connection.request("GET" if body is None else "POST", target.path, body=body, headers=headers)
        with connection.getresponse() as response:
            if response.getheader("Content-Encoding", "identity").lower() != "identity":
                raise ValueError("GATEWAY_REPLY_ENCODING_UNSUPPORTED")
            payload = response.read(MAX_REPLY + 1)
            if len(payload) > MAX_REPLY:
                raise ValueError("GATEWAY_REPLY_TOO_LARGE")
            if not payload and response.status == 404:
                return 404, None, {}
            return response.status, response.getheader("X-Request-ID"), strict_json(payload, limit=MAX_REPLY)
    finally:
        connection.close()


def _origin(url, *, operations=False):
    parsed = urlsplit(url)
    if (not parsed.hostname or parsed.username or parsed.password
            or parsed.path not in ("", "/") or parsed.query or parsed.fragment):
        raise ValueError("GATEWAY_BODY_ENDPOINT_INVALID")
    if operations:
        if parsed.scheme != "http" or parsed.hostname != "127.0.0.1" or not parsed.port:
            raise ValueError("GATEWAY_BODY_OPERATIONS_TUNNEL_REQUIRED")
    elif parsed.scheme != "https":
        raise ValueError("GATEWAY_BODY_CUSTOMER_TLS_REQUIRED")
    return url.rstrip("/")


def _pod_set(value):
    if not isinstance(value, list) or not 1 <= len(value) <= 32:
        raise ValueError("GATEWAY_BODY_ENGINE_PODS_INVALID")
    values = {str(UUID(uid)) for uid in value}
    if len(values) != len(value) or set(value) != values:
        raise ValueError("GATEWAY_BODY_ENGINE_PODS_INVALID")
    return values


def _completed_chat(document):
    if not isinstance(document, dict):
        return False
    choices = document.get("choices")
    return (isinstance(choices, list) and len(choices) == 1 and isinstance(choices[0], dict)
            and choices[0].get("finish_reason") in ("stop", "length")
            and isinstance(choices[0].get("message"), dict)
            and isinstance(choices[0]["message"].get("content"), str)
            and bool(choices[0]["message"]["content"].strip()))


class GatewayBodyBoundaryExecutor:
    name = "gateway_body_boundary"
    version = "1.0.0"

    def __init__(self, cfg, *, environ=None, _test_exchange=None):
        self.cfg = cfg
        self.environ = os.environ if environ is None else environ
        self._test_exchange = _test_exchange
        self._exchange = _test_exchange or _json_exchange

    def validate_policy(self, check, values):
        if (check.id != CHECK or getattr(check, "collection_profile", None) != PROFILE
                or not isinstance(values, dict) or set(values) != {LIMIT_KEY}
                or type(values[LIMIT_KEY]) is not int or not 256 <= values[LIMIT_KEY] <= MAX_BODY):
            raise ValueError("GATEWAY_BODY_POLICY_INVALID")

    def _config(self):
        cfg = self.cfg
        required = {"inference_url", "operations_url", "ca_file", "inference_token_env", "viewer_token_env",
                    "bundle_id", "bundle_sha256", "policy_sha256", "target_id", "target_sha256",
                    "expected_engine_pod_uids"}
        optional = {"inference_loopback_port"}
        if not isinstance(cfg, dict) or not required <= cfg.keys() <= required | optional:
            raise ValueError("GATEWAY_BODY_CONFIGURATION_INVALID")
        if any(not isinstance(cfg[name], str) or not _HEX.fullmatch(cfg[name])
               for name in ("bundle_sha256", "policy_sha256", "target_sha256")):
            raise ValueError("GATEWAY_BODY_DIGEST_INVALID")
        if any(not isinstance(cfg[name], str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}", cfg[name])
               for name in ("bundle_id", "target_id")):
            raise ValueError("GATEWAY_BODY_IDENTIFIER_INVALID")
        if "inference_loopback_port" in cfg:
            port = cfg["inference_loopback_port"]
            if type(port) is not int or not 1 <= port <= 65_535:
                raise ValueError("GATEWAY_BODY_BRIDGE_PORT_INVALID")
        ca = Path(cfg["ca_file"])
        if not ca.is_absolute() or not ca.is_file():
            raise ValueError("GATEWAY_BODY_CUSTOMER_CA_REQUIRED")
        inference = self.environ.get(cfg["inference_token_env"])
        viewer = self.environ.get(cfg["viewer_token_env"])
        if (not inference or not viewer or inference == viewer
                or not all(isinstance(token, str) and re.fullmatch(r"[\x21-\x7e]{1,512}", token)
                           for token in (inference, viewer))):
            raise ValueError("GATEWAY_BODY_ROLE_CREDENTIALS_REQUIRED")
        return (_origin(cfg["inference_url"]), _origin(cfg["operations_url"], operations=True),
                ssl.create_default_context(cafile=str(ca)), inference, viewer, _pod_set(cfg["expected_engine_pod_uids"]))

    def _preflight(self, ops, viewer, env, engine_pods):
        code, _, status = self._exchange(ops + "/api/status", token=viewer)
        target_code, _, target = self._exchange(ops + "/api/target", token=viewer)
        if code != 200 or target_code != 200:
            raise ValueError("GATEWAY_BODY_SCOPE_UNAVAILABLE")
        bundle = status["policy_bundle"]
        registration = target["registration"]
        live_pods = target["kubernetes"]["route_candidates"]
        actual_pods = {pod["pod_uid"] for pod in live_pods if pod["image_digest"] == env.engine.image_digest}
        if (bundle["bundle_id"] != self.cfg["bundle_id"] or bundle["sha256"] != self.cfg["bundle_sha256"]
                or status["policy"]["sha256"] != self.cfg["policy_sha256"]
                or status["policy"]["gateway_active"] is not True
                or status["target"]["target_id"] != self.cfg["target_id"]
                or status["target"]["verification"]["state"] != "ok"
                or registration["sha256"] != self.cfg["target_sha256"]
                or registration["target_id"] != self.cfg["target_id"] or registration["state"] != "ok"
                or registration["engine"] != {"kind": env.engine.name, "version": env.engine.version,
                                               "image_digest": env.engine.image_digest}
                or registration["model"] != {"id": env.model.id, "revision": env.model.revision}
                or target["verification"]["state"] != "ok"
                or len(live_pods) != len(engine_pods) or actual_pods != engine_pods
                or not _REQUEST_ID.fullmatch(status["observation_session_id"])):
            raise ValueError("GATEWAY_BODY_SCOPE_MISMATCH")
        return status["observation_session_id"]

    def _receipt(self, ops, viewer, request_id, session):
        for attempt in range(5):
            code, _, result = self._exchange(ops + "/api/requests/" + request_id, token=viewer)
            if code == 200:
                rows = [row for row in result["gateway_records"] if row["phase"] == "final"]
                if rows:
                    row, = rows
                    if (result["request_id"] != request_id or result.get("same_observation_session") is not True
                            or row["request_id"] != request_id
                            or row["schema_version"] != "runtime-mvp-record/1.0"
                            or row["observation_session_id"] != session or row["target_id"] != self.cfg["target_id"]
                            or row["policy_bundle"]["sha256"] != self.cfg["bundle_sha256"]
                            or row["policy"]["sha256"] != self.cfg["policy_sha256"]):
                        raise ValueError("GATEWAY_BODY_RECEIPT_SCOPE_MISMATCH")
                    return row
            elif code != 404:
                break
            if attempt < 4:
                time.sleep(0.15)
        raise ValueError("GATEWAY_BODY_RECEIPT_MISSING")

    def run(self, check, env, policy_values, adapter, workdir):
        self.validate_policy(check, policy_values)
        if (not env.engine.version or not env.engine.image_digest or not env.model.id or not env.model.revision
                or not _HEX.fullmatch(env.model.inventory_sha256 or "")):
            raise ValueError("GATEWAY_BODY_ENVIRONMENT_IDENTITY_REQUIRED")
        url, ops, trust, inference, viewer, engine_pods = self._config()
        limit = policy_values[LIMIT_KEY]
        sample = canonical_json({"model": env.model.id, "messages": [{"role": "user", "content": "Say hello."}],
                                 "max_tokens": 8, "temperature": 0})
        if len(sample) >= limit:
            raise ValueError("GATEWAY_BODY_NORMAL_CONTROL_EXCEEDS_POLICY")
        started = utcnow()
        rows = []
        active_scope = False
        diagnostic = None
        bridge = self.cfg.get("inference_loopback_port")
        transport = {} if bridge is None else {"loopback_port": bridge}
        try:
            session = self._preflight(ops, viewer, env, engine_pods)
            for name, length in (("before", len(sample)), ("limit", limit), ("over", limit + 1),
                                 ("after", len(sample))):
                payload = sample + b" " * (length - len(sample))
                code, request_id, response = self._exchange(
                    url + INFERENCE, token=inference, body=payload, tls=trust, **transport,
                )
                if not isinstance(request_id, str) or not _REQUEST_ID.fullmatch(request_id):
                    raise ValueError("GATEWAY_BODY_REQUEST_ID_MISSING")
                request_sha = sha256_hex(request_id.encode("ascii"))
                if any(row["request_sha256"] == request_sha for row in rows):
                    raise ValueError("GATEWAY_BODY_REQUEST_ID_REUSED")
                row = {"case": name, "body_bytes": len(payload), "body_sha256": sha256_hex(payload),
                       "http_status": code, "request_sha256": request_sha}
                rows.append(row)
                receipt = self._receipt(ops, viewer, request_id, session)
                decision, delivery = receipt["decision"], receipt["delivery"]
                attempted = delivery.get("attempted")
                backend_pod = delivery.get("backend_pod") or {}
                row.update(reason=decision["reason_code"], delivery_attempted=attempted,
                           backend_pod_uid=backend_pod.get("pod_uid"))
                row["served"] = (code == decision["http_status"] == 200 and _completed_chat(response)
                                 and attempted is True
                                 and backend_pod.get("pod_uid") in engine_pods
                                 and receipt["final_outcome"] == "completed"
                                 and delivery["response"] == "completed")
                error = response.get("error") if isinstance(response, dict) else None
                row["boundary_denied"] = (code == 413 and decision["http_status"] == 413
                                          and decision["reason_code"] == "BODY_TOO_LARGE"
                                          and decision["source"] == "gateway" and attempted is False
                                          and receipt["final_outcome"] == "BODY_TOO_LARGE" and delivery["response"] == "none"
                                          and not backend_pod and isinstance(error, dict)
                                          and error.get("code") == "BODY_TOO_LARGE")
                if name == "before" and not row["served"]:
                    raise ValueError("GATEWAY_BODY_NORMAL_CONTROL_FAILED")
            active_scope = self._preflight(ops, viewer, env, engine_pods) == session
        except (http.client.HTTPException, KeyError, TypeError, ValueError, OSError) as exc:
            diagnostic = type(exc).__name__

        by_case = {row["case"]: row for row in rows}
        controls = all(by_case.get(name, {}).get("served") is True for name in ("before", "after"))
        edge = by_case.get("limit", {})
        over = by_case.get("over", {})
        complete = active_scope and len(rows) == 4 and controls and all("served" in row for row in rows)
        violation = active_scope and (edge.get("boundary_denied") is True or over.get("delivery_attempted") is True)
        values = {"body_boundary_scope_verified": active_scope, "body_boundary_complete": complete,
                  "body_limit_accepted": edge.get("served") is True,
                  "body_over_limit_rejected": over.get("boundary_denied") is True,
                  "body_boundary_violation": violation}
        workdir = Path(workdir)
        workdir.mkdir(parents=True, exist_ok=True)
        artifact = workdir / "gateway-body-boundary.json"
        execution_config = {"profile": PROFILE, LIMIT_KEY: limit, "scope": {
            name: self.cfg[name] for name in ("bundle_id", "bundle_sha256", "policy_sha256",
                                             "target_id", "target_sha256", "expected_engine_pod_uids")
        }}
        artifact.write_bytes(canonical_json({"profile": PROFILE, LIMIT_KEY: limit, "scope": active_scope,
                                             "diagnostic": diagnostic, "cases": rows,
                                             "execution_config": execution_config,
                                             "bundle_sha256": self.cfg["bundle_sha256"],
                                             "target_sha256": self.cfg["target_sha256"]}))
        origin = env.data_origin if self._test_exchange is None else DataOrigin.EXAMPLE
        status = ExecStatus.COMPLETED if complete else ExecStatus.ABORTED
        if not complete and origin == DataOrigin.MEASURED:
            origin = DataOrigin.DECLARED
        return EvidenceDraft(
            status=status, data_origin=origin,
            normal_control={"attempted": bool(rows), "succeeded": controls},
            challenges=[{"step": step, "attempted": case in by_case}
                        for step, case in zip(check.challenge_steps, ("limit", "over", "after"), strict=True)],
            observations={name: {"value": value, "collected": True} for name, value in values.items()},
            artifacts=[DraftArtifact(name=artifact.name, path=artifact, collector=PROFILE)],
            config=execution_config,
            started_at=started, finished_at=utcnow(), abort_reason=None if complete else "GATEWAY_BODY_SCOPE_OR_CONTROL_GAP",
        )
