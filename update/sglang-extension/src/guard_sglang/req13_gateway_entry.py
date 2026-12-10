"""Isolated REQ-13 test Gateway entrypoint with a response delivery boundary.

The ordinary Runtime CLI and GatewayApp remain unchanged. This entrypoint is
selected only by the dedicated SGLang REQ-13 Pod, after its source is pinned.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import signal
import sys
import threading


_SOURCE = Path("/guard-req13/req13_response_boundary.py")
_HASH = re.compile(r"[0-9a-f]{64}\Z")


def _load_boundary():
    expected = os.environ.get("REQ13_BOUNDARY_SHA256", "")
    if not _HASH.fullmatch(expected) or hashlib.sha256(_SOURCE.read_bytes()).hexdigest() != expected:
        raise ValueError("REQ13_GATEWAY_BOUNDARY_SOURCE_CHANGED")
    spec = importlib.util.spec_from_file_location("_req13_owned_response_boundary", _SOURCE)
    if spec is None or spec.loader is None:
        raise ValueError("REQ13_GATEWAY_BOUNDARY_SOURCE_UNAVAILABLE")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class _Audit:
    def __init__(self, directory):
        self.path = Path(directory) / "req13-delivery-boundary.jsonl"
        self.lock = threading.Lock()

    def append(self, request_id, receipt):
        if type(request_id) is not str or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", request_id):
            raise ValueError("REQ13_GATEWAY_REQUEST_ID_INVALID")
        line = json.dumps({"request_id_sha256": hashlib.sha256(request_id.encode()).hexdigest(),
                           **receipt}, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode() + b"\n"
        with self.lock:
            fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0), 0o600)
            try:
                if os.name == "posix" and os.fstat(fd).st_mode & 0o077:
                    raise ValueError("REQ13_GATEWAY_AUDIT_PERMISSIONS_INVALID")
                if os.write(fd, line) != len(line):
                    raise OSError("REQ13_GATEWAY_AUDIT_WRITE_INCOMPLETE")
                os.fsync(fd)
            finally:
                os.close(fd)


class _BoundRelay:
    def __init__(self, original, boundary, audit):
        self.original, self.boundary, self.audit = original, boundary, audit

    def __getattr__(self, name):
        return getattr(self.original, name)

    def relay(self, request_id, document, allowed, **kwargs):
        from serving_runtime.gateway.relay import engine_error

        decision, raw = self.original.relay(request_id, document, allowed, **kwargs)
        if raw is None:
            return decision, raw
        try:
            projected, receipt = self.boundary.project_req13_response(raw, status=200)
            self.audit.append(request_id, receipt)
        except (OSError, ValueError, TypeError):
            return engine_error(502, "REQ13_RESPONSE_BOUNDARY", "response boundary rejected backend reply", allowed), None
        return decision, projected

    def relay_stream(self, response, request_id, document, allowed, started_at, on_response_started, **kwargs):
        from serving_runtime.gateway.relay import engine_error

        decision = engine_error(400, "REQ13_STREAM_UNSUPPORTED", "streaming is disabled for this trial", allowed)
        return decision, "REQ13_STREAM_UNSUPPORTED", False


class _BoundIO:
    def __init__(self, original, boundary, audit):
        self.original, self.boundary, self.audit = original, boundary, audit

    def __getattr__(self, name):
        return getattr(self.original, name)

    def send_error_decision(self, decision, request_id, *, close_connection=False, extra_headers=None):
        status = decision.http_status
        code = decision.reason_code
        if type(code) is not str or not re.fullmatch(r"[A-Z][A-Z0-9_]{0,63}", code):
            code = "REQUEST_REJECTED"
        raw = json.dumps({"error": {"code": code, "message": decision.message,
                                   "result": decision.result, "source": decision.source,
                                   "request_id": request_id}}, separators=(",", ":")).encode()
        if status in (400, 413, 422):
            projected, receipt = self.boundary.project_req13_response(raw, status=status)
        else:
            projected = b'{"error":{"code":"REQUEST_REJECTED","message":"request rejected"}}'
            receipt = {"schema": "guard-sglang-req13-delivery-boundary/1", "status": status,
                       "source_sha256": hashlib.sha256(raw).hexdigest(),
                       "delivered_sha256": hashlib.sha256(projected).hexdigest(),
                       "source_leaf_names": [], "delivered_leaf_names": ["error.code", "error.message"],
                       "removed_leaf_names": [], "values_logged": False}
        self.audit.append(request_id, receipt)
        sender = getattr(self.original, "_send", None)
        if not callable(sender) or type(self.original).__module__ != "serving_runtime.gateway.http_handler":
            raise ValueError("REQ13_GATEWAY_RESPONSE_ABI_CHANGED")
        sender(status, "application/json; charset=utf-8", projected, request_id=request_id,
               close_connection=close_connection, extra_headers=extra_headers)


class _BoundFlow:
    def __init__(self, original, boundary, audit):
        self.original, self.boundary, self.audit = original, boundary, audit

    def __getattr__(self, name):
        return getattr(self.original, name)

    def chat(self, response, request_id):
        owned_response = _BoundIO(response, self.boundary, self.audit)
        return self.original.chat(owned_response, request_id)

    def completions(self, response, request_id):
        owned_response = _BoundIO(response, self.boundary, self.audit)
        return self.original.completions(owned_response, request_id)


def original_selected_handler(response, caller, request_id, route):
    """Return the exact original instance from this owned wrapper's active frame.

    The source-pinned observer still checks the original Runtime Handler type,
    POST and transport frames, and the connection on that instance.
    """
    if type(response) is not _BoundIO:
        return None
    method = {"POST /v1/chat/completions": _BoundFlow.chat,
              "POST /v1/completions": _BoundFlow.completions}.get(route)
    if method is None:
        return None
    original = object.__getattribute__(response, "__dict__").get("original")
    for _ in range(24):
        if caller is None:
            break
        if caller.f_code is method.__code__:
            values = caller.f_locals
            if (type(values.get("self")) is _BoundFlow and values.get("owned_response") is response
                    and values.get("response") is original and values.get("request_id") == request_id):
                return original
            break
        caller = caller.f_back
    return None


def make_gateway_class(base, boundary):
    class OwnedReq13Gateway(base):
        def _init_clients(self, config):
            super()._init_clients(config)
            self._req13_audit = _Audit(config.data_dir)
            self._relay = _BoundRelay(self._relay, boundary, self._req13_audit)

        def _init_request_flow_and_retention(self, config):
            super()._init_request_flow_and_retention(config)
            self._request_flow = _BoundFlow(self._request_flow, boundary, self._req13_audit)

    return OwnedReq13Gateway


def _config_from_cli(arguments):
    from serving_runtime.cli import build_parser
    from serving_runtime.cli import mvp as mvp_cli
    from serving_runtime.config.config import MVPConfig
    from serving_runtime.config.node_config import apply_node_defaults
    from serving_runtime.policy.policy_bundle import verify_policy_bundle

    if not arguments or arguments[0] != "mvp":
        raise ValueError("REQ13_GATEWAY_MVP_COMMAND_REQUIRED")
    parser = build_parser()
    apply_node_defaults(parser._command_parsers["mvp"], arguments[1:])
    args = parser.parse_args(arguments)
    mvp_cli._check_conflicts(args, parser)
    if args.backend != "sglang" or args.policy_bundle is None:
        raise ValueError("REQ13_GATEWAY_SGLANG_BUNDLE_REQUIRED")
    options = mvp_cli._options_from_args(args)
    if args.data_dir is not None:
        options["data_dir"] = args.data_dir
    bundle = verify_policy_bundle(args.policy_bundle)
    return MVPConfig, options, bundle, args


def main(arguments=None):
    from serving_runtime.gateway.app import GatewayApp, load_policy

    boundary = _load_boundary()
    Config, options, bundle, args = _config_from_cli(sys.argv[1:] if arguments is None else arguments)
    with bundle.materialized_files() as role_paths:
        bundle_options, bundle_status = bundle.mvp_options(tuple(args.observation_feed), role_paths=role_paths)
        options.update(bundle_options)
        options["policy_bundle"] = bundle_status
        config = Config(**options)
        if config.host != "127.0.0.1":
            raise ValueError("REQ13_GATEWAY_LOOPBACK_REQUIRED")
        gateway = make_gateway_class(GatewayApp, boundary)(config, load_policy(config.policy_path))
        try:
            gateway.start()
            signal.signal(signal.SIGTERM, lambda *_: (_ for _ in ()).throw(SystemExit(143)))
            threading.Event().wait()
        finally:
            gateway.stop()


if __name__ == "__main__":
    main()
