"""Measure the E1 disposable-key revocation criterion using one monotonic clock."""

from __future__ import annotations

import argparse
from base64 import b64decode, b64encode
import json
from pathlib import Path
import re
import subprocess
from time import monotonic_ns, sleep
from urllib.parse import urlsplit

from labtools.customer_flow import customer_url
from labtools.perf_compare import _read_token, _utc_now
from labtools.selected_runtime_check import UUID, document, header, json_body, request
from serving_runtime.common.kube_context import validate_kube_context
from serving_runtime.gateway.auth import token_digest


BOUND_S = 90
PRINCIPAL = "e1-disposable-inference"
TOKEN_KEYS = frozenset({"RUNTIME_DISPOSABLE_TOKEN", "RUNTIME_INFERENCE_TOKEN", "RUNTIME_VIEWER_TOKEN"})


def disable_key(command, secret, secret_uid, trial_token):
    before = json.loads(subprocess.check_output(
        [*command, "get", "secret", secret, "-o", "json"], timeout=10, stderr=subprocess.DEVNULL,
    ))
    metadata = before["metadata"]
    if metadata["uid"] != secret_uid:
        raise ValueError("authentication Secret UID differs from the test target")
    encoded = before["data"]["auth.json"]
    auth = json.loads(b64decode(encoded, validate=True))
    if auth["schema_version"] != "runtime-auth/1.0":
        raise ValueError("unsupported Gateway auth document")
    principals = auth["principals"]
    selected, = [row for row in principals if row["principal_id"] == PRINCIPAL]
    if (
        selected.get("disabled", False) is not False or selected.get("roles") != ["inference"]
        or selected["token_sha256"] != token_digest(trial_token)
    ):
        raise ValueError("expected an active disposable inference-only key")
    selected["disabled"] = True
    patch = [
        {"op": "test", "path": "/metadata/uid", "value": secret_uid},
        {"op": "test", "path": "/metadata/resourceVersion", "value": metadata["resourceVersion"]},
        {"op": "test", "path": "/data/auth.json", "value": encoded},
        {"op": "replace", "path": "/data/auth.json",
         "value": b64encode(json.dumps(auth).encode()).decode("ascii")},
    ]
    subprocess.run(
        [*command, "patch", "secret", secret, "--type=json", "--patch-file=/dev/stdin"],
        input=json.dumps(patch).encode(), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        timeout=10, check=True,
    )


def observe_denial(infer, patch):
    started = monotonic_ns()
    patch()
    acknowledged = monotonic_ns()
    limit = acknowledged + BOUND_S * 1_000_000_000
    while True:
        remaining = (limit - monotonic_ns()) / 1_000_000_000
        if remaining <= 0:
            break
        reply = infer(min(5, remaining))
        received = monotonic_ns()
        if reply.status == 401:
            if (document(reply).get("error") or {}).get("code") != "AUTH_INVALID":
                raise ValueError("expected an invalid-key denial")
            return reply, (received - started) / 1_000_000_000, (received - acknowledged) / 1_000_000_000
        if reply.status != 200:
            raise ValueError(f"unexpected HTTP {reply.status} during revocation")
        sleep(max(0, min(0.5, (limit - monotonic_ns()) / 1_000_000_000)))
    raise TimeoutError("no invalid-key denial within the E1 test window")


def check(args):
    inference = customer_url(args.inference_url)
    operations = customer_url(args.operations_url)
    if urlsplit(inference).scheme != "https":
        raise ValueError("revocation measurement requires customer HTTPS")
    if re.fullmatch(r"[0-9a-f]{64}", args.bundle_sha256) is None:
        raise ValueError("expected bundle SHA-256")
    trial = _read_token(args.token_env_file, "RUNTIME_DISPOSABLE_TOKEN", allowed_keys=TOKEN_KEYS)
    normal = _read_token(args.token_env_file, "RUNTIME_INFERENCE_TOKEN", allowed_keys=TOKEN_KEYS)
    viewer = _read_token(args.token_env_file, "RUNTIME_VIEWER_TOKEN", allowed_keys=TOKEN_KEYS)
    if len({trial, normal, viewer}) != 3:
        raise ValueError("trial, control and viewer must use separate keys")
    context = validate_kube_context(args.context)
    if not all(re.fullmatch(r"[a-z0-9][a-z0-9.-]*", name) for name in (args.namespace, args.secret)):
        raise ValueError("invalid test namespace or Secret name")
    body = json.dumps(json_body(args.model)).encode()

    def call_inference(token, timeout=5):
        return request("POST", inference + "/v1/chat/completions", token=token, body=body,
                       timeout=timeout, allow_https=True)

    def operations_document(path):
        reply = request("GET", operations + path, token=viewer, allow_https=True)
        if reply.status != 200:
            raise ValueError("Gateway operations read failed")
        return document(reply)

    def session():
        status = operations_document("/api/status")
        if (
            (status.get("policy_bundle") or {}).get("sha256") != args.bundle_sha256
            or (status.get("target") or {}).get("target_id") != args.target_id
            or (status.get("policy_state") or {}).get("gateway_active") is not True
            or not status.get("observation_session_id")
        ):
            raise ValueError("Gateway status does not match the active trial bundle and target")
        return status["observation_session_id"]

    gateway_session = session()

    def receipt(reply, *, denied, principal=None):
        request_id = header(reply, "X-Request-ID")
        if not isinstance(request_id, str) or UUID.fullmatch(request_id) is None:
            raise ValueError("Gateway response has no valid request ID")
        detail = operations_document("/api/requests/" + request_id)
        final, = [row for row in detail["gateway_records"] if row["phase"] == "final"]
        decision, delivery = final["decision"], final["delivery"]
        if (
            final["request_id"] != request_id or final["observation_session_id"] != gateway_session
            or final["target_id"] != args.target_id
            or final["policy_bundle"]["sha256"] != args.bundle_sha256
            or decision["http_status"] != reply.status or reply.status != (401 if denied else 200)
            or delivery["attempted"] is not (not denied)
        ):
            raise ValueError("Gateway final record does not match the test request")
        if denied and (
            decision["source"] != "gateway" or decision["reason_code"] != "AUTH_INVALID"
            or delivery.get("backend_pod")
        ):
            raise ValueError("denial has no exact Gateway non-delivery evidence")
        if not denied:
            observed = final["auth"].get("principal_id")
            principal_matches = observed == principal if principal else observed not in (None, "", PRINCIPAL)
            if final["final_outcome"] != "completed" or not principal_matches:
                raise ValueError("control inference did not complete for the expected principal")
        return request_id

    before = receipt(call_inference(trial), denied=False, principal=PRINCIPAL)
    command = ["kubectl", "--context", context, "--namespace", args.namespace]
    denial, elapsed, after_ack = observe_denial(
        lambda timeout: call_inference(trial, timeout),
        lambda: disable_key(command, args.secret, args.secret_uid, trial),
    )
    rejected = receipt(denial, denied=True)
    control = receipt(call_inference(normal), denied=False)
    if len({before, rejected, control}) != 3 or session() != gateway_session:
        raise ValueError("request IDs repeated or Gateway session changed")
    return {
        "schema_version": "runtime-e1-key-revocation/1.0",
        "checked_at": _utc_now(),
        "bundle_sha256": args.bundle_sha256,
        "target_id": args.target_id,
        "observation_session_id": gateway_session,
        "limit_seconds": BOUND_S,
        "patch_start_to_first_denial_s": elapsed,
        "patch_ack_to_first_denial_s": after_ack,
        "within_bound": after_ack <= BOUND_S,
        "before_request_id": before,
        "denied_request_id": rejected,
        "denied_delivery_attempted": False,
        "control_request_id": control,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for field in ("context", "namespace", "secret", "secret-uid", "target-id", "bundle-sha256",
                  "model", "inference-url", "operations-url"):
        parser.add_argument("--" + field, required=True)
    parser.add_argument("--token-env-file", required=True, type=Path)
    args = parser.parse_args()
    try:
        result = check(args)
    except (KeyError, OSError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(2, f"Revocation trial failed ({type(error).__name__})\n")
    print(json.dumps(result, indent=2))
    return 0 if result["within_bound"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
