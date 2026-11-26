#!/usr/bin/env python3
"""Verify the customer request and evidence paths at a release rehearsal checkpoint."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import re
import time
from urllib.parse import urlsplit

from labtools.perf_compare import _gateway_url, _read_token, _utc_now
from labtools.selected_runtime_check import UUID, document, header, json_body, request


class GatewayPolicyUnavailable(ValueError):
    """The expected policy bundle is installed but cannot admit requests."""


def customer_url(value):
    base = _gateway_url(value, "customer endpoint")
    url = urlsplit(base)
    if url.scheme != "https" and url.hostname not in {"localhost", "127.0.0.1", "::1"}:
        raise ValueError("customer endpoint must use HTTPS or a loopback forward")
    return base


def _previous_checkpoint(path, target_id):
    recorded = json.loads(path.read_text(encoding="utf-8"))
    if (
        not isinstance(recorded, dict) or recorded.get("schema_version") != "runtime-customer-checkpoint/1.0"
        or recorded.get("target_id") != target_id
    ):
        raise ValueError("previous checkpoint belongs to a different target or schema")
    proof = recorded.get("request")
    if (
        not isinstance(proof, dict) or not isinstance(proof.get("request_id"), str)
        or UUID.fullmatch(proof["request_id"]) is None
        or not isinstance(proof.get("observation_session_id"), str) or not proof["observation_session_id"]
        or not isinstance(proof.get("bundle_id"), str) or not proof["bundle_id"]
        or not isinstance(proof.get("bundle_sha256"), str)
        or re.fullmatch(r"[0-9a-f]{64}", proof["bundle_sha256"]) is None
        or not isinstance(proof.get("final_record_sha256"), str)
        or re.fullmatch(r"[0-9a-f]{64}", proof["final_record_sha256"]) is None
        or (proof.get("bundle_id"), proof.get("bundle_sha256"))
        != (recorded.get("bundle_id"), recorded.get("bundle_sha256"))
    ):
        raise ValueError("previous checkpoint has no verified final request record")
    return proof


def check_flow(args, inference_token, viewer_token, export_token=None):
    inference_url = customer_url(args.inference_url)
    operations_url = customer_url(args.operations_url)
    if re.fullmatch(r"[0-9a-f]{64}", args.bundle_sha256) is None:
        raise ValueError("expected deployment bundle SHA-256")
    previous_request_id = args.previous_request_id
    previous_checkpoint = getattr(args, "previous_checkpoint", None)
    prior_proof = None
    if previous_checkpoint is not None:
        if args.phase != "recovered" or previous_request_id is not None:
            raise ValueError("the prior checkpoint is only valid for a recovery without a separate request ID")
        prior_proof = _previous_checkpoint(previous_checkpoint, args.target_id)
        previous_request_id = prior_proof["request_id"]
    if args.phase == "recovered" and not previous_request_id:
        raise ValueError("recovery requires a previous request ID or checkpoint")
    if export_token is not None and export_token in {viewer_token, inference_token}:
        raise ValueError("evidence export requires its own credential")
    evidence_dir = getattr(args, "evidence_dir", None)
    if evidence_dir is not None and (
        evidence_dir.is_symlink() or not evidence_dir.is_dir() or evidence_dir.stat().st_mode & 0o077
    ):
        raise ValueError("evidence directory must be a private existing directory")

    def get(path, *, token=viewer_token, timeout=15):
        reply = request("GET", operations_url + path, token=token, timeout=timeout, allow_https=True)
        if reply.status != 200:
            raise ValueError(f"operations read returned HTTP {reply.status}")
        return reply, document(reply)

    wait_seconds = getattr(args, "wait_ready_seconds", 0)
    if not math.isfinite(wait_seconds) or wait_seconds < 0:
        raise ValueError("wait-ready-seconds must be finite and nonnegative")
    ready_deadline = time.monotonic() + wait_seconds
    while True:
        try:
            timeout = min(15, max(0.001, ready_deadline - time.monotonic())) if wait_seconds else 15
            _, status = get("/api/status", timeout=timeout)
            bundle = status.get("policy_bundle") or {}
            if (bundle.get("bundle_id"), bundle.get("sha256")) != (args.bundle_id, args.bundle_sha256):
                raise ValueError("Gateway reports a different policy bundle")
            if (status.get("policy_state") or {}).get("gateway_active") is not True:
                raise GatewayPolicyUnavailable("Gateway policy is inactive")
            target = status.get("target") or {}
            if (
                target.get("target_id") != args.target_id or target.get("gateway_hold")
                or (target.get("verification") or {}).get("state") != "ok"
                or not status.get("observation_session_id")
            ):
                raise ValueError("Gateway target is unavailable")
            break
        except (OSError, ValueError):
            remaining = ready_deadline - time.monotonic()
            if remaining <= 0:
                raise
            time.sleep(min(1, remaining))

    response = request(
        "POST", inference_url + "/v1/chat/completions", token=inference_token,
        body=json.dumps(json_body(args.model, max_tokens=args.max_tokens)).encode(), allow_https=True,
    )
    if response.status != 200:
        raise ValueError(f"authenticated inference returned HTTP {response.status}")
    response_id = header(response, "X-Request-ID")
    choices = document(response).get("choices")
    first = choices[0] if isinstance(choices, list) and choices and isinstance(choices[0], dict) else {}
    message = first.get("message")
    content = message.get("content") if isinstance(message, dict) else None
    if (
        not isinstance(response_id, str) or UUID.fullmatch(response_id) is None
        or first.get("finish_reason") not in {"stop", "length"}
        or not isinstance(content, str) or not content.strip()
    ):
        raise ValueError("inference has no completed chat choice or request ID")

    def evidence(request_id):
        if UUID.fullmatch(request_id) is None:
            raise ValueError("invalid evidence request ID")
        detail = f"/api/requests/{request_id}"
        if export_token is not None:
            _, viewed = get(detail)
            if viewed.get("request_id") != request_id:
                raise ValueError("the viewer did not receive the requested detail")
            denied = request("GET", operations_url + detail + "/evidence", token=viewer_token, allow_https=True)
            if denied.status != 403:
                raise ValueError("evidence export is accessible without the export role")
        reply, exported = get(detail + "/evidence", token=export_token or viewer_token)
        state = exported.get("final_state") or {}
        finals = [row for row in exported.get("gateway_records", []) if row.get("phase") == "final"]
        if (
            state.get("request_id") != request_id or state.get("final_outcome") != "completed"
            or len(finals) != 1 or finals[0].get("request_id") != request_id
            or finals[0].get("target_id") != args.target_id
            or finals[0].get("observation_session_id") != state.get("observation_session_id")
        ):
            raise ValueError("evidence has no matching completed request")
        final = finals[0]
        final_bundle = final.get("policy_bundle")
        if not isinstance(final_bundle, dict):
            final_bundle = {}
        final_record = json.dumps(final, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        return {
            "request_id": request_id,
            "observation_session_id": state.get("observation_session_id"),
            "bundle_id": final_bundle.get("bundle_id"),
            "bundle_sha256": final_bundle.get("sha256"),
            "final_record_sha256": hashlib.sha256(final_record).hexdigest(),
            "download_sha256": hashlib.sha256(reply.body).hexdigest(),
        }, reply.body

    new, new_bytes = evidence(response_id)
    if (new["bundle_id"], new["bundle_sha256"]) != (args.bundle_id, args.bundle_sha256):
        raise ValueError("the completed request used a different policy bundle")
    old, old_bytes = evidence(previous_request_id) if previous_request_id is not None else (None, None)
    if prior_proof is not None and any(
        old[field] != prior_proof[field]
        for field in ("observation_session_id", "bundle_id", "bundle_sha256", "final_record_sha256")
    ):
        raise ValueError("the recovered request differs from the previous checkpoint")
    if new["observation_session_id"] != status["observation_session_id"]:
        raise ValueError("the new request does not belong to the confirmed Gateway session")
    if args.phase == "recovered" and (not old["observation_session_id"] or old["observation_session_id"] == new["observation_session_id"]):
        raise ValueError("recovery evidence does not distinguish the prior Gateway session")
    if evidence_dir is not None:
        for label, proof, content in (("current", new, new_bytes), ("previous", old, old_bytes)):
            if proof is None:
                continue
            filename = f"evidence-{response_id}-{label}.json"
            descriptor = os.open(evidence_dir / filename, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(descriptor, "wb") as output:
                output.write(content)
            proof["download_file"] = filename
    return {
        "schema_version": "runtime-customer-checkpoint/1.0",
        "phase": args.phase,
        "checked_at": _utc_now(),
        "bundle_id": args.bundle_id,
        "bundle_sha256": args.bundle_sha256,
        "target_id": args.target_id,
        "request": new,
        "previous_request": old,
        "previous_checkpoint_verified": prior_proof is not None,
        "evidence_export_role_verified": export_token is not None,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--phase", choices=("installed", "applied", "rolled-back", "recovered"), required=True)
    parser.add_argument("--inference-url", required=True)
    parser.add_argument("--operations-url", required=True)
    parser.add_argument("--bundle-id", required=True)
    parser.add_argument("--bundle-sha256", required=True)
    parser.add_argument("--target-id", required=True)
    parser.add_argument("--model", required=True)
    parser.add_argument("--max-tokens", type=int, default=8)
    previous = parser.add_mutually_exclusive_group()
    previous.add_argument("--previous-request-id")
    previous.add_argument("--previous-checkpoint", type=Path, help="compare the recovered record with a pre-failure report")
    parser.add_argument("--wait-ready-seconds", type=float, default=0, help="retry status reads before sending one request")
    parser.add_argument("--token-env-file", type=Path, required=True)
    parser.add_argument("--evidence-token-env-file", type=Path, help="0600 file with RUNTIME_EVIDENCE_EXPORT_TOKEN")
    parser.add_argument("--evidence-dir", type=Path, help="archive the downloaded bytes in an existing private directory")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    try:
        if args.max_tokens <= 0:
            raise ValueError("max-tokens must be positive")
        export_token = None
        if args.evidence_token_env_file is not None:
            export_key = "RUNTIME_EVIDENCE_EXPORT_TOKEN"
            export_token = _read_token(args.evidence_token_env_file, export_key, allowed_keys=frozenset({export_key}))
        result = check_flow(
            args, _read_token(args.token_env_file, "RUNTIME_INFERENCE_TOKEN"),
            _read_token(args.token_env_file, "RUNTIME_VIEWER_TOKEN"),
            export_token,
        )
        descriptor = os.open(args.out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as output:
            json.dump(result, output, indent=2)
            output.write("\n")
    except (OSError, ValueError) as error:
        parser.exit(1, f"Could not verify customer checkpoint ({type(error).__name__}).\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
