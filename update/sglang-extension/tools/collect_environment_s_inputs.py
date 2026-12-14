"""Capture only named Kubernetes configuration facts for the Environment S preflight."""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess

SCHEMA = "guard-sglang-env-s-config-preflight/1"
VERSIONS = {"0.5.22", "0.5.23"}
KINDS = {
    "deployments.apps": "Deployment",
    "daemonsets.apps": "DaemonSet",
    "cronjobs.batch": "CronJob",
    "pods": "Pod",
    "services": "Service",
    "networkpolicies.networking.k8s.io": "NetworkPolicy",
    "serviceaccounts": "ServiceAccount",
}
NAME = re.compile(r"[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?")
ATTEMPT = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")
PIN = re.compile(r"sha256:[a-f0-9]{64}$")


def load_plan(raw, version):
    plan = json.loads(raw)
    if plan["schema"] != SCHEMA or set(plan["releases"]) != VERSIONS:
        raise ValueError("Expected a two-release Environment S plan")
    targets = plan["releases"][version]
    seen = set()
    for target in targets:
        identity = tuple(target[key] for key in ("resource", "namespace", "name"))
        resource, namespace, name = identity
        if resource not in KINDS or not all(NAME.fullmatch(x) for x in (namespace, name)):
            raise ValueError("Only explicit names of supported resources are accepted")
        if identity in seen:
            raise ValueError("Duplicate resource in preflight plan")
        seen.add(identity)
        expected = target.get("expected_image_digest")
        if expected and (resource not in {"pods", "deployments.apps"} or
                         not PIN.fullmatch(expected) or not NAME.fullmatch(target.get("container", ""))):
            raise ValueError("Invalid pinned container input")
        if "required_bare_flag" in target and (
            target["required_bare_flag"] != "--enable-response-store" or not expected
        ):
            raise ValueError("Unsupported argument preflight")
    return targets


def digest_of_image(image):
    return (match.group() if (match := PIN.search(image or "")) else None)


def stable_sha(value):
    return sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def project(target, obj):
    meta = obj["metadata"]
    resource = target["resource"]
    if (obj["kind"], meta.get("namespace"), meta.get("name")) != (
        KINDS[resource], target["namespace"], target["name"]
    ) or not meta.get("uid") or not meta.get("resourceVersion"):
        raise ValueError("Returned Kubernetes object does not match the requested identity")
    spec = obj.get("spec", {})
    status = obj.get("status", {})
    facts = {key: meta.get(key) for key in ("uid", "resourceVersion", "generation")}
    if resource == "networkpolicies.networking.k8s.io":
        facts["declared_policy_spec_sha256"] = stable_sha(spec)
    elif resource == "services":
        facts["service_type"] = spec.get("type")
        facts["ports"] = [{k: p[k] for k in ("name", "port", "targetPort", "protocol") if k in p}
                          for p in spec.get("ports", [])]
    elif resource in {"pods", "deployments.apps", "daemonsets.apps", "cronjobs.batch"}:
        pod_spec = spec if resource == "pods" else (
            spec.get("jobTemplate", {}).get("spec", {}).get("template", {}).get("spec", {})
            if resource == "cronjobs.batch" else spec.get("template", {}).get("spec", {}))
        facts["service_account"] = pod_spec.get("serviceAccountName")
        facts["containers"] = [{"name": item["name"], "declared_image_digest": digest_of_image(item.get("image"))}
                               for item in pod_spec.get("containers", [])]
        if resource == "pods":
            facts["node_name"] = spec.get("nodeName")
            facts["container_status"] = [{
                "name": item["name"], "observed_image_digest": digest_of_image(item.get("imageID")),
                "restart_count": item.get("restartCount"), "ready": item.get("ready")
            } for item in status.get("containerStatuses", [])]
        expected = target.get("expected_image_digest")
        if expected:
            selected = target["container"]
            declared = [item["declared_image_digest"] for item in facts["containers"] if item["name"] == selected]
            observed = [item["observed_image_digest"] for item in facts.get("container_status", [])
                        if item["name"] == selected]
            facts["declared_image_matches_pin"] = declared == [expected]
            facts["observed_image_matches_pin"] = (observed == [expected]) if observed else None
            flag = target.get("required_bare_flag")
            if flag:
                containers = [c for c in pod_spec.get("containers", []) if c["name"] == selected]
                flag_args = [
                    arg for c in containers for arg in c.get("args", [])
                    if arg.split("=", 1)[0] == flag
                ]
                facts["declared_store_flag_matches"] = flag_args == [flag]
    return facts


def capture(targets, *, context, run=subprocess.run):
    result = []
    for target in targets:
        item = {"target": target}
        command = ["kubectl", "--context", context, "--namespace", target["namespace"],
                   "--request-timeout=15s", "get", target["resource"], target["name"],
                   "--ignore-not-found=true", "-o", "json"]
        try:
            response = run(command, capture_output=True, timeout=20)
        except (OSError, subprocess.TimeoutExpired):
            item["status"] = "QUERY_UNAVAILABLE"
        else:
            if response.returncode:
                item.update(status="QUERY_FAILED", exit_code=response.returncode)
            elif not response.stdout.strip():
                item["status"] = "NOT_FOUND"
            else:
                try:
                    item["facts"] = project(target, json.loads(response.stdout))
                except (KeyError, TypeError, ValueError, AttributeError):
                    item["status"] = "RESPONSE_INVALID"
                else:
                    item["response_sha256"] = sha256(response.stdout).hexdigest()
                    item["status"] = "METADATA_OBSERVED"
        result.append(item)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan", required=True, type=Path)
    parser.add_argument("--plan-sha256", required=True)
    parser.add_argument("--version", required=True, choices=sorted(VERSIONS))
    parser.add_argument("--attempt", required=True)
    parser.add_argument("--context", required=True)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--execute-readonly", action="store_true")
    args = parser.parse_args()
    raw = args.plan.read_bytes()
    plan_sha = sha256(raw).hexdigest()
    if plan_sha != args.plan_sha256 or not ATTEMPT.fullmatch(args.attempt):
        parser.error("Plan hash mismatch or invalid attempt ID")
    targets = load_plan(raw, args.version)
    if not args.execute_readonly:
        print(json.dumps({"version": args.version, "targets": targets}, indent=2))
        return
    with args.output.open("x", encoding="utf-8", newline="\n") as stream:
        started = datetime.now(timezone.utc).isoformat()
        rows = capture(targets, context=args.context)
        json.dump({
            "schema": "guard-sglang-env-s-config-capture/1",
            "environment": "S", "version": args.version, "attempt": args.attempt,
            "context": args.context, "plan_sha256": plan_sha,
            "started_utc": started, "ended_utc": datetime.now(timezone.utc).isoformat(),
            "kind": "configuration_metadata_only", "request_evidence": False, "rows": rows,
        }, stream, indent=2)
        stream.write("\n")


if __name__ == "__main__":
    main()
