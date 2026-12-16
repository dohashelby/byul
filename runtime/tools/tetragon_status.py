"""Read-only Tetragon node state -> atomic snapshot for the runtime dashboard."""

from __future__ import annotations

import argparse
import hashlib
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import time

from tools.tetragon_capability import classify_capabilities
from tools.tetragon_observation_io import atomic_json, run
from tools.tetragon_public import public_snapshot
from tools.tetragon_node_scope import node_readiness, engine_nodes, sensor_container
from tools.k8s_observation_feed import check_reader_group
from serving_runtime.common.kube_context import add_cli_context
from serving_runtime.common.observation_cli import (
    add_poll_interval,
    add_reader_group,
    add_snapshot_output,
    add_watch_mode,
)
from serving_runtime.enforcement.tetragon import comparable_spec
from serving_runtime.enforcement.recovery import RecoveryTracker

SCHEMA = "runtime-tetragon-state/1.0"


def method_from_spec(policy):
    hooks = policy.get("spec", {}).get("lsmhooks", [])
    if hooks:
        if policy.get("spec", {}).get("kprobes") or len(hooks) != 1:
            return None
        actions = {a.get("action") for s in hooks[0].get("selectors", []) for a in s.get("matchActions", [])}
        if hooks[0].get("hook") == "bprm_check_security" and "Override" in actions and "Sigkill" not in actions:
            return "lsm_bprm_check"
        return (
            "lsm_file_open"
            if hooks[0].get("hook") == "file_open" and "Override" in actions and "Sigkill" not in actions
            else None
        )
    probes = policy.get("spec", {}).get("kprobes", [])
    if len(probes) != 1:
        return None
    probe = probes[0]
    actions = {a.get("action") for s in probe.get("selectors", []) for a in s.get("matchActions", [])}
    if not actions & {"Override", "Sigkill"}:
        return "monitor"
    if probe.get("call") == "fd_install" and "Sigkill" in actions:
        return "sigkill_fd_install"
    if probe.get("call") == "security_file_permission" and "Override" in actions:
        return "override_lsm" if "Sigkill" in actions else "override_only"
    if probe.get("call") == "sys_openat" and "Override" in actions:
        return "override_syscall"
    return None


class StatusCollector:
    def __init__(
        self, context, output, evidence_dir, *, runner=run, recovery=None, reader_gid=None, public_output=None,
        engine_namespace=None, engine_selector="app=serving-engine",
        required_policies=(),
    ):
        check_reader_group(reader_gid)
        self.reader_gid = reader_gid
        self.context = context
        self.output = Path(output)
        self.evidence = Path(evidence_dir)
        self.run = runner
        self.recovery = recovery
        self.public_output = Path(public_output) if public_output is not None else None
        self.engine_namespace = engine_namespace or os.environ.get("BYUL_ENGINE_NAMESPACE")
        self.engine_selector = engine_selector
        self.required_policies = set(required_policies)
        self.capabilities = []
        self.capabilities_at = 0.0
        self.spec_fingerprint = None
        self.spec_changed_at = 0.0

    def kube(self, *args):
        return self.run(["kubectl", "--context", self.context, "-n", os.environ.get("BYUL_SENSOR_NAMESPACE", "kube-system"), *args])

    def node_read(self, pod, *args):
        result = self.kube("exec", pod, "-c", sensor_container(), "--", *args)
        return result.stdout if result.returncode == 0 else None

    def collect(self):
        result = {
            "schema_version": SCHEMA,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "context": self.context,
            "state": "ok",
            "error": None,
            "policies": [],
            "capabilities": [],
            "transitions": [],
            "verifications": [],
        }
        result["agents"] = []
        result["operation_checks"] = []
        try:
            ready_nodes = node_readiness(self.run, self.context)
            if not self.engine_namespace:
                raise ValueError("engine namespace is not configured")
            targets = engine_nodes(self.run, self.context, self.engine_namespace, self.engine_selector)
            if self.required_policies and not targets:
                raise ValueError("engine nodes are missing")
            pods = self.kube("get", "pods", "-l", os.environ.get("BYUL_TETRAGON_SELECTOR", "app.kubernetes.io/name=tetragon"), "-o", "json")
            if pods.returncode:
                raise ValueError("Tetragon pods could not be queried")
            pod_docs = json.loads(pods.stdout).get("items", [])
            if not pod_docs:
                raise ValueError("Tetragon pods are missing")
            specs = self.kube("get", "tracingpoliciesnamespaced", "-A", "-o", "json")
            if specs.returncode:
                raise ValueError("Tetragon policy specifications could not be queried")
            spec_docs = json.loads(specs.stdout).get("items", [])
            fingerprint = sorted(
                (
                    p.get("metadata", {}).get("namespace", ""),
                    p.get("metadata", {}).get("name", ""),
                    p.get("metadata", {}).get("resourceVersion", ""),
                )
                for p in spec_docs
            )
            fingerprint += sorted(
                (
                    "agent",
                    p.get("metadata", {}).get("uid", ""),
                    str(
                        next(
                            (
                                s.get("restartCount")
                                for s in p.get("status", {}).get("containerStatuses", [])
                                if s.get("name") == sensor_container()
                            ),
                            None,
                        )
                    ),
                )
                for p in pod_docs if ready_nodes.get(p.get("spec", {}).get("nodeName"), False)
            )
            if fingerprint != self.spec_fingerprint:
                self.spec_fingerprint = fingerprint
                self.spec_changed_at = time.monotonic()
            if time.monotonic() - self.spec_changed_at < 3:
                raise ValueError("정책 변경 감지: 로드 안정화 대기 중")
            methods = {
                (p.get("metadata", {}).get("namespace"), p.get("metadata", {}).get("name")): method_from_spec(p)
                for p in spec_docs
            }
            sigkills = {
                (p.get("metadata", {}).get("namespace"), p.get("metadata", {}).get("name")): any(
                    a.get("action") == "Sigkill"
                    for probe in p.get("spec", {}).get("kprobes", []) + p.get("spec", {}).get("lsmhooks", [])
                    for s in probe.get("selectors", [])
                    for a in s.get("matchActions", []) + s.get("matchReturnActions", [])
                )
                for p in spec_docs
            }
            hashes = {
                (p.get("metadata", {}).get("namespace"), p.get("metadata", {}).get("name")): hashlib.sha256(
                    json.dumps(comparable_spec(p.get("spec", {})), sort_keys=True, separators=(",", ":")).encode()
                ).hexdigest()
                for p in spec_docs
            }
            refresh = not self.capabilities or time.monotonic() - self.capabilities_at > 60
            capabilities = []
            available_nodes = set()
            for pod in pod_docs:
                if pod.get("metadata", {}).get("deletionTimestamp"):
                    continue
                name = pod["metadata"]["name"]
                node = pod.get("spec", {}).get("nodeName")
                agent = next(
                    (c for c in pod.get("status", {}).get("containerStatuses", []) if c.get("name") == sensor_container()), {}
                )
                reason = (
                    "node_not_ready" if not ready_nodes.get(node, False)
                    else "agent_not_ready" if agent.get("ready") is not True
                    else None
                )
                ended = agent.get("lastState", {}).get("terminated", {})
                message = ended.get("message", "")
                summary = (
                    "정책 조회 경로 내부 오류 (TotalMemlock/ListTracingPolicies)"
                    if "TotalMemlock" in message and "ListTracingPolicies" in message
                    else None
                )
                result["agents"].append(
                    {
                        "node": node,
                        "restart_count": agent.get("restartCount"),
                        "pod_uid": pod["metadata"].get("uid"),
                        "last_exit_at": ended.get("finishedAt"),
                        "last_exit_code": ended.get("exitCode"),
                        "last_exit_reason": ended.get("reason"),
                        "last_exit_summary": summary,
                        "query_state": "unavailable" if reason else "ok",
                        "query_reason": reason,
                    }
                )
                if reason:
                    if node in targets:
                        raise ValueError("engine node Tetragon agent is unavailable")
                    continue
                raw = self.node_read(name, "tetra", "tp", "list", "-o", "json")
                if raw is None:
                    result["agents"][-1].update(query_state="unavailable", query_reason="policy_query_failed")
                    if node in targets:
                        raise ValueError("engine node Tetragon policy query failed")
                    continue
                if self.required_policies and node in targets and node in available_nodes:
                    raise ValueError("engine node Tetragon agent is ambiguous")
                available_nodes.add(node)
                for policy in json.loads(raw).get("policies", []):
                    mode = policy.get("mode", "").removeprefix("TP_MODE_").lower()
                    result["policies"].append(
                        {
                            "node": node,
                            "name": policy.get("name"),
                            "namespace": policy.get("namespace"),
                            "id": str(policy.get("id")),
                            "state": policy.get("state", "").removeprefix("TP_STATE_").lower(),
                            "mode": mode if mode in {"monitor", "enforce", "monitor_only"} else "unknown",
                            "method": methods.get((policy.get("namespace"), policy.get("name"))),
                            "contains_sigkill": sigkills.get((policy.get("namespace"), policy.get("name"))),
                            "spec_sha256": hashes.get((policy.get("namespace"), policy.get("name"))),
                            "load_error": str(policy.get("error", ""))[:500] or None,
                        }
                    )
                if refresh:
                    kernel = (self.node_read(name, "uname", "-r") or "").strip() or None
                    config = self.node_read(name, "cat", f"/boot/config-{kernel}") if kernel else None
                    if config is None:
                        config = self.node_read(name, "zcat", "/proc/config.gz")
                    capability = classify_capabilities(
                        kernel=kernel,
                        config=config,
                        lsm=self.node_read(name, "cat", "/sys/kernel/security/lsm"),
                        injection_list=self.node_read(name, "cat", "/sys/kernel/debug/error_injection/list"),
                        probe=self.node_read(name, "tetra", "probe"),
                    )
                    capabilities.append({"node": node, "checked_at": result["generated_at"], **capability})
            if targets - available_nodes:
                raise ValueError("engine node Tetragon policy query is unavailable")
            loaded = {
                (p["node"], p["name"]) for p in result["policies"]
                if p["namespace"] == self.engine_namespace and p["state"] == "enabled"
                and p["mode"] != "unknown" and p["load_error"] is None
            }
            if any((node, name) not in loaded for node in targets for name in self.required_policies):
                raise ValueError("approved Tetragon policy is not loaded on an engine node")
            if refresh:
                self.capabilities = capabilities
                self.capabilities_at = time.monotonic()
            result["capabilities"] = [c for c in self.capabilities if c.get("node") in available_nodes]
        except (ValueError, KeyError, TypeError, AttributeError, RecursionError) as error:
            result.update(state="error", error=str(error)[:300])
            # Preserve the previous per-node sample only with an explicit stale state.
            result["capabilities"] = self.capabilities
        try:
            for path in sorted(self.evidence.rglob("transitions.jsonl"), key=lambda p: p.stat().st_mtime, reverse=True)[
                :30
            ]:
                for line in path.read_text().splitlines()[-100:]:
                    try:
                        record = json.loads(line)
                        if record.get("context") == self.context:
                            result["transitions"].append(record)
                    except (ValueError, AttributeError):
                        continue
            result["transitions"] = sorted(result["transitions"], key=lambda item: item.get("at", ""))[-100:]
            for path in sorted(
                self.evidence.glob("*.verification.json"), key=lambda p: p.stat().st_mtime, reverse=True
            )[:30]:
                raw = path.read_bytes()
                record = json.loads(raw)
                if (
                    record.get("context") == self.context
                    and record.get("schema_version") == "runtime-tetragon-verification/1.0"
                ):
                    record["source_report_sha256"] = hashlib.sha256(raw).hexdigest()
                    result["verifications"].append(record)
            result["verifications"].sort(key=lambda item: str(item.get("finished_at", "")), reverse=True)
            for path in sorted(self.evidence.glob("*.operations.json"), key=lambda p: p.stat().st_mtime, reverse=True)[
                :10
            ]:
                record = json.loads(path.read_text())
                if (
                    record.get("context") == self.context
                    and record.get("schema_version") == "runtime-tetragon-operations-check/1.0"
                ):
                    result["operation_checks"].append(record)
        except (OSError, ValueError, TypeError, AttributeError, RecursionError):
            result.update(state="error", error="Tetragon trial evidence could not be read")
        if self.recovery is not None:
            try:
                result["monitoring"] = self.recovery.update(result)
            except (OSError, ValueError, TypeError, AttributeError, KeyError):
                result["monitoring"] = {"state": "error", "reasons": ["recovery_evidence_unavailable"]}
        else:
            result["monitoring"] = {"state": "not_configured", "reasons": ["recovery_check_not_configured"]}
        atomic_json(self.output, result, reader_gid=self.reader_gid)
        if self.public_output is not None:
            atomic_json(self.public_output, public_snapshot(result), mode=0o640, reader_gid=self.reader_gid)
        return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    add_cli_context(parser)
    add_snapshot_output(parser)
    parser.add_argument("--public-output", type=Path, help="읽기 전용 대시보드용 최소 상태 사본(0640); 원본 유지")
    parser.add_argument("--evidence-dir", type=Path, required=True)
    add_watch_mode(parser)
    add_reader_group(parser)
    parser.add_argument("--engine-namespace")
    parser.add_argument("--engine-selector", default="app=serving-engine")
    parser.add_argument("--require-policy", action="append", default=[])
    add_poll_interval(parser)
    parser.add_argument(
        "--capture-baseline", type=Path, help="현재 정책 spec·모드를 기대값 파일로 저장; 원격 변경 없음"
    )
    parser.add_argument("--expected-policies", type=Path)
    parser.add_argument("--identities", type=Path)
    parser.add_argument("--feed-heartbeat", type=Path)
    parser.add_argument("--observations", type=Path)
    args = parser.parse_args()
    if args.interval < 1:
        parser.error("interval must be at least one second")
    checks = [args.expected_policies, args.identities, args.feed_heartbeat, args.observations]
    if any(checks) and not all(checks):
        parser.error("recovery checks require expected-policies, identities, feed-heartbeat and observations")
    if args.capture_baseline and args.watch:
        parser.error("baseline capture is a one-shot read")
    recovery = (
        RecoveryTracker(
            args.context,
            args.output.with_name(args.output.name + ".recovery.json"),
            baseline_path=args.expected_policies,
            identities_path=args.identities,
            heartbeat_path=args.feed_heartbeat,
            observations_path=args.observations,
        )
        if all(checks)
        else None
    )
    if args.public_output and args.public_output.resolve() == args.output.resolve():
        parser.error("public-output must differ from the private output")
    collector = StatusCollector(
        args.context,
        args.output,
        args.evidence_dir,
        recovery=recovery,
        public_output=args.public_output,
        reader_gid=args.reader_group,
        engine_namespace=args.engine_namespace,
        engine_selector=args.engine_selector,
        required_policies=args.require_policy,
    )
    while True:
        result = collector.collect()
        if not args.watch and result.get("error") == "정책 변경 감지: 로드 안정화 대기 중":
            time.sleep(3.1)
            result = collector.collect()
        print(
            json.dumps(
                {
                    "state": result["state"],
                    "policies": len(result["policies"]),
                    "verifications": len(result["verifications"]),
                }
            ),
            flush=True,
        )
        if args.capture_baseline:
            if result["state"] != "ok" or not result["policies"]:
                return 1
            atomic_json(
                args.capture_baseline,
                {
                    "schema_version": "runtime-tetragon-baseline/1.0",
                    "context": args.context,
                    "captured_at": result["generated_at"],
                    "policies": [
                        {k: p.get(k) for k in ("node", "namespace", "name", "mode", "spec_sha256")}
                        for p in result["policies"]
                    ],
                },
                mode=0o644,
            )
        if not args.watch:
            break
        time.sleep(args.interval)
    return 0 if result["state"] == "ok" else 1


if __name__ == "__main__":
    raise SystemExit(main())
