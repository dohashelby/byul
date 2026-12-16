"""Read scoped procfs identities and inode-verified argv0 paths, never arguments."""

from __future__ import annotations

import argparse
import os
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import re
import time

from serving_runtime.common.kube_context import add_cli_context
from serving_runtime.common.observation_cli import (
    add_poll_interval,
    add_reader_group,
    add_snapshot_output,
    add_watch_mode,
)
from serving_runtime.enforcement.attribution import KERNEL_DATA, SCHEMA, qualified_direct_clock_sample
from serving_runtime.enforcement.clock_history import history_path, read_clock_snapshot, retire_clock_snapshot
from serving_runtime.enforcement.tetragon import comparable_spec
from tools.tetragon_observation_io import atomic_json, run
from tools.k8s_observation_feed import check_reader_group
from tools.tetragon_clock_sample import NODE_CLOCK_COMMAND, make_clock_sample, read_bracket
from tools.tetragon_node_scope import node_readiness, sensor_container

# The process list is restricted by Kubernetes container IDs before any exe
# metadata is read. Only argv0 and PATH are used locally to verify an alias;
# neither arguments nor environment values are returned in the snapshot.
# Re-read start time, cgroup, exe and file identity to fence exit/exec races.
# Clock samples kept across snapshots (seconds) and per node.
CLOCK_HISTORY_S = 300
CLOCK_HISTORY_PER_NODE = 64

PROC_SCAN = r"""
root=/procRoot
allowed="$*"
hz=$(getconf CLK_TCK) || exit 3
# Resolve symlinks inside the target's root, including absolute symlink targets.
# Never execute a binary from that root or evaluate argv0/PATH as shell code.
resolve_path() {
  pending=$1; resolved=; links=0; parts=0
  while [ -n "$pending" ]; do
    parts=$((parts+1)); [ "$parts" -le 256 ] || return 1
    part=${pending%%/*}
    case "$pending" in */*) pending=${pending#*/};; *) pending=;; esac
    case "$part" in ''|.) continue;; ..) resolved=${resolved%/*}; continue;; esac
    if target=$(readlink "$dir/root$resolved/$part" 2>/dev/null); then
      links=$((links+1)); [ "$links" -le 40 ] || return 1
      case "$target" in /*) resolved=;; esac
      pending=$target${pending:+/$pending}
    else
      resolved=$resolved/$part
    fi
  done
  printf '%s' "${resolved:-/}"
}
verify_alias() {
  case "$1" in /*) ;; *) return 1;; esac
  case "$1" in *[!a-zA-Z0-9_./+-]*) return 1;; esac
  resolved_path=$(resolve_path "$1") || return 1
  candidate_id=$(stat -L -c '%d:%i' "$dir/root$resolved_path" 2>/dev/null) || return 1
  [ "$candidate_id" = "$file_id" ] || return 1
  alias=$1
}
count=0
for dir in "$root"/[0-9]*; do
  [ -r "$dir/cgroup" ] && [ -r "$dir/stat" ] || continue
  cg=$(cat "$dir/cgroup" 2>/dev/null) || continue
  matched=
  for cid in $allowed; do
    case "$cg" in
      *"/$cid"|*"/$cid/"*|*"cri-containerd-$cid.scope"|*"cri-containerd-$cid.scope/"*) matched=$cid;;
    esac
  done
  [ -n "$matched" ] || continue
  IFS= read -r before < "$dir/stat" || continue
  rest=${before##*) }
  set -- $rest
  [ "$#" -ge 20 ] || continue
  shift 19
  ticks=$1
  ns=$(readlink "$dir/ns/pid" 2>/dev/null) || continue
  exe=$(readlink "$dir/exe" 2>/dev/null) || continue
  file_id=$(stat -L -c '%d:%i' "$dir/exe" 2>/dev/null) || continue
  alias=
  argv0=$(awk 'BEGIN { RS="\0" } NR==1 { printf "%s", $0; exit }' "$dir/cmdline" 2>/dev/null)
  case "$argv0" in
    /*) verify_alias "$argv0" || :;;
    */*|'') :;;
    *)
      search_path=$(awk 'BEGIN { RS="\0" } /^PATH=/ { printf "%s", substr($0,6); exit }' "$dir/environ" 2>/dev/null)
      while [ -n "$search_path" ]; do
        entry=${search_path%%:*}
        case "$search_path" in *:*) search_path=${search_path#*:};; *) search_path=;; esac
        case "$entry" in /*) verify_alias "$entry/$argv0" && break;; esac
      done;;
  esac
  npid=
  while IFS= read -r line; do
    case "$line" in NSpid:*) set -- $line; for item do npid=$item; done;; esac
  done < "$dir/status"
  [ -n "$npid" ] || continue
  IFS= read -r after < "$dir/stat" || continue
  rest=${after##*) }; set -- $rest; [ "$#" -ge 20 ] || continue; shift 19
  [ "$ticks" = "$1" ] || continue
  [ "$cg" = "$(cat "$dir/cgroup" 2>/dev/null)" ] || continue
  [ "$exe" = "$(readlink "$dir/exe" 2>/dev/null)" ] || continue
  [ "$file_id" = "$(stat -L -c '%d:%i' "$dir/exe" 2>/dev/null)" ] || continue
  if [ -n "$alias" ]; then
    sampled_alias=$alias; alias=
    verify_alias "$sampled_alias" || :
  fi
  printf '%s\000%s\000%s\000%s\000%s\000%s\000%s\000%s\000%s\000' "$matched" "${dir##*/}" "$ns" "$ticks" "$npid" "$exe" "$hz" "$file_id" "$alias"
  count=$((count+1)); [ "$count" -lt 10000 ] || exit 4
done
"""


class IdentityCollector:
    def __init__(
        self,
        context,
        namespace,
        selector,
        output,
        *,
        runner=run,
        reader_gid=None,
        gateway_pod=None,
        gateway_session=None,
        gateway_selector=None,
        clock_history_s=CLOCK_HISTORY_S,
    ):
        if not 0 <= clock_history_s <= 3600:
            raise ValueError("clock history must be between 0 and 3600 seconds")
        self.clock_history_s = clock_history_s
        # Recent clock samples kept across snapshots so an event that falls
        # between two short measurement brackets can still be bounded.
        self._clock_history = []
        self._published_clock_session = None
        self._has_published = False
        self._clock_gateway_generation = None
        if (gateway_pod is None) != (gateway_session is None) or (
            gateway_session is not None and not re.fullmatch(r"[0-9a-f]{32}", gateway_session)
        ):
            raise ValueError("clock collection requires the Gateway Pod and its observation session")
        if gateway_pod is not None and not re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?", gateway_pod):
            raise ValueError("invalid Gateway Pod name")
        if gateway_selector is not None and (gateway_pod is not None or not re.fullmatch(
            r"[a-zA-Z0-9_.=/,-]{1,253}", gateway_selector
        )):
            raise ValueError("clock discovery requires a Gateway label selector and no fixed session")
        self.gateway_selector = gateway_selector
        self.gateway_pod, self.gateway_session = gateway_pod, gateway_session
        self.context, self.namespace, self.selector = context, namespace, selector
        self.output, self.run = Path(output), runner
        check_reader_group(reader_gid)
        self.reader_gid = reader_gid

    def _retain_clock_samples(self, new_samples, gateway, agent_uids):
        """Merge this cycle's samples with recent ones from the same session.

        A kept sample must come from the same Gateway binding, the same
        Tetragon agent on its node, and this observation session. Older than
        ``clock_history_s`` is dropped; at most CLOCK_HISTORY_PER_NODE per node
        and 256 in total (the reader's limit) are kept, newest first.
        """
        if gateway is None:
            self._clock_history = []
            return []
        cutoff = datetime.now(timezone.utc) - timedelta(seconds=self.clock_history_s)
        seen, kept = set(), []
        fresh = {id(sample) for sample in new_samples}
        for sample in [*new_samples, *self._clock_history]:
            measurement = sample.get("measurement") or {}
            ref = sample.get("evidence_sha256")
            until = datetime.fromisoformat(sample["valid_until"])
            if (
                ref in seen
                or (id(sample) not in fresh and until < cutoff)
                or measurement.get("gateway") != gateway
                or measurement.get("tetragon_pod_uid") != agent_uids.get(sample.get("node"))
                or sample.get("gateway_observation_session_id") != self.gateway_session
            ):
                continue
            seen.add(ref)
            kept.append(sample)
        kept.sort(key=lambda sample: sample["valid_until"], reverse=True)
        per_node, limited = {}, []
        for sample in kept:
            count = per_node.get(sample["node"], 0)
            if count >= CLOCK_HISTORY_PER_NODE or len(limited) >= 256:
                continue
            per_node[sample["node"]] = count + 1
            limited.append(sample)
        limited.sort(key=lambda sample: (sample["node"], sample["valid_from"]))
        self._clock_history = limited
        return list(limited)

    def kube(self, *args, namespace=None, timeout=None):
        command = ["kubectl", "--context", self.context, "-n", namespace or self.namespace, *args]
        result = self.run(command) if timeout is None else self.run(command, timeout=timeout)
        if result.returncode:
            raise ValueError("identity source query failed")
        return result.stdout

    def _node_clock(self, agent):
        return read_bracket(
            lambda: self.kube(
                "exec",
                agent,
                "-c",
                sensor_container(),
                "--",
                "sh",
                "-c",
                NODE_CLOCK_COMMAND,
                namespace=os.environ.get("BYUL_SENSOR_NAMESPACE", "kube-system"),
                timeout=2,
            )
        )

    def _saved_gateway_session(self, generation):
        # A collector restart may happen after Kubernetes rotates startup logs.
        # Reuse only a measured snapshot for this exact container generation.
        snapshot = read_clock_snapshot(self.output, context=self.context, archived=True)
        samples = list(snapshot.get("clock_samples", ()))
        for group in snapshot.get("clock_history", {}).values():
            samples.extend(group)
        matched = {
            row["gateway_observation_session_id"] for row in samples
            if qualified_direct_clock_sample(row)
            and isinstance(row.get("measurement"), dict)
            and row["measurement"].get("gateway") == generation
        }
        return next(iter(matched)) if len(matched) == 1 else None

    def _gateway_binding(self, agents):
        if self.gateway_pod is None and self.gateway_selector is None:
            return None
        try:
            if self.gateway_selector is None:
                pod = json.loads(self.kube("get", "pod", self.gateway_pod, "-o", "json", timeout=2))
            else:
                items = json.loads(self.kube("get", "pods", "-l", self.gateway_selector, "-o", "json", timeout=2))["items"]
                ready = [item for item in items if item["status"].get("phase") == "Running"
                         and not item["metadata"].get("deletionTimestamp")
                         and any(container.get("name") == "gateway" and container.get("ready")
                                 for container in item["status"].get("containerStatuses", []))]
                if len(ready) != 1:
                    return None
                pod = ready[0]
            status, metadata = pod["status"], pod["metadata"]
            node = pod["spec"]["nodeName"]
            container = next(c for c in status["containerStatuses"] if c.get("name") == "gateway")
            if (
                status.get("phase") != "Running"
                or metadata.get("deletionTimestamp")
                or not container.get("ready")
                or not container.get("containerID")
                or type(container.get("restartCount")) is not int
            ):
                return None
            local_boot = Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip()
            remote = self._node_clock(agents[node])
            if remote is None or local_boot != remote.node_boot_id:
                return None
            generation = {
                "pod_uid": metadata["uid"],
                "node": node,
                "container_id": container["containerID"],
                "restart_count": container["restartCount"],
                "boot_sha256": hashlib.sha256(local_boot.encode()).hexdigest(),
            }
            if self.gateway_selector is not None and generation != self._clock_gateway_generation:
                name = metadata["name"]
                session = self._saved_gateway_session(generation)
                if session is None:
                    log = self.kube("logs", name, "-c", "gateway", "--limit-bytes=8192", timeout=2)
                    sessions = re.findall(r"^BYUL_CLOCK_SESSION ([0-9a-f]{32})$", log, flags=re.M)
                    if len(sessions) != 1:
                        return None
                    session = sessions[0]
                current = json.loads(self.kube("get", "pod", name, "-o", "json", timeout=2))
                container_now = next(c for c in current["status"]["containerStatuses"] if c.get("name") == "gateway")
                if (current["metadata"]["uid"] != generation["pod_uid"]
                        or current["metadata"].get("deletionTimestamp") or not container_now.get("ready")
                        or container_now.get("containerID") != generation["container_id"]
                        or container_now.get("restartCount") != generation["restart_count"]):
                    return None
                self.gateway_session = session
                self._clock_gateway_generation = generation
            return generation
        except (OSError, ValueError, KeyError, TypeError, AttributeError, StopIteration):
            return None

    def collect(self):
        result = {
            "schema_version": SCHEMA,
            "context": self.context,
            "namespace": self.namespace,
            "selector": self.selector,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "state": "ok",
            "error": None,
            "records": [],
            "policies": [],
            "agents": [],
            "unavailable_nodes": [],
            "node_coverage": [],
        }
        stage = "node_readiness"
        try:
            ready_nodes = node_readiness(self.run, self.context)
            stage = "scoped_pods"
            pods = json.loads(self.kube("get", "pods", "-l", self.selector, "-o", "json"))["items"]
            stage = "tetragon_agents"
            agents = json.loads(
                self.kube("get", "pods", "-l", os.environ.get("BYUL_TETRAGON_SELECTOR", "app.kubernetes.io/name=tetragon"), "-o", "json", namespace=os.environ.get("BYUL_SENSOR_NAMESPACE", "kube-system"))
            )["items"]
            by_node = {}
            agent_uids = {}
            stage = "scoped_policies"
            policies = json.loads(self.kube("get", "tracingpoliciesnamespaced", "-o", "json"))["items"]
            label_keys = {k for p in policies for k in p.get("spec", {}).get("podSelector", {}).get("matchLabels", {})}
            # Legacy combined selectors also include ancillary proof Pods.
            # Equality selectors already scope all returned Pods to the engine.
            combined = self.selector.startswith("app in (serving-engine,")
            engine_nodes = {
                pod.get("spec", {}).get("nodeName") for pod in pods
                if not pod.get("metadata", {}).get("deletionTimestamp")
                and (not combined or pod.get("metadata", {}).get("labels", {}).get("app") == "serving-engine")
                and pod.get("status", {}).get("phase") not in {"Succeeded", "Failed"}
                and pod.get("spec", {}).get("nodeName")
            }
            stage = "agent_coverage"
            for agent in agents:
                if agent["metadata"].get("deletionTimestamp"):
                    continue
                state = next(
                    (s for s in agent.get("status", {}).get("containerStatuses", []) if s.get("name") == sensor_container()), {}
                )
                node = agent["spec"]["nodeName"]
                reason = (
                    "node_not_ready" if not ready_nodes.get(node, False)
                    else "agent_not_ready" if not state.get("ready")
                    else "agent_ambiguous" if node in by_node
                    else None
                )
                if reason:
                    result["unavailable_nodes"].append({"node": node, "reason": reason})
                    if node in engine_nodes:
                        raise ValueError("engine node Tetragon agent is unavailable or ambiguous")
                    continue
                by_node[node] = agent["metadata"]["name"]
                agent_uids[node] = agent["metadata"]["uid"]
                result["agents"].append(
                    {"node": node, "pod_uid": agent["metadata"]["uid"], "restart_count": state.get("restartCount")}
                )
            stage = "container_scope"
            containers = {}
            for pod in pods:
                if pod.get("status", {}).get("phase") != "Running" or pod["metadata"].get("deletionTimestamp"):
                    continue
                node = pod.get("spec", {}).get("nodeName")
                if node not in by_node and node not in engine_nodes:
                    if not any(row["node"] == node for row in result["unavailable_nodes"]):
                        result["unavailable_nodes"].append({"node": node, "reason": "scoped_node_unavailable"})
                    continue
                for c in pod.get("status", {}).get("containerStatuses", []):
                    cid = str(c.get("containerID", "")).removeprefix("containerd://")
                    if not re.fullmatch(r"[a-f0-9]{64}", cid) or not c.get("state", {}).get("running"):
                        continue
                    if cid in containers:
                        raise ValueError("scoped container is ambiguous")
                    containers[cid] = {
                        "node": pod["spec"]["nodeName"],
                        "namespace": self.namespace,
                        "pod_uid": pod["metadata"]["uid"],
                        "pod_name": pod["metadata"]["name"],
                        "labels": {k: v for k, v in pod["metadata"].get("labels", {}).items() if k in label_keys},
                        "container_id": cid,
                        "container_name": c["name"],
                    }
            containers_by_node = {}
            for cid, container in containers.items():
                containers_by_node.setdefault(container["node"], set()).add(cid)
            coverage_by_node = {
                node: {
                    "node": node,
                    "agent_pod_uid": agent_uids.get(node),
                    "scoped_container_count": len(containers_by_node[node]),
                    "sampled_container_count": None,
                    "process_count": None,
                    "clock_sample": False,
                }
                for node in sorted(containers_by_node)
            }
            result["node_coverage"] = list(coverage_by_node.values())
            gateway = self._gateway_binding(by_node)
            if gateway is not None and self._clock_gateway_generation is None:
                self._clock_gateway_generation = gateway
            if gateway != self._clock_gateway_generation:
                gateway = None
            clock_samples = []
            stage = "process_probe"
            for node, coverage in coverage_by_node.items():
                if node not in by_node:
                    raise ValueError("scoped node has no ready Tetragon agent")
                cids = containers_by_node[node]
                first = self._node_clock(by_node[node]) if gateway is not None else None
                raw = self.kube(
                    "exec",
                    by_node[node],
                    "-c",
                    sensor_container(),
                    "--",
                    "sh",
                    "-c",
                    PROC_SCAN,
                    "byul-proc-scan",
                    *sorted(cids),
                    namespace=os.environ.get("BYUL_SENSOR_NAMESPACE", "kube-system"),
                )
                if first is not None:
                    sample = make_clock_sample(
                        first,
                        self._node_clock(by_node[node]),
                        node=node,
                        session=self.gateway_session,
                        context=self.context,
                        agent_uid=agent_uids[node],
                        gateway=gateway,
                    )
                    if sample is not None:
                        clock_samples.append(sample)
                if len(raw) > 2 * 1024 * 1024:
                    raise ValueError("identity process snapshot exceeds limit")
                fields = raw.split("\0")
                if fields[-1] != "" or (len(fields) - 1) % 9:
                    raise ValueError("identity process snapshot is incomplete")
                sampled_containers = set()
                node_records = []
                for i in range(0, len(fields) - 1, 9):
                    cid, pid, ns, ticks, npid, binary, hz, file_id, alias = fields[i : i + 9]
                    if (
                        cid not in cids
                        or not re.fullmatch(r"pid:\[\d+\]", ns)
                        or not binary.startswith("/")
                        or not re.fullmatch(r"\d+:\d+", file_id)
                        or (alias and not alias.startswith("/"))
                    ):
                        raise ValueError("invalid identity process sample")
                    row = {
                        **containers[cid],
                        "node_pid": int(pid),
                        "pidns": int(ns[5:-1]),
                        "start_ticks": int(ticks),
                        "clock_ticks": int(hz),
                        "ns_pid": int(npid),
                        "binary": binary,
                        "binary_file_id": file_id,
                        "binary_aliases": [{"path": alias, "file_id": file_id}] if alias else [],
                        "stable": True,
                    }
                    node_records.append(row)
                    sampled_containers.add(cid)
                result["records"].extend(node_records)
                coverage["sampled_container_count"] = len(sampled_containers)
                coverage["process_count"] = len(node_records)
            # Keep the collected coverage diagnostics on failure. An engine
            # waiting for its first container also requires an agent.
            if engine_nodes - by_node.keys():
                stage = "agent_coverage"
                raise ValueError("engine node has no Tetragon agent")
            if gateway is not None and self._gateway_binding(by_node) == gateway:
                clock_samples = self._retain_clock_samples(clock_samples, gateway, agent_uids)
            else:
                clock_samples = []
            if clock_samples:
                result["clock_samples"] = clock_samples
                for sample in clock_samples:
                    if sample["node"] in coverage_by_node:
                        coverage_by_node[sample["node"]]["clock_sample"] = True
            if self.gateway_pod is not None or self.gateway_selector is not None:
                result["clock_collection"] = (
                    "ready" if clock_samples else "gateway_binding_unavailable" if gateway is None
                    else "sample_unavailable"
                )
            stage = "policy_projection"
            for policy in policies:
                probes = comparable_spec(policy["spec"]).get("kprobes", [])
                result["policies"].append(
                    {
                        "namespace": self.namespace,
                        "name": policy["metadata"]["name"],
                        "selector": policy["spec"].get("podSelector", {}).get("matchLabels", {}),
                        "kernel_identity": bool(probes) and all(p.get("data") == KERNEL_DATA for p in probes),
                    }
                )
        except (OSError, ValueError, KeyError, TypeError, AttributeError, StopIteration):
            result.update(
                state="error", error="scoped process identities could not be verified", error_stage=stage,
                records=[], policies=[],
            )
            result.pop("clock_samples", None)
            for coverage in result["node_coverage"]:
                coverage["clock_sample"] = False
        result["generated_at"] = datetime.now(timezone.utc).isoformat()
        self._publish(result)
        return result

    def _publish(self, result):
        session = self.gateway_session if result.get("clock_samples") else None
        if not self._has_published or session != self._published_clock_session:
            retired = retire_clock_snapshot(self.output, context=self.context)
            if retired is not None:
                atomic_json(history_path(self.output), retired, mode=0o640, reader_gid=self.reader_gid)
        atomic_json(self.output, result, mode=0o640, reader_gid=self.reader_gid)
        self._published_clock_session = session
        self._has_published = True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    add_cli_context(parser, namespace=True)
    parser.add_argument("--selector", required=True)
    add_snapshot_output(parser)
    add_watch_mode(parser)
    add_reader_group(parser)
    add_poll_interval(parser)
    parser.add_argument("--clock-gateway-selector", help="label selector matching the single ready Gateway Pod")
    parser.add_argument("--clock-gateway-pod", help="Gateway Pod on this Linux host, in --namespace")
    parser.add_argument("--clock-gateway-session-id", help="current Gateway observation_session_id")
    parser.add_argument(
        "--clock-history",
        type=float,
        default=CLOCK_HISTORY_S,
        help="seconds of recent clock samples kept in each snapshot (0 keeps only the current cycle)",
    )
    args = parser.parse_args()
    if args.interval < 1:
        parser.error("interval must be at least one second")
    try:
        collector = IdentityCollector(
            args.context,
            args.namespace,
            args.selector,
            args.output,
            reader_gid=args.reader_group,
            gateway_pod=args.clock_gateway_pod,
            gateway_session=args.clock_gateway_session_id,
            gateway_selector=args.clock_gateway_selector,
            clock_history_s=args.clock_history,
        )
    except ValueError as error:
        parser.error(str(error))
    while True:
        result = collector.collect()
        status = {"state": result["state"], "processes": len(result["records"])}
        if args.clock_gateway_pod is not None or args.clock_gateway_selector is not None:
            status["clock_samples"] = len(result.get("clock_samples", []))
        print(json.dumps(status), flush=True)
        if not args.watch:
            return 0 if result["state"] == "ok" else 1
        time.sleep(args.interval)


if __name__ == "__main__":
    raise SystemExit(main())
