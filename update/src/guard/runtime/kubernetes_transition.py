"""Read-only baseline→candidate gate. It never deploys, deletes or claims GPU release."""
import math
from pathlib import Path
import time

from guard.collectors.file import load_bounded_json
from guard.configuration import STAGED_PASSIVE_HOP_EXECUTORS, reviewed_normal_executors, staged_observer_executors
from .kubernetes_binding import verify_owned_pod
from .kubernetes_http import KubernetesHTTP, INPUT_VALIDATION_PROFILE, REQUEST_BINDING_PROFILE


# Upper bound of the read-only wait for the candidate (2026-12-01 user decision: 600 s,
# so removing the baseline Pod and loading the candidate model fits on one L4).
MAX_TRANSITION_SECONDS=600
# The per-call bound of the Kubernetes HTTP transport (its own constructor limit).
TRANSPORT_MAX_SECONDS=300


class KubernetesTransition:
    def __init__(self,envs,side_configs,*,timeout=300,poll_interval=0.25,runner=None,clock=None,sleep=None,candidate_binding="prebound"):
        if (type(timeout) not in (int,float) or not math.isfinite(timeout) or not 0<timeout<=MAX_TRANSITION_SECONDS
                or type(poll_interval) not in (int,float) or not math.isfinite(poll_interval) or not 0.01<=poll_interval<=5):
            raise ValueError("KUBERNETES_TRANSITION_CONFIGURATION_INVALID")
        if candidate_binding not in {"prebound","after_baseline"}:
            raise ValueError("KUBERNETES_CANDIDATE_BINDING_MODE_INVALID")
        self.clock=clock or time.monotonic;self.sleep=sleep or time.sleep
        self.duration=timeout;self.deadline=self.clock()+timeout;self.interval=poll_interval
        self.transports={};self.events=[];self.candidate_binding=candidate_binding
        self.envs=dict(zip(("baseline","candidate"),envs));self.side_configs=side_configs;self.runner=runner
        supported={"request_binding":REQUEST_BINDING_PROFILE,"input_validation":INPUT_VALIDATION_PROFILE}
        reviewed = [reviewed_normal_executors(cfg) for cfg in side_configs.values()]
        if candidate_binding == "after_baseline" and len(reviewed) == 2 and reviewed[0] and reviewed[0] == reviewed[1]:
            supported.update({name: supported.get(name, REQUEST_BINDING_PROFILE) for name in reviewed[0]})
        if candidate_binding == "after_baseline" and all(
                staged_observer_executors(cfg) == STAGED_PASSIVE_HOP_EXECUTORS for cfg in side_configs.values()):
            supported.update(dict.fromkeys(sorted(STAGED_PASSIVE_HOP_EXECUTORS), REQUEST_BINDING_PROFILE))
        if candidate_binding == "after_baseline" and len(side_configs) == 2 and all(
                staged_observer_executors(cfg) == {"supply_boot"} for cfg in side_configs.values()):
            supported["supply_boot"] = REQUEST_BINDING_PROFILE
        if candidate_binding == "after_baseline" and len(side_configs) == 2 and all(
                staged_observer_executors(cfg) == {"observation_state"} for cfg in side_configs.values()):
            supported["observation_state"] = REQUEST_BINDING_PROFILE
        selected={side:tuple(name for name in supported
            if side_configs[side].get("executors",{}).get(name)=="kubernetes")
            for side in ("baseline","candidate")}
        if not selected["baseline"] or selected["baseline"]!=selected["candidate"]:
            raise ValueError("KUBERNETES_TRANSITION_SCOPE_UNSUPPORTED")
        self.executors=selected["baseline"]
        self.profiles=supported
        self.executor=self.executors[0]
        self.profile=supported[self.executor]
        for side in ("baseline","candidate"):
            cfg=side_configs[side]
            if side=="candidate" and candidate_binding=="after_baseline":
                if any(Path(cfg[name]["target"]).exists() for name in self.executors):
                    raise ValueError("KUBERNETES_CANDIDATE_BINDING_MUST_BE_FRESH")
                continue
            self.transports[side]=self._load(side)
        if "candidate" in self.transports:self._verify_pair()

    def _load(self,side):
        transports=[]
        for name in self.executors:
            cfg=self.side_configs[side][name]
            target=load_bounded_json(cfg["target"])
            # Each transport bounds itself to 300 s; its deadline is then set to this transition's (up to 600 s).
            transport=KubernetesHTTP(target,self.envs[side],duration=min(self.duration,TRANSPORT_MAX_SECONDS),
                binary=cfg.get("kubectl_binary","kubectl"),runner=self.runner,profile=self.profiles[name],clock=self.clock)
            transport.deadline=self.deadline
            transports.append(transport)
        # One side has one selected HTTP workload. Check every participating
        # executor's target before using one read-only gate for that workload.
        if any(t.target_sha256!=transports[0].target_sha256 for t in transports[1:]):
            raise ValueError("KUBERNETES_TRANSITION_TARGETS_UNVERIFIED")
        return transports[0]

    def _verify_pair(self):
        a,b=[self.transports[s].binding for s in ("baseline","candidate")]
        if a["context"]!=b["context"] or a["engine"]["pod_uid"]==b["engine"]["pod_uid"] or a["engine"]["container_id"]==b["engine"]["container_id"]:
            raise ValueError("KUBERNETES_TRANSITION_TARGETS_UNVERIFIED")

    def prepare_baseline(self):
        self.transports["baseline"]._verify()
        self.events.append("BASELINE_READY_OBSERVED")

    def candidate_ready(self):
        # This is a transition wait budget, independent of baseline request time.
        self.deadline=self.clock()+self.duration
        for value in self.transports.values():value.deadline=self.deadline
        transport=self.transports["baseline"];expected=transport.binding["engine"]
        self.events.append("WAITING_BASELINE_API_TERMINATION")
        while self.clock()<self.deadline:
            try:
                ns=transport._call(["get","namespace",expected["namespace"],"-o","json"])
                meta=ns["metadata"]
                if meta.get("uid")!=expected["namespace_uid"] or meta.get("deletionTimestamp"):raise ValueError
                pod=transport._call([f"--namespace={expected['namespace']}","get","pod",expected["pod"],"--ignore-not-found","-o","json"],allow_empty=True)
                stopped=pod is None
                if pod is not None:
                    if pod["metadata"].get("uid")!=expected["pod_uid"]:raise ValueError
                    try:
                        verify_owned_pod(pod,meta,expected,transport.binding["run_id"],require_ready=False,terminated=True)
                        stopped=True
                    except ValueError:
                        # A selected Pod may still report Running while its
                        # deletion is pending, or while its final phase lags the
                        # container state. Keep waiting on that exact generation;
                        # this neither admits requests nor declares it stopped.
                        verify_owned_pod(pod,meta,expected,transport.binding["run_id"],require_ready=False,allow_terminating=True)
                if stopped:
                    if "BASELINE_API_TERMINATION_OBSERVED" not in self.events:self.events.append("BASELINE_API_TERMINATION_OBSERVED")
                    if "candidate" not in self.transports:
                        try:
                            self.transports["candidate"]=self._load("candidate")
                            self._verify_pair()
                        except FileNotFoundError:
                            if "WAITING_CANDIDATE_BINDING" not in self.events:self.events.append("WAITING_CANDIDATE_BINDING")
                            self.sleep(min(self.interval,max(0,self.deadline-self.clock())))
                            continue
                    candidate=self.transports["candidate"]
                    pods=candidate._verify(require_ready=False)
                    ready=all(any(row.get("type")=="Ready" and row.get("status")=="True" for row in pod["status"].get("conditions",[]))
                        and next(row for row in pod["status"]["containerStatuses"] if row["name"]==candidate.binding[role]["container"]).get("ready") is True
                        for role,pod in pods.items())
                    if ready:
                        candidate._verify()
                        self.events.append("CANDIDATE_READY_OBSERVED")
                        return
                    if "WAITING_CANDIDATE_READY" not in self.events:self.events.append("WAITING_CANDIDATE_READY")
            except Exception:
                self.events.append("RECOVERY_REQUIRED")
                raise ValueError("KUBERNETES_TRANSITION_UNVERIFIED") from None
            self.sleep(min(self.interval,max(0,self.deadline-self.clock())))
        self.events.append("RECOVERY_REQUIRED")
        raise ValueError("KUBERNETES_TRANSITION_TIMEOUT")

    def report(self):
        return {"profile":"kubernetes-owned-transition/1","events":list(self.events),
            "workloads_mutated":False,"gpu_release_verified":False,"rollback_performed":False,
            "candidate_binding":self.candidate_binding,
            "binding_sha256":{side:self.transports[side].report()["binding_sha256"] if side in self.transports else None for side in ("baseline","candidate")},
            "limitations":["API termination/absence and candidate Ready do not prove node-side execution ended or GPU was released.",
                "Operator performs deployment/termination/recovery; this gate sends read-only queries only."]}
