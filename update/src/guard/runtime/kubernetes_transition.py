"""Read-only baseline→candidate gate. It never deploys, deletes or claims GPU release."""
import math
from pathlib import Path
from stat import S_ISREG
import time

from guard.collectors.file import load_bounded_json
from guard.configuration import STAGED_PASSIVE_HOP_EXECUTORS, reviewed_normal_executors, staged_observer_executors
from .kubernetes_binding import verify_owned_pod
from .kubernetes_http import KubernetesHTTP, INPUT_VALIDATION_PROFILE, REQUEST_BINDING_PROFILE


class KubernetesTransition:
    def __init__(self,envs,side_configs,*,timeout=300,poll_interval=0.25,runner=None,clock=None,sleep=None,
                 candidate_binding="prebound",require_baseline_absence=False,candidate_target_paths=()):
        if (type(timeout) not in (int,float) or not math.isfinite(timeout) or not 0<timeout<=300
                or type(poll_interval) not in (int,float) or not math.isfinite(poll_interval) or not 0.01<=poll_interval<=5):
            raise ValueError("KUBERNETES_TRANSITION_CONFIGURATION_INVALID")
        if candidate_binding not in {"prebound","after_baseline"}:
            raise ValueError("KUBERNETES_CANDIDATE_BINDING_MODE_INVALID")
        if type(require_baseline_absence) is not bool or require_baseline_absence and candidate_binding != "after_baseline":
            raise ValueError("KUBERNETES_BASELINE_ABSENCE_SCOPE_INVALID")
        self.clock=clock or time.monotonic;self.sleep=sleep or time.sleep
        self.duration=timeout;self.deadline=self.clock()+timeout;self.interval=poll_interval
        self.transports={};self.events=[];self.candidate_binding=candidate_binding
        self.require_baseline_absence=require_baseline_absence
        self.additional_candidate_targets = tuple(candidate_target_paths)
        self.envs=dict(zip(("baseline","candidate"),envs));self.side_configs=side_configs;self.runner=runner
        supported={"request_binding":REQUEST_BINDING_PROFILE,"input_validation":INPUT_VALIDATION_PROFILE}
        reviewed = [reviewed_normal_executors(cfg) for cfg in side_configs.values()]
        if candidate_binding == "after_baseline" and len(reviewed) == 2 and reviewed[0] and reviewed[0] == reviewed[1]:
            supported.update({name: supported.get(name, REQUEST_BINDING_PROFILE) for name in reviewed[0]})
            if 'input_validation' in reviewed[0] and all(env.engine.name == 'sglang' for env in self.envs.values()):
                # Staged ownership uses no request. The check executors select
                # their SGLang token or candidate input transport independently.
                supported['input_validation'] = REQUEST_BINDING_PROFILE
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
        if candidate_binding == "after_baseline" and any(
                path.exists() or path.is_symlink() for path in self._candidate_target_paths()):
            raise ValueError("KUBERNETES_CANDIDATE_BINDING_MUST_BE_FRESH")
        for side in ("baseline","candidate"):
            if side=="candidate" and candidate_binding=="after_baseline":
                continue
            self.transports[side]=self._load(side)
        if "candidate" in self.transports:self._verify_pair()

    def _load(self,side):
        transports=[]
        for name in self.executors:
            cfg=self.side_configs[side][name]
            target=load_bounded_json(cfg["target"])
            transport=KubernetesHTTP(target,self.envs[side],duration=self.duration,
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
        if self.require_baseline_absence and (a["run_id"] == b["run_id"]
                or a["probe"]["pod_uid"] == b["probe"]["pod_uid"]
                or a["probe"]["container_id"] == b["probe"]["container_id"]):
            raise ValueError("KUBERNETES_TRANSITION_TARGETS_UNVERIFIED")

    def prepare_baseline(self):
        self.transports["baseline"]._verify()
        self.events.append("BASELINE_READY_OBSERVED")

    @staticmethod
    def _pods_ready(transport, pods):
        return all(any(row.get("type")=="Ready" and row.get("status")=="True" for row in pod["status"].get("conditions",[]))
            and next(row for row in pod["status"]["containerStatuses"] if row["name"]==transport.binding[role]["container"]).get("ready") is True
            for role,pod in pods.items())

    def _candidate_admitted(self, candidate, pods):
        ready=self._pods_ready(candidate, pods)
        if ready:
            candidate._verify()
            self.events.append("CANDIDATE_READY_OBSERVED")
        return ready

    def _baseline_pod(self, transport, role):
        expected = transport.binding[role]
        ns = transport._call(["get", "namespace", expected["namespace"], "-o", "json"])
        meta = ns["metadata"]
        if meta.get("uid") != expected["namespace_uid"] or meta.get("deletionTimestamp"):
            raise ValueError
        pod = transport._call([f"--namespace={expected['namespace']}", "get", "pod", expected["pod"],
                               "--ignore-not-found", "-o", "json"], allow_empty=True)
        if pod is None:
            return None, True
        if pod["metadata"].get("uid") != expected["pod_uid"]:
            raise ValueError
        try:
            verify_owned_pod(pod, meta, expected, transport.binding["run_id"], require_ready=False, terminated=True)
            return pod, True
        except ValueError:
            verify_owned_pod(pod, meta, expected, transport.binding["run_id"], require_ready=False, allow_terminating=True)
            return pod, False

    def _candidate_target_paths(self):
        common_paths = (Path(self.side_configs["candidate"][name]["target"]) for name in self.executors)
        return tuple(dict.fromkeys((*common_paths, *self.additional_candidate_targets)))

    def _candidate_targets_published(self):
        try:
            for path in self._candidate_target_paths():
                if not S_ISREG(path.lstat().st_mode):
                    raise ValueError("KUBERNETES_CANDIDATE_TARGET_FILE_INVALID")
        except FileNotFoundError:
            return False
        return True

    def candidate_ready(self, *, on_baseline_absent=None):
        if on_baseline_absent is not None and not self.require_baseline_absence:
            raise ValueError("KUBERNETES_BASELINE_ABSENCE_SCOPE_INVALID")
        # This is a transition wait budget, independent of baseline request time.
        self.deadline=self.clock()+self.duration
        for value in self.transports.values():value.deadline=self.deadline
        transport=self.transports["baseline"]
        self.events.append("WAITING_BASELINE_API_TERMINATION")
        while self.clock()<self.deadline:
            try:
                pod, stopped = self._baseline_pod(transport, "engine")
                if stopped:
                    if "BASELINE_API_TERMINATION_OBSERVED" not in self.events:self.events.append("BASELINE_API_TERMINATION_OBSERVED")
                    if self.require_baseline_absence:
                        probe, _ = self._baseline_pod(transport, "probe")
                        if pod is not None or probe is not None:
                            if "WAITING_BASELINE_PODS_ABSENT" not in self.events:
                                self.events.append("WAITING_BASELINE_PODS_ABSENT")
                            self.sleep(min(self.interval,max(0,self.deadline-self.clock())))
                            continue
                        if "BASELINE_PODS_ABSENT" not in self.events:
                            if any(path.exists() or path.is_symlink() for path in self._candidate_target_paths()):
                                self.events.append("CANDIDATE_BINDING_PUBLISHED_BEFORE_BASELINE_ABSENCE")
                                raise ValueError("KUBERNETES_CANDIDATE_BINDING_MUST_BE_FRESH")
                            if on_baseline_absent is not None:
                                on_baseline_absent()
                            self.events.append("BASELINE_PODS_ABSENT")
                            # A sealed absence ends teardown. Give the new candidate its own bounded window.
                            self.deadline = self.clock() + self.duration
                            transport.deadline = self.deadline
                    if "candidate" not in self.transports:
                        try:
                            if not self.require_baseline_absence or self._candidate_targets_published():
                                self.transports["candidate"]=self._load("candidate")
                                self._verify_pair()
                        except FileNotFoundError:
                            pass
                        if "candidate" not in self.transports:
                            if "WAITING_CANDIDATE_BINDING" not in self.events:self.events.append("WAITING_CANDIDATE_BINDING")
                            self.sleep(min(self.interval,max(0,self.deadline-self.clock())))
                            continue
                    candidate=self.transports["candidate"]
                    pods=candidate._verify(require_ready=False)
                    if self._candidate_admitted(candidate,pods):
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
