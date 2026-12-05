"""Existing container_config dispatch for A-2's selected Kubernetes consumers."""
from pathlib import Path

from guard.models import DataOrigin, ORIGIN_STRENGTH, canonical_json, sha256_hex, utcnow
from guard.runtime.bounded import strict_json
from guard.runtime.kubernetes_http import KubernetesHTTP, KubernetesBindingError, REQUEST_BINDING_PROFILE
from .http_common import Ctx, HttpCheckExecutor
from .running_image_approval import PROFILE, validate_image_approval_policy, collect_kubernetes_running_image_approval
from .container_config import collect_kubernetes_process_permissions


def normalize_process_capture_paths(value):
    from guard.runtime.kubernetes_process import paths
    return paths(value)


def validate_process_capture_target(target,environment):
    from guard.runtime.kubernetes_process import source
    KubernetesHTTP(target,environment,duration=300,profile=REQUEST_BINDING_PROFILE)
    source()


def collect_process_capture(environment,target,*,binary='kubectl',duration=300,candidate_paths=None,runner=None):
    transport=KubernetesHTTP(target,environment,duration=duration,binary=binary,
                             runner=runner,profile=REQUEST_BINDING_PROFILE)
    return transport.process_snapshot(candidate_paths)


from .lifecycle_common_input_consumption import LifecycleCommonInputConsumer


class KubernetesContainerConfigExecutor(LifecycleCommonInputConsumer, HttpCheckExecutor):
    name="container_config"
    version="0.3.0"
    requires_roles=False
    requires_route_scope=False
    functional_via="engine"

    def __init__(self,cfg,*,runner=None,environ=None,expected_target_sha256=None,supply_window_role_digests=None):
        super().__init__(cfg,environ=environ)
        # SUP-04 before-main window role files (2026-12-04): only the coordinator's pins are read.
        self._supply_window_role_digests=supply_window_role_digests
        if expected_target_sha256 is not None and (type(expected_target_sha256) is not str
                or len(expected_target_sha256)!=64 or any(c not in "0123456789abcdef" for c in expected_target_sha256)):
            raise ValueError("KUBERNETES_CONTAINER_CONFIGURATION_INVALID")
        self._kubectl_runner=runner
        self._expected_target_sha256=expected_target_sha256

    def validate_policy(self,check,values):
        if (check.id=="PLT-01" and check.executor==self.name and any(
                obs.key=="permission_scan_complete" and obs.type=="bool" for obs in check.required_observations)):
            from guard.core.select import check_policy_value
            try:
                if type(values) is not dict:raise ValueError
                for param in check.policy_params:
                    if param.required and param.key not in values:raise ValueError
                    if param.key in values:check_policy_value(check.id,param.key,param.type,values[param.key])
            except (ValueError,TypeError):
                raise ValueError("KUBERNETES_PROCESS_PERMISSION_POLICY_INVALID") from None
            return
        if check.id!="SUP-04" or getattr(check,"collection_profile",None)!=PROFILE:
            raise ValueError("KUBERNETES_CONTAINER_PROFILE_UNSUPPORTED")
        validate_image_approval_policy(values)
        from .kubernetes_image_approval import scope_mode
        if scope_mode(check):
            # Pack @41: the enterprise-approved launch (2026-12-04 decision chain).
            from .node_execution_scope import LAUNCH_POLICY_KEY,validate_launch_policy
            validate_launch_policy(values.get(LAUNCH_POLICY_KEY))
        elif "normal" in self.cfg or "challenge" in self.cfg:
            raise ValueError("KUBERNETES_CONTAINER_SCOPE_CONFIGURATION_INVALID")

    def run(self,check,env,policy_values,adapter,workdir):
        self.validate_policy(check,policy_values)
        try:
            if (set(self.cfg)-{"target","kubectl_binary","max_duration_seconds","node_image_verification","worker_prepared",
                               "normal","challenge"}
                    or ("normal" in self.cfg or "challenge" in self.cfg) and check.id!="SUP-04"
                    or adapter is None
                    or self.cfg.get("node_image_verification") not in (None,"local-containerd-v1","local-k3s-containerd-v1")
                    or self.cfg.get("node_image_verification") is not None and check.id!="SUP-04"):
                raise ValueError
            if 'worker_prepared' in self.cfg:
                from guard.collectors.worker_security import load_prepared
                if check.id not in {'PLT-01','PLT-04'}:raise ValueError
                load_prepared(self.cfg['worker_prepared'])
            with Path(self.cfg["target"]).open("rb") as stream:
                target=strict_json(stream.read(65537),limit=65536)
            if self._expected_target_sha256 is not None and sha256_hex(canonical_json(target))!=self._expected_target_sha256:
                raise ValueError
        except (KeyError,TypeError,ValueError,OSError):
            raise ValueError("KUBERNETES_CONTAINER_CONFIGURATION_INVALID") from None
        transport=KubernetesHTTP(target,env,duration=self.cfg.get("max_duration_seconds",30),
            binary=self.cfg.get("kubectl_binary","kubectl"),runner=self._kubectl_runner,profile=REQUEST_BINDING_PROFILE)
        ctx=Ctx(check=check,env=env,adapter=adapter,target=target,policy_values=policy_values,
            timeout=3.0,allow_mutating=False,keys={},secrets=[],cprobe=transport,
            workdir=workdir,started=utcnow())
        if 'worker_prepared' in self.cfg:ctx._worker_security_prepared=self.cfg['worker_prepared']
        if check.id=="SUP-04":
            ctx._supply_window_role_digests=self._supply_window_role_digests
            ctx._supply_window_cfg=self.cfg
        draft=self._finish(ctx)
        draft.cleanup_errors.extend(transport.report()["cleanup_errors"])
        # Source provenance can only lower the existing draft, including an
        # artifact failure's DECLARED ceiling. A real-target flag alone never
        # promotes an EXAMPLE ENV or a live producer's EXAMPLE record.
        origins=[draft.data_origin,DataOrigin(transport.process_observation_origin)]
        if hasattr(ctx,"_kubernetes_process_data_origin"):
            origins.append(DataOrigin(ctx._kubernetes_process_data_origin))
        if hasattr(ctx,"_kubernetes_image_data_origin"):
            origins.append(DataOrigin(ctx._kubernetes_image_data_origin))
        draft.data_origin=min(origins,key=lambda origin:ORIGIN_STRENGTH[origin])
        return draft

    def collect(self,ctx):
        if ctx.check.id=="PLT-01":
            return collect_kubernetes_process_permissions(ctx)
        if self.cfg.get("node_image_verification") is not None:
            from .kubernetes_image_approval import collect
            return collect(ctx,containerd_address=('/run/k3s/containerd/containerd.sock'
                if self.cfg['node_image_verification']=='local-k3s-containerd-v1' else None))
        snapshots=[]
        for _ in range(2):
            try:snapshots.append(ctx.cprobe.snapshot())
            except KubernetesBindingError:snapshots.append({})
        observations,normal,challenges,summary=collect_kubernetes_running_image_approval(ctx,*snapshots)
        summary["kubernetes"]=ctx.cprobe.report()
        summary["dispatch"]={"connected":True,"scope":"api-metadata-only",
            "runtime_image_approval_connected":False,"whole_run_coverage_verified":False}
        summary["fixture"]["snapshot_profile"]="kubernetes-owned-pod-api-read-v1"
        summary["limitations"].append("The existing product dispatcher consumes API snapshots only; runtime image approval and inference remain unavailable.")
        return observations,normal,challenges,summary
