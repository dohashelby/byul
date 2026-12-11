"""Activate only the two existing owned Environment S deployments."""

from contextlib import ExitStack, contextmanager
from copy import deepcopy
import re
import time

from guard.models import canonical_json, sha256_hex
from guard.runtime.bounded import capture_pipes, strict_json
from guard.runtime.kubernetes_binding import validate_container_binding, verify_owned_pod

from .req08_campaign import Req08OwnedDeployments
from .req08_timing import ENGINE_READY_TIMEOUT_S, GATEWAY_READY_TIMEOUT_S, POD_RUNNING_TIMEOUT_S, Req08StageTimeout


_NAMESPACE = "serving-lab"
_ANNOTATION = "guard.byul/req08-deployment-sha256"
_DEPLOYMENTS = {"engine": "serving-engine", "gateway": "serving-gateway"}


class Req08KubernetesDeployments:
    """Existing kubectl context, approved side-specific inputs, and node stager."""

    deployment_annotation = _ANNOTATION

    def __init__(self, *, context, namespace_uid, seeds, stage_node, preserve, runner=capture_pipes):
        if (type(context) is not str or not re.fullmatch(r"[A-Za-z0-9._:@/-]{1,200}", context)
                or type(namespace_uid) is not str or set(seeds) != {"candidate", "baseline"}
                or not all(callable(x) for x in (stage_node, preserve, runner))):
            raise ValueError("SGLANG_REQ08_OWNED_KUBERNETES_SCOPE_INVALID")
        self.context, self.namespace_uid, self.seeds = context, namespace_uid, seeds
        self.stage_node, self.preserve, self.runner = stage_node, preserve, runner

    def hooks(self):
        return Req08OwnedDeployments(self.stage_node, self.activate, self.wait_ready, self.preserve)

    def _call(self, command, *, value=None, timeout=15, readiness_role=None):
        result = self.runner(["kubectl", "--context=" + self.context, "--namespace=" + _NAMESPACE, *command],
            timeout=timeout, env_extra={}, max_stdout_bytes=2 * 1024 * 1024, max_stderr_bytes=4096,
            input_bytes=canonical_json(value) if value is not None else None)
        if readiness_role is not None and (result["capture"].get("timed_out") is True
                or b"timed out waiting for the condition" in result["stderr_bytes"].lower()):
            raise Req08StageTimeout(readiness_role, "ready")
        if result["returncode"] != 0 or result["capture"]["complete"] is not True:
            raise ValueError("SGLANG_REQ08_KUBERNETES_OPERATION_FAILED")
        return strict_json(result["stdout_bytes"], limit=2 * 1024 * 1024)

    def _namespace(self):
        doc = self._call(["get", "namespace", _NAMESPACE, "-o", "json"])
        if (doc["kind"] != "Namespace" or doc["metadata"]["name"] != _NAMESPACE
                or doc["metadata"]["uid"] != self.namespace_uid or doc["metadata"].get("deletionTimestamp")):
            raise ValueError("SGLANG_REQ08_KUBERNETES_NAMESPACE_CHANGED")
        return doc

    def _deployment(self, role):
        name = _DEPLOYMENTS[role]
        doc = self._call(["get", "deployment", name, "-o", "json"])
        if (doc["kind"] != "Deployment" or doc["metadata"]["name"] != name
                or doc["metadata"]["namespace"] != _NAMESPACE or doc["metadata"].get("deletionTimestamp")
                or doc["spec"]["replicas"] not in (0, 1) or doc["spec"]["strategy"]["type"] != "Recreate"):
            raise ValueError("SGLANG_REQ08_KUBERNETES_DEPLOYMENT_CHANGED")
        return doc

    def _restore(self, role, prior, applied):
        annotation = self.deployment_annotation
        current = self._deployment(role)
        if (current["metadata"]["uid"] != prior["metadata"]["uid"]
                or current["spec"] != applied["spec"]
                or current["metadata"].get("annotations", {}).get(annotation) != applied["metadata"]["annotations"][annotation]):
            raise ValueError("SGLANG_REQ08_ROLLBACK_CURRENT_DEPLOYMENT_CHANGED")
        replacement = deepcopy(current)
        replacement["spec"] = prior["spec"]
        annotations = replacement["metadata"]["annotations"]
        if annotation in prior["metadata"].get("annotations", {}):
            annotations[annotation] = prior["metadata"]["annotations"][annotation]
        else:
            del annotations[annotation]
        self._call(["replace", "-f", "-", "-o", "json"], value=replacement)

    def _apply(self, role, requested, staged, cleanup, *, expected_prior_spec_sha256=None):
        annotation = self.deployment_annotation
        prior = self._deployment(role)
        if expected_prior_spec_sha256 is not None and sha256_hex(canonical_json(prior["spec"])) != expected_prior_spec_sha256:
            raise ValueError("SGLANG_OWNED_KUBERNETES_PRIOR_SPEC_CHANGED")
        if (requested["metadata"]["name"] != _DEPLOYMENTS[role]
                or requested["metadata"]["namespace"] != _NAMESPACE
                or requested["spec"]["selector"] != prior["spec"]["selector"]
                or requested["spec"]["replicas"] != 1 or requested["spec"]["strategy"]["type"] != "Recreate"):
            raise ValueError("SGLANG_REQ08_KUBERNETES_DEPLOYMENT_NOT_OWNED")
        existing, = [c for c in prior["spec"]["template"]["spec"]["containers"] if c["name"] == role]
        chosen, = [c for c in requested["spec"]["template"]["spec"]["containers"] if c["name"] == role]
        if (not re.fullmatch(r"[a-z0-9][a-z0-9._:/-]*@sha256:[a-f0-9]{64}", chosen["image"])
                or (role == "gateway" and chosen["image"] != existing["image"])):
            raise ValueError("SGLANG_REQ08_KUBERNETES_IMAGE_NOT_PINNED")
        replacement = deepcopy(prior)
        replacement["spec"]["replicas"] = 1
        replacement["spec"]["template"] = requested["spec"]["template"]
        replacement["metadata"].setdefault("annotations", {})[annotation] = staged["deployment_sha256"]
        applied = self._call(["replace", "-f", "-", "-o", "json"], value=replacement)
        cleanup.callback(self._restore, role, prior, applied)
        if (applied["metadata"].get("uid") != prior["metadata"]["uid"]
                or applied["metadata"].get("annotations", {}).get(annotation) != staged["deployment_sha256"]):
            raise ValueError("SGLANG_REQ08_KUBERNETES_REPLACEMENT_NOT_OBSERVED")

    def _pod(self, role, requested, namespace, timeout=POD_RUNNING_TIMEOUT_S):
        template = requested["spec"]["template"]
        chosen, = [c for c in template["spec"]["containers"] if c["name"] == role]
        labels = template["metadata"]["labels"]
        if any(not re.fullmatch(r"[A-Za-z0-9._/-]+", p) for p in (*labels, *labels.values())):
            raise ValueError("SGLANG_REQ08_OWNED_POD_SELECTOR_INVALID")
        selector = ",".join(f"{name}={value}" for name, value in sorted(labels.items()))
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            response = self._call(["get", "pods", "--selector=" + selector, "-o", "json"])
            current = []
            for pod in response["items"]:
                metadata = pod["metadata"]
                if metadata.get("deletionTimestamp") or pod["status"].get("phase") != "Running":
                    continue
                containers = [c for c in pod["spec"]["containers"] if c["name"] == role]
                statuses = [c for c in pod["status"].get("containerStatuses", []) if c["name"] == role]
                if (len(containers) != 1 or len(statuses) != 1 or "running" not in statuses[0].get("state", {})
                        or any(containers[0].get(p) != chosen.get(p) for p in ("image", "command", "args"))):
                    continue
                mounts = {m["mountPath"]: m for m in containers[0].get("volumeMounts", [])}
                if any(any(mounts.get(m["mountPath"], {}).get(k) != v for k, v in m.items()) for m in chosen["volumeMounts"]):
                    continue
                state = statuses[0]
                binding = {"namespace": _NAMESPACE, "namespace_uid": namespace["metadata"]["uid"],
                    "pod": metadata["name"], "pod_uid": metadata["uid"], "container": role,
                    "container_id": state["containerID"], "image": chosen["image"], "image_id": state["imageID"],
                    "restart_count": state["restartCount"], "node": pod["spec"]["nodeName"],
                    "pod_ip": pod["status"]["podIP"], "started_at": state["state"]["running"]["startedAt"]}
                validate_container_binding(binding)
                verify_owned_pod(pod, namespace["metadata"], binding, labels.get("guard.run"), require_ready=False)
                current.append(binding)
            if len(current) == 1:
                return current[0]
            if len(current) > 1:
                raise ValueError("SGLANG_REQ08_OWNED_POD_AMBIGUOUS")
            time.sleep(0.5)
        raise Req08StageTimeout(role, "running")

    @contextmanager
    def activate(self, *, side, engine, gateway, staged):
        seed = deepcopy(self.seeds[side])
        namespace = self._namespace()
        binding = seed["kubernetes"]
        probe = binding["probe"]
        validate_container_binding(probe)
        probe_doc = self._call(["get", "pod", probe["pod"], "-o", "json"])
        verify_owned_pod(probe_doc, namespace["metadata"], probe, binding["run_id"])
        if binding["context"] != self.context:
            raise ValueError("SGLANG_REQ08_KUBERNETES_CONTEXT_CHANGED")
        with ExitStack() as cleanup:
            for role, workload in (("engine", engine), ("gateway", gateway)):
                self._apply(role, workload, staged[role], cleanup)
            binding["engine"] = self._pod("engine", engine, namespace)
            gateway_binding = self._pod("gateway", gateway, namespace)
            engine_container, = [c for c in engine["spec"]["template"]["spec"]["containers"] if c["name"] == "engine"]
            seed["engine"]["trusted_url"] = f'http://{binding["engine"]["pod_ip"]}:8000'
            seed["engine"]["command"] = engine_container["command"]
            seed.setdefault("comparison_config", {}).setdefault("launch", {})["argv"] = engine_container["args"]
            seed["req08_gateway"] = {"binding": gateway_binding,
                "run_label": gateway["spec"]["template"]["metadata"]["labels"].get("guard.run")}
            yield seed

    def wait_ready(self, *, side, role, target):
        namespace = self._namespace()
        binding = target["kubernetes"]["engine"] if role == "engine" else target["req08_gateway"]["binding"]
        run = target["kubernetes"]["run_id"] if role == "engine" else target["req08_gateway"]["run_label"]
        timeout = ENGINE_READY_TIMEOUT_S if role == "engine" else GATEWAY_READY_TIMEOUT_S
        self._call(["wait", "pod/" + binding["pod"], "--for=condition=Ready", f"--timeout={timeout}s", "-o", "json"],
                   timeout=timeout + 5, readiness_role=role)
        pod = self._call(["get", "pod", binding["pod"], "-o", "json"])
        verify_owned_pod(pod, namespace["metadata"], binding, run)
