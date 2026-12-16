"""Kubernetes ownership and rollback helpers for selected Seoul trials."""
from contextlib import ExitStack
from copy import deepcopy
from time import monotonic, sleep
from uuid import uuid4
import re

from guard.models import canonical_json, sha256_hex
from guard.runtime.kubernetes_binding import validate_container_binding, verify_owned_pod

from .req08_kubernetes_deployment import Req08KubernetesDeployments

_NAME = re.compile(r"[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?")
_RESOURCES = {
    "Pod": ("pods", "/api/v1"),
    "ConfigMap": ("configmaps", "/api/v1"),
    "Secret": ("secrets", "/api/v1"),
    "NetworkPolicy": ("networkpolicies", "/apis/networking.k8s.io/v1"),
}
_OWNED = "guard.byul/seoul-site-owner"


def digest(document):
    return sha256_hex(canonical_json(document))


class SeoulSiteResources(Req08KubernetesDeployments):
    def require_named_references(self, deployment):
        spec = deployment["spec"]["template"]["spec"]
        for volume in spec.get("volumes", ()):
            for key, kind, field in (("secret", "secret", "secretName"), ("configMap", "configmap", "name")):
                source = volume.get(key)
                if source is None or source.get("optional") is True:
                    continue
                name = source[field]
                if _NAME.fullmatch(name) is None:
                    raise ValueError("SGLANG_SEOUL_WORKLOAD_REFERENCE_INVALID")
                # A metadata-only response avoids retrieving the Secret body.
                value = self.runner(["kubectl", "--context=" + self.context, "--namespace=serving-lab",
                    "get", kind, name, "-o", "name"], timeout=12, env_extra={},
                    max_stdout_bytes=256, max_stderr_bytes=1024, input_bytes=None)
                if (value["returncode"] != 0 or not value["capture"]["complete"]
                        or value["stdout_bytes"].strip() != (kind + "/" + name).encode("ascii")):
                    raise ValueError("SGLANG_SEOUL_WORKLOAD_REFERENCE_UNAVAILABLE:" + kind + "/" + name)

    def replace_owned(self, role, requested, staged, cleanup, *, expected_prior_spec_sha256):
        prior = self._deployment(role)
        # The existing helper registers its rollback after the response. If the
        # response is lost, restore only a workload carrying this exact change.
        try:
            with ExitStack() as registered:
                self._apply(role, requested, staged, registered, expected_prior_spec_sha256=expected_prior_spec_sha256)
                cleanup.callback(registered.pop_all().close)
        except (OSError, ValueError, RuntimeError):
            current = self._deployment(role)
            pin = staged["deployment_sha256"]
            if (current["metadata"].get("annotations", {}).get(self.deployment_annotation) == pin
                    and current["metadata"]["uid"] == prior["metadata"]["uid"]
                    and current["spec"]["template"] == requested["spec"]["template"]):
                self._restore(role, prior, current)
            raise

    def namespace(self, name, expected_uid):
        if type(name) is not str or _NAME.fullmatch(name) is None or not expected_uid:
            raise ValueError("SGLANG_SEOUL_NAMESPACE_PIN_REQUIRED")
        observed = self._call(["get", "namespace", name, "-o", "json"])
        metadata = observed["metadata"]
        if (observed["kind"] != "Namespace" or metadata["name"] != name
                or metadata["uid"] != expected_uid or metadata.get("deletionTimestamp")):
            raise ValueError("SGLANG_SEOUL_NAMESPACE_CHANGED")
        return metadata

    def _selected_resource(self, plural, namespace, name):
        items = self._call(["--namespace=" + namespace, "get", plural,
                            "--field-selector=metadata.name=" + name, "-o", "json"])["items"]
        if len(items) > 1:
            raise ValueError("SGLANG_SEOUL_RESOURCE_AMBIGUOUS")
        return items[0] if items else None

    def _remove_owned(self, plural, api, namespace, name, marker):
        deadline = monotonic() + 120
        current = self._selected_resource(plural, namespace, name)
        if current is None:
            return
        metadata = current["metadata"]
        if metadata.get("annotations", {}).get(_OWNED) != marker:
            raise ValueError("SGLANG_SEOUL_RESOURCE_OWNERSHIP_CHANGED")
        uid = metadata["uid"]
        self._call(["delete", "--raw", f"{api}/namespaces/{namespace}/{plural}/{name}", "-f", "-"],
                   value={"apiVersion": "v1", "kind": "DeleteOptions", "preconditions": {"uid": uid}})
        while (current := self._selected_resource(plural, namespace, name)) is not None:
            if current["metadata"]["uid"] != uid:
                raise ValueError("SGLANG_SEOUL_RESOURCE_REPLACED")
            if monotonic() >= deadline:
                raise ValueError("SGLANG_SEOUL_RESOURCE_CLEANUP_TIMEOUT")
            sleep(0.5)

    def create_owned(self, document, *, namespace, cleanup):
        value = deepcopy(document)
        metadata = value["metadata"]
        name = metadata["name"]
        if metadata["namespace"] != namespace or _NAME.fullmatch(name) is None or value["kind"] not in _RESOURCES:
            raise ValueError("SGLANG_SEOUL_RESOURCE_SCOPE_CHANGED")
        plural, api = _RESOURCES[value["kind"]]
        if self._selected_resource(plural, namespace, name) is not None:
            raise ValueError("SGLANG_SEOUL_RESOURCE_ALREADY_EXISTS")
        annotations = metadata.setdefault("annotations", {})
        if _OWNED in annotations:
            raise ValueError("SGLANG_SEOUL_RESOURCE_SCOPE_CHANGED")
        marker = annotations[_OWNED] = uuid4().hex
        # Register before create because the response may be lost after persistence.
        cleanup.callback(self._remove_owned, plural, api, namespace, name, marker)
        created = self._call(["--namespace=" + namespace, "create", "-f", "-", "-o", "json"], value=value)
        actual = created["metadata"]
        if (created["kind"] != value["kind"] or actual["name"] != name or actual["namespace"] != namespace
                or not actual["uid"] or actual.get("annotations", {}).get(_OWNED) != marker):
            raise ValueError("SGLANG_SEOUL_RESOURCE_CREATE_UNVERIFIED")
        return actual["uid"]

    def bound_probe(self, namespace, approved, *, run, uid):
        pod = self.ready_pod(namespace["name"], approved["metadata"]["name"], uid)
        wanted, = approved["spec"]["containers"]
        actual, = pod["spec"]["containers"]
        if (any(actual.get(key) != wanted.get(key) for key in ("name", "image", "command", "args"))
                or pod["spec"].get("automountServiceAccountToken") is not False
                or pod["spec"].get("hostNetwork", False) is not False
                or pod["spec"].get("initContainers") or pod["spec"].get("ephemeralContainers")):
            raise ValueError("SGLANG_SEOUL_PRIVATE_PROBE_CHANGED")
        return self.pod_binding(pod, namespace, wanted["name"], run)

    def ready_pod(self, namespace, name, uid, *, timeout=120):
        ns = "--namespace=" + namespace
        self._call([ns, "wait", "pod/" + name, "--for=condition=Ready", f"--timeout={timeout}s", "-o", "json"],
                   timeout=timeout + 5)
        pod = self._call([ns, "get", "pod", name, "-o", "json"])
        if pod["metadata"]["uid"] != uid:
            raise ValueError("SGLANG_SEOUL_READY_POD_CHANGED")
        return pod

    @staticmethod
    def pod_binding(pod, namespace, role, run):
        status, = [item for item in pod["status"]["containerStatuses"] if item["name"] == role]
        container, = [item for item in pod["spec"]["containers"] if item["name"] == role]
        binding = {"namespace": namespace["name"], "namespace_uid": namespace["uid"], "pod": pod["metadata"]["name"],
                   "pod_uid": pod["metadata"]["uid"], "container": role, "container_id": status["containerID"],
                   "image": container["image"], "image_id": status["imageID"], "restart_count": status["restartCount"],
                   "node": pod["spec"]["nodeName"], "pod_ip": pod["status"]["podIP"],
                   "started_at": status["state"]["running"]["startedAt"]}
        validate_container_binding(binding)
        verify_owned_pod(pod, namespace, binding, run)
        return binding
