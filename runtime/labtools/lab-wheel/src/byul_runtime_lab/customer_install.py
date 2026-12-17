"""Offline LAB-only render inputs. No cluster or network operations."""
import hashlib
from copy import deepcopy
from importlib.resources import files
from pathlib import Path

from .customer_file import FILE_PATH, FILE_SHA256, MARKER


def render(document):
    from serving_runtime.enforcement.attribution import KERNEL_DATA
    from serving_runtime.enforcement.intent import parse_intent
    from serving_runtime.enforcement.tetragon import _policy, has_only_observation_actions

    intent = parse_intent(document)
    if intent.namespace != "serving-lab":
        raise ValueError("customer demonstration is restricted to serving-lab")
    data = files("byul_runtime_lab").joinpath("fixtures/customer-demo.json").read_bytes()
    if hashlib.sha256(data).hexdigest() != FILE_SHA256:
        raise ValueError("packaged synthetic fixture differs from approved bytes")
    label = {"byul-lab-customer-09": "true"}
    policy = _policy(intent, "TG-SECRET-01", [str(FILE_PATH)], 4, exact_path=True)
    probe, = policy["spec"]["kprobes"]
    probe["data"] = deepcopy(KERNEL_DATA)
    policy["metadata"]["annotations"]["serving-runtime.local/kernel-identity"] = "v2"
    policy["spec"]["options"] = [{"name": "policy-mode", "value": "monitor"}]
    policy["metadata"]["name"] = "runtime-tg-secret-01-lab-customer-09"
    policy["metadata"]["annotations"]["serving-runtime.local/lab-only"] = "true"
    policy["spec"]["podSelector"]["matchLabels"].update(label)
    if not has_only_observation_actions(policy["spec"]):
        raise ValueError("LAB customer policy must only monitor")
    config = {"apiVersion": "v1", "kind": "ConfigMap", "immutable": True,
              "metadata": {"name": "byul-lab-customer-09", "namespace": intent.namespace},
              "data": {FILE_PATH.name: data.decode("utf-8")}}
    env = {"BYUL_AUDIT_LAB_INJECT": "1", "BYUL_AUDIT_SYS_HOOK": "1",
           "BYUL_AUDIT_RUNTIME_FAIL_CLOSED": "1", "BYUL_AUDIT_ASYNC_WRITE": "0"}
    patch = {"apiVersion": "apps/v1", "kind": "Deployment",
             "metadata": {"name": "serving-engine", "namespace": intent.namespace},
             "spec": {"template": {"metadata": {"labels": label}, "spec": {
                 "volumes": [{"name": "byul-lab-customer-09",
                              "configMap": {"name": "byul-lab-customer-09", "defaultMode": 292}}],
                 "containers": [{"name": intent.engine.container_name,
                                 "env": [{"name": k, "value": v} for k, v in env.items()],
                                 "volumeMounts": [{"name": "byul-lab-customer-09",
                                                  "mountPath": str(FILE_PATH), "subPath": FILE_PATH.name, "readOnly": True}]}]}}}}
    return {"customer-demo.configmap.json": config, "customer-demo.engine.patch.json": patch,
            "customer-demo.policy.json": policy,
            "customer-demo.contract.json": {"marker": MARKER, "path": str(FILE_PATH),
                                           "fixture_sha256": FILE_SHA256,
                                           "policy": policy["metadata"]["name"],
                                           "data_origin": "synthetic_fixture", "namespace": intent.namespace}}
