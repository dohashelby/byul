"""SUP-03 mount inventory only. Preserve the shared collector's qualified bytes."""

from .kubernetes_http import ENGINE_CALLBACK_PROFILE, KubernetesBindingError, KubernetesHTTP
from .kubernetes_mount_scope import exclusivity, mount_inventory


def supply_mount_exclusivity(transport: KubernetesHTTP, roots):
    """SUP-03: 공급 루트 볼륨이 이 엔진 Pod 전용인지. 엔진 Pod와 볼륨별로 필요한 범위의 Pod 목록만 조회한다."""
    if transport.profile != ENGINE_CALLBACK_PROFILE or type(roots) is not list or not 1 <= len(roots) <= 8:
        raise KubernetesBindingError()
    transport._verify()
    engine = transport.binding["engine"]
    pod = transport._call([f"--namespace={engine['namespace']}", "get", "pod", engine["pod"], "-o", "json"])
    try:
        if (pod["metadata"]["uid"] != engine["pod_uid"]
                or pod["metadata"]["namespace"] != engine["namespace"]):
            raise KubernetesBindingError()
        queries = mount_inventory(pod, engine["container"], roots)
        peers = {}
        for scope in queries:
            listed = transport._call(["get", "pods", *scope, "-o", "json"], cap=16*1024**2, budget=60)
            items = listed["items"]
            if (not isinstance(items, list) or listed.get("metadata", {}).get("continue")
                    or listed.get("metadata", {}).get("remainingItemCount")
                    or not any(item["metadata"]["uid"] == engine["pod_uid"] for item in items)):
                raise KubernetesBindingError()
            for item in items:
                uid = item["metadata"]["uid"]
                if not uid or not item["metadata"]["namespace"] or not isinstance(item["spec"], dict):
                    raise KubernetesBindingError()
                if uid == engine["pod_uid"] and item["spec"] != pod["spec"]:
                    raise KubernetesBindingError()
                old = peers.setdefault(uid, item)
                if old["spec"] != item["spec"]:
                    raise KubernetesBindingError()
        transport._verify()
        return exclusivity(pod, list(peers.values()), engine["container"], roots)
    except (AttributeError, KeyError, TypeError, ValueError):
        raise KubernetesBindingError() from None
