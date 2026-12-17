"""Read allocatable NVIDIA GPU counts from Kubernetes Ready nodes."""


def ready_gpu_counts(document: dict, *, schedulable_only: bool = False) -> list[int]:
    items = document.get("items")
    if not isinstance(items, list):
        raise ValueError("missing node list")
    counts = []
    for node in items:
        if not isinstance(node, dict):
            raise ValueError("invalid node")
        status = node.get("status", {})
        spec = node.get("spec", {})
        if not isinstance(status, dict) or not isinstance(spec, dict):
            raise ValueError("invalid node")
        conditions = status.get("conditions", [])
        if not isinstance(conditions, list) or any(not isinstance(condition, dict) for condition in conditions):
            raise ValueError("invalid node conditions")
        if not any(c.get("type") == "Ready" and c.get("status") == "True" for c in conditions):
            continue
        if schedulable_only and spec.get("unschedulable") is True:
            continue
        allocatable = status.get("allocatable", {})
        if not isinstance(allocatable, dict):
            raise ValueError("invalid node allocatable resources")
        count = allocatable.get("nvidia.com/gpu", "0")
        if type(count) is int and count >= 0:
            counts.append(count)
        elif isinstance(count, str) and count.isascii() and count.isdecimal():
            counts.append(int(count))
        else:
            raise ValueError("invalid allocatable NVIDIA GPUs")
    return counts
