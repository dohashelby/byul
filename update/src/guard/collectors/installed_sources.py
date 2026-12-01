"""Read a fixed installed-source inventory inside one identity-bound container.

This is preparation evidence. It starts no workload, imports no engine package,
and makes no security verdict or native-observer qualification claim.
"""
from copy import deepcopy
import hashlib

from guard.models import canonical_json, sha256_hex, utcnow
from guard.runtime.kubernetes_http import KubernetesBindingError


def capture(transport, profile, *, target_sha256):
    source = profile.get("inventory_script") if type(profile) is dict else None
    if (type(source) is not str or not 1 <= len(source.encode("utf-8")) <= 32768
            or hashlib.sha256(source.encode("utf-8")).hexdigest() != profile.get("inventory_script_sha256")):
        raise ValueError("INSTALLED_SOURCE_READER_UNVERIFIED")
    started = utcnow()
    transport._verify()
    before = deepcopy(transport.binding)
    engine = before["engine"]
    packet = transport._call([f"--namespace={engine['namespace']}", "exec", engine["pod"],
                              f"--container={engine['container']}", "--", "python3", "-I", "-S", "-c", source],
                             cap=512 * 1024, budget=20)
    transport._verify()
    if before != transport.binding or type(packet) is not dict:
        raise KubernetesBindingError()
    report = transport.report()
    if report["collection_gap"] or report["cleanup_errors"]:
        raise KubernetesBindingError()
    return {"schema": "guard-bound-installed-source-inventory/1", "inventory": packet,
            "environment_ref": deepcopy(transport.environment_ref), "target_sha256": target_sha256,
            "binding_sha256": sha256_hex(canonical_json(before)), "inventory_sha256": sha256_hex(canonical_json(packet)),
            "reader_source_sha256": profile["inventory_script_sha256"], "started_at": started.isoformat(),
            "finished_at": utcnow().isoformat(), "data_origin": transport.process_observation_origin,
            "container_identity_stable": True, "producer_authenticated": False,
            "runtime_qualified": False, "gpu_execution": False}
