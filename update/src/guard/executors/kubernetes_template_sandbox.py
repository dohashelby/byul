"""SUP-13 over the existing owned Kubernetes HTTP/template reads.

The Docker profile's policy and control sequence are reused unchanged: selected
fixed template bytes, before/after normal renders and one harmless forbidden
type-reference render. Only the transport changes to the existing
KubernetesHTTP request-binding profile and its Pod exec template reader. No
container filesystem snapshot, Docker image inspect or independent worker read
is synthesized here.
"""
from __future__ import annotations

from guard.models import canonical_json, sha256_hex
from . import template_sandbox as sandbox
from . import template_supply_approval as supply

NOT_EXERCISED = [
    "container_image_entrypoint_inspect",
    "container_filesystem_snapshot",
    "node_runtime_image_ancestry",
    "independent_worker_file_read",
]
LIMITATIONS = [
    "Template bytes are read by a bounded Pod exec helper in the selected engine container, not by an independent engine worker.",
    "The selected Kubernetes volumeMount declaration and Pod imageID do not prove container filesystem contents, node runtime image ancestry or full sandbox enforcement.",
    "Kubernetes primitives absent from this transport are not synthesized: container_image_entrypoint_inspect, container_filesystem_snapshot, node_runtime_image_ancestry, independent_worker_file_read.",
]


class _KubernetesSession:
    """Transport adapter: same controls, only KubernetesHTTP calls underneath."""

    def __init__(self, executor, ctx):
        self.executor, self.ctx = executor, ctx

    def resolve(self, deadline):
        ctx = self.ctx
        method = getattr(ctx.adapter, "template_type_boundary_contract", None)
        contract = None

        def supported(metadata):
            nonlocal contract
            contract = (method(metadata, ctx.env.engine.image_digest, ctx.env.engine.version)
                        if callable(method) else None)
            return contract is not None

        return supply._target(ctx, kubernetes=True, profile_support=supported), contract

    def endpoint_ok(self):
        return sandbox._endpoint_ok(self.ctx.engine_url)

    def snapshot(self, target, contract, deadline):
        return supply._snapshot(self.executor, self.ctx, target, deadline,
                                expected_path=contract["path"], kubernetes=True)

    def binding(self, target, baseline, deadline):
        # The Pod identity fields are re-read by every snapshot above. Keeping
        # this projection separate makes the same-generation comparison explicit
        # without inventing a Docker network binding.
        return {"namespace_uid": baseline["namespace_uid"], "pod_uid": baseline["pod_uid"],
                "container_id": baseline["container_id"], "started_at": baseline["started_at"],
                "image": baseline["image"], "image_id": baseline["image_id"],
                "restart_count": baseline["restart_count"], "selected_path": baseline["selected_path"],
                "readonly": baseline["readonly"], "sha256": baseline["sha256"],
                "bytes": baseline["bytes"]}

    def url(self, bound, path):
        return self.ctx.engine_url.rstrip("/") + path

    def probe(self, request, timeout):
        return self.ctx.cprobe(self.ctx.trusted_net, [request], timeout)

    def summary(self, baseline, bound):
        report = self.ctx.cprobe.report()
        return {"transport_profile": report["profile"], "kubernetes": report,
                "model_mapping_sha256": sha256_hex(canonical_json(self.ctx.cprobe.model_mapping)),
                "not_exercised": list(NOT_EXERCISED), "limitations": list(LIMITATIONS)}


def collect(executor, ctx):
    return sandbox.collect_with(executor, ctx, _KubernetesSession(executor, ctx))
