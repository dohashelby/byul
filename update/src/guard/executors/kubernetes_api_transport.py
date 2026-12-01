"""PLT08's versioned one-hop consumer over the existing common executor; PLT-09 segments in owned Pods."""
from pathlib import Path

from guard.models import DataOrigin, ORIGIN_STRENGTH, canonical_json, sha256_hex
from guard.runtime.bounded import strict_json
from guard.runtime.kubernetes_api_hop import PROFILE, normalize_policy
from . import record_transport
from .api_transport import collect_kubernetes_api_transport
from .kubernetes_container_config import KubernetesContainerConfigExecutor

# Kubernetes keys of a PLT-09 section; the segments themselves come from the owned target.
RECORD_TRANSPORT_KEYS = {"target", "kubectl_binary", "connect_timeout"}


class KubernetesAPITransportExecutor(KubernetesContainerConfigExecutor):
    name = "api_transport"
    version = "0.1.0"

    def validate_policy(self, check, values):
        if check.id == "PLT-09" and getattr(check, "collection_profile", None) == record_transport.PROFILE:
            record_transport.validate_policy(values)
            return
        if check.id != "PLT-08" or getattr(check, "collection_profile", None) != PROFILE:
            raise ValueError("KUBERNETES_API_TRANSPORT_PROFILE_UNSUPPORTED")
        normalize_policy(values)

    def preview_reuse_inputs(self, check, env, values, adapter):
        return None

    def run(self, check, env, policy_values, adapter, workdir):
        if check.id != "PLT-09":
            return super().run(check, env, policy_values, adapter, workdir)
        from .kubernetes_record_transport import KubernetesSender
        self.validate_policy(check, policy_values)
        try:
            if set(self.cfg) - RECORD_TRANSPORT_KEYS:
                raise ValueError
            with Path(self.cfg["target"]).open("rb") as stream:
                target = strict_json(stream.read(65537), limit=65536)
            if (target.get("lab") is not False or self._expected_target_sha256 is not None
                    and sha256_hex(canonical_json(target)) != self._expected_target_sha256):
                raise ValueError
            sender = KubernetesSender(target, binary=self.cfg.get("kubectl_binary", "kubectl"), runner=self._kubectl_runner)
        except (KeyError, TypeError, ValueError, OSError):
            raise ValueError("KUBERNETES_RECORD_TRANSPORT_CONFIGURATION_INVALID") from None
        self.version = record_transport.VERSION + "+k8s"
        cfg = {"record_segments": sender.segments, "connect_timeout": self.cfg.get("connect_timeout", 3)}
        return record_transport.run(check, env, policy_values, cfg, docker=sender)

    def collect(self, ctx):
        return collect_kubernetes_api_transport(ctx)

    def _finish(self, ctx):
        draft = super()._finish(ctx)
        draft.data_origin = min(draft.data_origin, getattr(ctx, "_kubernetes_api_hop_data_origin", DataOrigin.EXAMPLE),
                                key=lambda origin: ORIGIN_STRENGTH[origin])
        return draft
