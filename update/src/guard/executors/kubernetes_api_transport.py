"""PLT08's versioned one-hop consumer over the existing common executor."""
from guard.models import DataOrigin, ORIGIN_STRENGTH, canonical_json, sha256_hex
from guard.collectors.file import load_bounded_json
from guard.runtime.kubernetes_api_hop import PROFILE, normalize_policy
from .api_transport import collect_kubernetes_api_transport
from .kubernetes_container_config import KubernetesContainerConfigExecutor


def kubernetes_api_transport(cfg, **pins):
    from guard.configuration import RECORD_DELIVERY_SESSION_OPTION

    if RECORD_DELIVERY_SESSION_OPTION in cfg:
        from .kubernetes_record_delivery import KubernetesRecordDeliveryExecutor
        from .obs11_verified_scope import active_dependent_reader

        return KubernetesRecordDeliveryExecutor(cfg, event_dependency_collector=active_dependent_reader(), **pins)
    return KubernetesAPITransportExecutor(cfg, **pins)


class KubernetesAPITransportExecutor(KubernetesContainerConfigExecutor):
    name = "api_transport"
    version = "0.1.0"

    def validate_policy(self, check, values):
        if check.id == "PLT-09" and check.executor == self.name:
            from . import record_transport
            if getattr(check, "collection_profile", None) != record_transport.PROFILE:
                raise ValueError("KUBERNETES_API_TRANSPORT_PROFILE_UNSUPPORTED")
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
        from . import record_transport
        from .kubernetes_record_transport import KubernetesSender
        from guard.runtime.kubernetes_http import KubernetesHTTP, REQUEST_BINDING_PROFILE
        self.validate_policy(check, policy_values)
        try:
            if set(self.cfg) - {"target", "kubectl_binary", "connect_timeout"}:
                raise ValueError
            target = load_bounded_json(self.cfg["target"])
            target_sha = sha256_hex(canonical_json(target))
            if target.get("lab") is not False or target_sha != self._expected_target_sha256:
                raise ValueError
            # The existing boundary validates environment, model mapping and owned engine image.
            KubernetesHTTP(target, env, duration=1, profile=REQUEST_BINDING_PROFILE)
            sender = KubernetesSender(target, binary=self.cfg.get("kubectl_binary", "kubectl"), runner=self._kubectl_runner)
        except (KeyError, TypeError, ValueError, OSError):
            raise ValueError("KUBERNETES_RECORD_TRANSPORT_CONFIGURATION_INVALID") from None
        self.version = record_transport.VERSION + "+k8s"
        draft = record_transport.run(check, env, policy_values,
            {"record_segments": sender.segments, "connect_timeout": self.cfg.get("connect_timeout", 3)}, docker=sender)
        if self._kubectl_runner is not None:
            draft.data_origin = DataOrigin.EXAMPLE
        draft.config.update(target_sha256=target_sha, environment_sha256=env.ref().sha256,
                            sender_bindings_sha256=sha256_hex(canonical_json(sender.bindings)),
                            scope='synthetic-record-lab-receivers', runtime_path_verified=False)
        from pathlib import Path
        from .base import DraftArtifact
        from .http_common import incomplete_artifact_capture
        try:
            path = Path(workdir) / 'record_transport_binding.json'
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open('xb') as stream:
                stream.write(canonical_json({'config': draft.config, 'verifications': sender.verifications,
                    'trials': draft.observations['record_transport_trials'].value,
                    'producer_authenticated': False, 'sender_identity_authorization_verified': False}))
            draft.artifacts.append(DraftArtifact(name=path.name, path=path, collector=self.name + '/' + self.version))
        except OSError:
            draft = incomplete_artifact_capture(draft)
        return draft

    def collect(self, ctx):
        return collect_kubernetes_api_transport(ctx)

    def _finish(self, ctx):
        draft = super()._finish(ctx)
        draft.data_origin = min(draft.data_origin, getattr(ctx, "_kubernetes_api_hop_data_origin", DataOrigin.EXAMPLE),
                                key=lambda origin: ORIGIN_STRENGTH[origin])
        return draft
