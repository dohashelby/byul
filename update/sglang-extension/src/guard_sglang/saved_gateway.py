"""Replay a pinned normal Gateway attempt without contacting the engine."""

from pathlib import Path

from guard.adapters.vllm_file_read_sensor import dependency
from guard.collectors.model_mapping import request_model_name
from guard.executors.base import DraftArtifact, EvidenceDraft
from guard.executors.observation_contract import fingerprint
from guard.models import DataOrigin, ExecStatus, canonical_json, sha256_hex, utcnow
from guard.runtime.bounded import strict_json
from guard.runtime.kubernetes_http import _validate as validate_owned_target

from .catalog import RELEASES, SAVED_GATEWAY
from .gateway_originals import project_shared_normal, read_shared_normal


class SavedGatewayExecutor:
    version = "0.1.0+sglang-saved-gateway"

    def __init__(self, name, config):
        self.name, self.config = name, config

    def prepare(self, check, env, values):
        inputs = self.config
        if (SAVED_GATEWAY.get(check.id) != self.name or check.executor != self.name
                or env.engine.name != "sglang" or env.engine.version not in RELEASES.values()
                or type(inputs) is not dict
                or set(inputs) != {"target", "target_sha256", "bundle", "bundle_sha256"}
                or any(type(value) is not str or not value for value in inputs.values())
                or not fingerprint(inputs["target_sha256"]) or not fingerprint(inputs["bundle_sha256"])):
            raise ValueError("SGLANG_SAVED_GATEWAY_CONFIGURATION_INVALID")
        try:
            target = strict_json(dependency(inputs["target"], None), limit=65536)
            target_sha = sha256_hex(canonical_json(target))
            if (target.get("schema") != "guard-kubernetes-request-binding-target/1"
                    or target.get("lab") is not False or target_sha != inputs["target_sha256"]):
                raise ValueError("SGLANG_SAVED_GATEWAY_TARGET_MISMATCH")
            validate_owned_target(target, env)
            report = read_shared_normal(inputs["bundle"], inputs["bundle_sha256"], env=env,
                                        target=target, target_sha256=target_sha,
                                        api_model=request_model_name(env, target["model_mapping"]))
            observations = project_shared_normal(report, check=check, values=values)
        except (AttributeError, KeyError, OSError, TypeError, ValueError, RuntimeError):
            raise ValueError("SGLANG_SAVED_GATEWAY_ORIGINALS_UNVERIFIED") from None
        return report, observations

    def run(self, check, env, values, adapter, workdir):
        started = utcnow()
        report, observations = self.prepare(check, env, values)
        path = Path(workdir) / "saved_gateway_normal.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as stream:
            stream.write(canonical_json(report))
        return EvidenceDraft(
            status=ExecStatus.COMPLETED, data_origin=DataOrigin(report["data_origin"]),
            normal_control={"attempted": False, "succeeded": None},
            challenges=[{"step": step, "attempted": False} for step in check.challenge_steps],
            observations=observations,
            artifacts=[DraftArtifact(name=path.name, path=path, collector=f"{self.name}/{self.version}")],
            config={"target_sha256": self.config["target_sha256"],
                    "gateway_saved_originals_sha256": self.config["bundle_sha256"],
                    "shared_normal_reference_sha256": report["shared_normal_reference_sha256"]},
            started_at=started, finished_at=utcnow(),
        )
