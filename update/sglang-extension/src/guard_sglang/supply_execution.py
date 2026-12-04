"""Join the selected SUP-04 inventory and existing Guard normal check."""

from pathlib import Path

from guard.executors.base import DraftArtifact, EvidenceDraft
from guard.executors.kubernetes_container_config import KubernetesContainerConfigExecutor
from guard.models import DataOrigin, ExecStatus, Ref, canonical_json, sha256_hex
from guard.store import Store
from guard.store.packs import get_pack

from .field_preparation import read_pinned_observer_document
from .supply_pod import collect_supply_inventory
from .supply_study import read_study_approval, review_study_installation, supply_study_scope

IMPLEMENTATION = "sglang-owned-supply-execution-v1"


def supply_execution_factory(config):
    local = config.get("container_config") if type(config) is dict else None
    if (type(local) is not dict or set(local) != {"store", "side", "target", "target_sha256",
                                                "study", "study_sha256", "inventory", "inventory_sha256",
                                                "node_image_verification"}
            or any(type(value) is not str or not value for value in local.values())
            or local["node_image_verification"] not in {"local-containerd-v1", "local-k3s-containerd-v1"}
            or config.get("lab_activation") or config.get("record_attestation")):
        raise ValueError("SGLANG_SUP04_EXECUTOR_CONFIG_INVALID")
    return SupplyExecution(local)


class SupplyExecution:
    name = "container_config"
    version = "0.1.0+" + IMPLEMENTATION

    def __init__(self, settings):
        self.settings = dict(settings)

    def run(self, check, env, values, adapter, workdir):
        cfg = self.settings
        study = read_pinned_observer_document(cfg["study"], cfg["study_sha256"], 65536)
        target = read_pinned_observer_document(cfg["target"], cfg["target_sha256"], 65536)
        inventory = read_pinned_observer_document(cfg["inventory"], cfg["inventory_sha256"], 1024 * 1024)
        plan_ref = Ref.model_validate(study["plan"])
        store = Store.read_only(cfg["store"])
        plan, policy, selected = supply_study_scope(store, plan_ref, cfg["side"])
        pack = get_pack(store, plan.inputs.pack)
        if (check != pack.checks["SUP-04"] or env.ref() != selected.ref()
                or values != policy.values["SUP-04"]
                or study["policy"] != policy.ref().model_dump(mode="json")
                or target.get("environment_ref") != selected.ref().model_dump(mode="json")):
            raise ValueError("SGLANG_SUP04_EXECUTOR_SCOPE_INVALID")
        collection = collect_supply_inventory(store, plan_ref, cfg["side"], target, inventory)
        # The collector evaluates the selected Pod before the normal probe. An
        # incomplete or mismatched inventory never triggers the probe.
        approval = read_study_approval(store, policy, study, cfg["side"])
        review = review_study_installation(store, plan_ref, cfg["side"], study, collection, approval)
        if review.get("inventory_matches") is True:
            stock = KubernetesContainerConfigExecutor(
                {key: cfg[key] for key in ("target", "node_image_verification")},
                expected_target_sha256=collection["target_sha256"],
            )
            draft = stock.run(check, env, values, adapter, workdir)
        else:
            draft = EvidenceDraft(status=ExecStatus.ABORTED, data_origin=DataOrigin.EXAMPLE,
                                  normal_control={"attempted": False},
                                  abort_reason="SGLANG_SUP04_EXECUTOR_INVENTORY_UNQUALIFIED")
        draft.data_origin = DataOrigin.EXAMPLE
        workdir.mkdir(parents=True, exist_ok=True)
        for name, raw in [("installation-stdout.json", collection["raw_stdout"]),
                          ("installation-approval-review.json", canonical_json(review))]:
            path = Path(workdir) / name
            with path.open("xb") as stream:
                stream.write(raw)
            draft.artifacts.append(DraftArtifact(name=name, path=path, collector=IMPLEMENTATION))
        draft.config.update(installation_approval_sha256=sha256_hex(approval),
                            installation_stdout_sha256=collection["raw_stdout_sha256"],
                            inventory_matches=review.get("inventory_matches"),
                            deployment_change_control_verified=False)
        return draft
