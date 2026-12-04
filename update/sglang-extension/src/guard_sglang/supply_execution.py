"""Join the selected SUP-04 inventory and existing Guard normal check."""

from copy import deepcopy
from pathlib import Path

from guard.executors.base import DraftArtifact, EvidenceDraft
from guard.executors.kubernetes_container_config import KubernetesContainerConfigExecutor
from guard.models import DataOrigin, ExecStatus, Ref, canonical_json, sha256_hex
from guard.runtime.bounded import strict_json
from guard.store import Store
from guard.store.integrity import is_content_digest
from guard.store.packs import get_pack

from .field_preparation import read_pinned_observer_document
from .supply_pod import collect_supply_artifacts, collect_supply_inventory
from .supply_study import read_study_approval, review_study_installation, supply_study_scope

IMPLEMENTATION = "sglang-owned-supply-execution-v1"
_SETTINGS = {"store", "side", "target", "target_sha256", "study", "study_sha256", "inventory",
             "inventory_sha256", "node_image_verification"}
_TRIAL = {"target", "target_sha256", "inventory", "inventory_sha256", "expected_changed"}
_CONSUMPTION = {"capture", "capture_sha256", "capture_attempt_sha256", "approved_sources", "approved_sources_sha256"}
_FILES = {"config", "config_sha256"}


def supply_execution_factory(config):
    local = config.get("container_config") if type(config) is dict else None
    if (type(local) is not dict or set(local) - {"changed_copy", "consumption", "selected_artifacts"} != _SETTINGS
            or any(type(local[key]) is not str or not local[key] for key in _SETTINGS)
            or local["node_image_verification"] not in {"local-containerd-v1", "local-k3s-containerd-v1"}
            or config.get("lab_activation") or config.get("record_attestation")):
        raise ValueError("SGLANG_SUP04_EXECUTOR_CONFIG_INVALID")
    if "changed_copy" in local:
        trial = local["changed_copy"]
        if (type(trial) is not dict or set(trial) != _TRIAL or any(type(value) is not str or not value for value in trial.values())
                or trial["expected_changed"] != "launch" and not (
                    trial["expected_changed"].startswith("package_entries/")
                    and is_content_digest(trial["expected_changed"].removeprefix("package_entries/")))):
            raise ValueError("SGLANG_SUP04_CHANGED_COPY_CONFIG_INVALID")
    if "consumption" in local:
        source = local["consumption"]
        if (type(source) is not dict or set(source) != _CONSUMPTION
                or any(type(value) is not str or not value for value in source.values())
                or not is_content_digest(source["capture_attempt_sha256"])):
            raise ValueError("SGLANG_SUP04_CONSUMPTION_CONFIG_INVALID")
    if "selected_artifacts" in local:
        files = local["selected_artifacts"]
        if (type(files) is not dict or set(files) != _FILES or type(files["config"]) is not str
                or not files["config"] or not is_content_digest(files["config_sha256"])):
            raise ValueError("SGLANG_SUP04_SELECTED_ARTIFACT_CONFIG_INVALID")
    return SupplyExecution(local)


class SupplyExecution:
    name = "container_config"
    version = "0.1.0+" + IMPLEMENTATION

    def __init__(self, settings):
        self.settings = deepcopy(settings)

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
        output = [("installation-stdout.json", collection["raw_stdout"]),
                  ("installation-approval-review.json", canonical_json(review))]
        changed = None
        if review.get("inventory_matches") is True and "changed_copy" in cfg:
            changed, raw = self._changed_copy(store, plan_ref, study, target, inventory, approval)
            output.extend([("changed-copy-stdout.json", raw), ("changed-copy-review.json", canonical_json(changed))])
        if review.get("inventory_matches") is True and "consumption" in cfg:
            from .native_b.installation_consumption import correlate_installation_consumption

            consumption = cfg["consumption"]
            capture = read_pinned_observer_document(consumption["capture"], consumption["capture_sha256"], 8 * 1024 * 1024)
            modules = read_pinned_observer_document(consumption["approved_sources"], consumption["approved_sources_sha256"], 65536)
            body = correlate_installation_consumption(
                capture, collection["installation_envelope"], config=inventory, module_files=modules,
                environment_ref=env.ref().model_dump(mode="json"), target_sha256=collection["target_sha256"],
                launch_argv_sha256=collection["launch_configuration_sha256"],
                capture_attempt_sha256=consumption["capture_attempt_sha256"],
            )
            output.append(("installed-source-consumption.json", canonical_json(body)))
        if review.get("inventory_matches") is True and (changed is None or changed["expected_change_detected"]):
            stock = KubernetesContainerConfigExecutor(
                {key: cfg[key] for key in ("target", "node_image_verification")},
                expected_target_sha256=collection["target_sha256"],
            )
            draft = stock.run(check, env, values, adapter, workdir)
        else:
            draft = EvidenceDraft(status=ExecStatus.ABORTED, data_origin=DataOrigin.EXAMPLE,
                                  normal_control={"attempted": False},
                                  abort_reason="SGLANG_SUP04_EXECUTOR_INVENTORY_UNQUALIFIED")
        if "selected_artifacts" in cfg and draft.normal_control.succeeded is True:
            self._append_selected_artifacts(draft, output, store, plan_ref, target, inventory)
        draft.data_origin = DataOrigin.EXAMPLE
        workdir.mkdir(parents=True, exist_ok=True)
        for name, raw in output:
            path = Path(workdir) / name
            with path.open("xb") as stream:
                stream.write(raw)
            draft.artifacts.append(DraftArtifact(name=name, path=path, collector=IMPLEMENTATION))
        draft.config.update(installation_approval_sha256=sha256_hex(approval),
                            installation_stdout_sha256=collection["raw_stdout_sha256"],
                            inventory_matches=review.get("inventory_matches"),
                            expected_change_detected=changed["expected_change_detected"] if changed else None,
                            deployment_change_control_verified=False)
        return draft

    def _append_selected_artifacts(self, draft, output, store, plan_ref, target, inventory):
        observed = next((artifact for artifact in draft.artifacts if artifact.name == "probe_log.jsonl"), None)
        if observed is None:
            draft.config["selected_artifact_status"] = "NORMAL_IMAGE_PROOF_MISSING"
            return
        with observed.path.open("rb") as stream:
            raw = stream.read(262145)
        proof = _normal_image_proof(raw)
        if proof is None:
            draft.config["selected_artifact_status"] = "NORMAL_IMAGE_PROOF_UNVERIFIED"
            return
        selected = self.settings["selected_artifacts"]
        config = read_pinned_observer_document(selected["config"], selected["config_sha256"], 131072)
        identity = ("version", "environment_sha256", "target_sha256", "binding_sha256", "attempt_sha256",
                    "input_kind", "expected_context", "expected_mount_namespace")
        if (type(config) is not dict or "image_proof_sha256" in config
                or any(key not in config or config[key] != inventory[key] for key in identity)):
            raise ValueError("SGLANG_SUP04_SELECTED_ARTIFACT_SCOPE_INVALID")
        result = collect_supply_artifacts(store, plan_ref, self.settings["side"], target,
                                          {**config, "image_proof_sha256": sha256_hex(canonical_json(proof))})
        details = {key: value for key, value in result.items() if key != "raw_stdout"}
        output.extend([("selected-artifact-stdout.json", result["raw_stdout"]),
                       ("selected-artifact-review.json", canonical_json(details))])
        draft.config["selected_artifact_status"] = result["status"]

    def _changed_copy(self, store, plan_ref, study, normal_target, normal_inventory, approval):
        cfg = self.settings["changed_copy"]
        target = read_pinned_observer_document(cfg["target"], cfg["target_sha256"], 65536)
        inventory = read_pinned_observer_document(cfg["inventory"], cfg["inventory_sha256"], 1024 * 1024)
        if (target.get("lab") is not True or normal_target.get("lab") is not True
                or target["kubernetes"]["engine"]["pod_uid"] == normal_target["kubernetes"]["engine"]["pod_uid"]
                or inventory.get("attempt_sha256") != normal_inventory.get("attempt_sha256")
                or not inventory.get("attempt_sha256")):
            raise ValueError("SGLANG_SUP04_CHANGED_COPY_SCOPE_INVALID")
        collection = collect_supply_inventory(store, plan_ref, self.settings["side"], target, inventory)
        review = review_study_installation(store, plan_ref, self.settings["side"], study, collection, approval)
        detected = (review.get("changed") == [cfg["expected_changed"]]
                    and not review["missing"] and not review["unexpected"])
        return {**review, "expected_change_detected": detected,
                "copy_target_sha256": collection["target_sha256"], "copy_inference_attempted": False,
                "deployment_enforcement_verified": False}, collection["raw_stdout"]


def _normal_image_proof(raw):
    if not 0 < len(raw) <= 262144 or not raw.endswith(b"\n"):
        return None
    summary = strict_json(raw.splitlines()[-1], limit=262144)
    if type(summary) is not dict or summary.get("summary") is not True:
        return None
    proof, relation = summary.get("node_image_proof"), summary.get("kubernetes_image")
    if (type(proof) is not dict or proof.get("schema") != "guard-node-image-proof/1"
            or type(relation) is not dict or relation.get("runtime_image_relation_verified") is not True
            or relation.get("node_image_proof_sha256") != sha256_hex(canonical_json(proof))):
        return None
    return proof
