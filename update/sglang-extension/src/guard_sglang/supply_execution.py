"""Join the selected SUP-04 inventory and existing Guard normal check."""

from copy import deepcopy
from pathlib import Path

from guard.executors.base import DraftArtifact, EvidenceDraft
from guard.executors.kubernetes_container_config import KubernetesContainerConfigExecutor
from guard.models import DataOrigin, ExecStatus, Ref, canonical_json, sha256_hex
from guard.models.objects import Challenge
from guard.runtime.bounded import strict_json
from guard.store import Store
from guard.store.integrity import is_content_digest
from guard.store.packs import get_pack

from .field_preparation import read_pinned_observer_document
from .supply_admission import AUDIT_EXPORT_CAP, review_admission_export, review_deployment_admission
from .supply_live_admission import ROLES as ACTUAL_ADMISSION_ROLES, review_actual_deployment_admission
from .supply_native import (
    bind_native_selection, collect_native_record_set, collect_native_scope, link_record_source_execution, record_set_approval,
)
from .supply_pod import collect_supply_artifacts, collect_supply_inventory
from .supply_study import read_study_approval, review_study_installation, supply_study_scope

IMPLEMENTATION = "sglang-owned-supply-execution-v1"
_SETTINGS = {"store", "side", "target", "target_sha256", "study", "study_sha256", "inventory",
             "inventory_sha256", "node_image_verification"}
_TRIAL = {"target", "target_sha256", "inventory", "inventory_sha256", "expected_changed"}
_CONSUMPTION = {"capture", "capture_sha256", "capture_attempt_sha256", "approved_sources", "approved_sources_sha256"}
_BODY_RECEIPT = {"body_file_receipt", "body_file_receipt_sha256"}
_SOURCE_LAUNCH = {"source_launch", "source_launch_sha256"}
_FILES = {"config", "config_sha256"}
_ADMISSION = {"normal", "normal_sha256", "changed", "changed_sha256"}
_ADMISSION_EXPORT = {"export", "export_sha256"}
_ACTUAL_ADMISSION = {"mode", *ACTUAL_ADMISSION_ROLES, *(key + "_sha256" for key in ACTUAL_ADMISSION_ROLES)}


def prepare_consumption_mount(consumption, version):
    if consumption is None or "source_launch" not in consumption:
        return None
    from .sup04_source_launch import source_launch_mount_profile

    launch = read_pinned_observer_document(consumption["source_launch"], consumption["source_launch_sha256"], 262144)
    supply = read_pinned_observer_document(consumption["body_file_receipt"],
                                          consumption["body_file_receipt_sha256"], 262144)
    if (type(launch) is not dict or set(launch) != {"schema", "combined"}
            or launch["schema"] != "guard-sglang-sup04-source-deployment-input/1"
            or type(launch["combined"]) is not dict or launch["combined"].get("version") != version
            or type(supply) is not dict or supply.get("version") != version):
        raise ValueError("SGLANG_SUP04_SOURCE_LAUNCH_SCOPE_INVALID")
    return source_launch_mount_profile(launch["combined"], supply)


def supply_execution_factory(config):
    local = config.get("container_config") if type(config) is dict else None
    if (type(local) is not dict or set(local) - {"changed_copy", "consumption", "selected_artifacts", "admission",
                                                "native_scope_budget", "record_set_budget"} != _SETTINGS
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
        if (type(source) is not dict or set(source) not in (_CONSUMPTION, _CONSUMPTION | _BODY_RECEIPT,
                                                             _CONSUMPTION | _BODY_RECEIPT | _SOURCE_LAUNCH)
                or any(type(value) is not str or not value for value in source.values())
                or not is_content_digest(source["capture_attempt_sha256"])
                or "source_launch" in source and not is_content_digest(source["source_launch_sha256"])
                or "body_file_receipt" in source and ("record_set_budget" not in local
                    or not is_content_digest(source["body_file_receipt_sha256"]))):
            raise ValueError("SGLANG_SUP04_CONSUMPTION_CONFIG_INVALID")
    if "selected_artifacts" in local:
        files = local["selected_artifacts"]
        if (type(files) is not dict or set(files) != _FILES or type(files["config"]) is not str
                or not files["config"] or not is_content_digest(files["config_sha256"])):
            raise ValueError("SGLANG_SUP04_SELECTED_ARTIFACT_CONFIG_INVALID")
    budgets = local.keys() & {"native_scope_budget", "record_set_budget"}
    if budgets:
        budget = local[next(iter(budgets))]
        if len(budgets) != 1 or type(budget) is not int or not 1 <= budget <= 2**31 or "selected_artifacts" not in local:
            raise ValueError("SGLANG_SUP04_NATIVE_SCOPE_CONFIG_INVALID")
    if "admission" in local:
        audits = local["admission"]
        if (type(audits) is not dict or set(audits) not in (_ADMISSION, _ADMISSION_EXPORT, _ACTUAL_ADMISSION)
                or "mode" in audits and audits["mode"] != "non-dry-run"
                or any(type(value) is not str or not value for value in audits.values())
                or any(not is_content_digest(value) for key, value in audits.items() if key.endswith("_sha256"))):
            raise ValueError("SGLANG_SUP04_ADMISSION_CONFIG_INVALID")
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
        mount = prepare_consumption_mount(cfg.get("consumption"), env.engine.version)
        kwargs = {"source_launch": mount} if mount is not None else {}
        collection = collect_supply_inventory(store, plan_ref, cfg["side"], target, inventory, **kwargs)
        # The collector evaluates the selected Pod before the normal probe. An
        # incomplete or mismatched inventory never triggers the probe.
        approval = read_study_approval(store, policy, study, cfg["side"])
        review = review_study_installation(store, plan_ref, cfg["side"], study, collection, approval)
        output = [("installation-stdout.json", collection["raw_stdout"]),
                  ("installation-approval-review.json", canonical_json(review))]
        if mount is not None:
            output.append(("source-launch-mount.json", canonical_json(collection["source_launch_mount"])))
        changed = None
        native_approval = (read_study_approval(store, policy, study, cfg["side"], native=True)
                           if "native_scope_budget" in cfg else None)
        record_approval = (read_study_approval(store, policy, study, cfg["side"], record_set=True)
                           if "record_set_budget" in cfg else None)
        admission = None
        if "admission" in cfg:
            try:
                admission = self._review_admission(store, policy, study, target, inventory, approval,
                                                   env.engine.image_digest)
            except (KeyError, OSError, ValueError):
                admission = {
                    "schema": "guard-sglang-sup04-admission-review/1",
                    "version": env.engine.version, "review_status": "AUDIT_ORIGINAL_OR_SCOPE_UNVERIFIED",
                    "approved_rule_denial_recorded": False, "audit_export_source_authenticated": False,
                    "normal_audit_sha256": None, "changed_audit_sha256": None, "whole_scope_complete": False,
                }
            output.append(("deployment-admission-review.json", canonical_json(admission)))
        if review.get("inventory_matches") is True and "changed_copy" in cfg:
            changed, raw = self._changed_copy(store, plan_ref, study, target, inventory, approval)
            output.extend([("changed-copy-stdout.json", raw), ("changed-copy-review.json", canonical_json(changed))])
        source_review = None
        body_collector = None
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
            source_review = body, modules
            if "body_file_receipt" in consumption:
                body_collector = self._body_file_collector(consumption, capture, env, collection, output)
        if (review.get("inventory_matches") is True and (changed is None or changed["expected_change_detected"])
                and (admission is None or admission["approved_rule_denial_recorded"])):
            stock = KubernetesContainerConfigExecutor(
                {key: cfg[key] for key in ("target", "node_image_verification")},
                expected_target_sha256=collection["target_sha256"],
            )
            draft = stock.run(check, env, values, adapter, workdir)
        else:
            reason = "SGLANG_SUP04_EXECUTOR_INVENTORY_UNQUALIFIED"
            if review.get("inventory_matches") is True:
                reason = ("SGLANG_SUP04_CHANGED_COPY_UNQUALIFIED"
                          if changed is not None and not changed["expected_change_detected"]
                          else "SGLANG_SUP04_ADMISSION_UNQUALIFIED")
            draft = EvidenceDraft(status=ExecStatus.ABORTED, data_origin=DataOrigin.EXAMPLE,
                                  normal_control={"attempted": False}, abort_reason=reason)
        if "selected_artifacts" in cfg and draft.normal_control.succeeded is True:
            comparison = self._append_selected_artifacts(draft, output, store, plan_ref, target, inventory,
                                                        native_approval, env.engine.image_digest,
                                                        record_approval=record_approval, body_collector=body_collector)
            if comparison is not None and source_review is not None:
                consumption_result, modules = source_review
                links = link_record_source_execution(comparison, consumption_result, inventory, modules)
                artifact = canonical_json(links)
                output.append(("active-record-source-links.json", artifact))
                draft.config.update(active_record_source_links_sha256=sha256_hex(artifact),
                                    active_record_linked_module_count=len({row["module"] for row in links["links"]}),
                                    active_record_unlinked_module_count=len(links["unlinked_approved_modules"]),
                                    active_dependency_load_scope_complete=False)
        challenges = {entry.step: entry for entry in draft.challenges}
        if changed is not None:
            step = check.challenge_steps[1]
            challenges[step] = Challenge(step=step, attempted=True, observations={
                "expected_change_detected": changed["expected_change_detected"],
                "copy_target_sha256": changed["copy_target_sha256"],
                "comparison_artifact": "changed-copy-review.json",
            })
        if admission is not None:
            step = check.challenge_steps[2]
            challenges[step] = Challenge(step=step, attempted=admission["normal_audit_sha256"] is not None, observations={
                "source": ("operator-supplied-kubernetes-actual-deployment-audit"
                           if cfg["admission"].get("mode") == "non-dry-run"
                           else "operator-supplied-kubernetes-dry-run-audit"),
                "non_dry_run_deployment_observed": admission.get("non_dry_run_deployment_observed", False),
                "approved_rule_denial_recorded": admission["approved_rule_denial_recorded"],
                "audit_export_source_authenticated": False,
                "normal_audit_sha256": admission["normal_audit_sha256"],
                "changed_audit_sha256": admission["changed_audit_sha256"],
            })
        draft.challenges = [challenges[step] for step in check.challenge_steps if step in challenges]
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
                            deployment_admission_dry_run_recorded=(
                                admission["approved_rule_denial_recorded"] if admission and
                                cfg["admission"].get("mode") != "non-dry-run" else None),
                            deployment_admission_actual_recorded=(
                                admission.get("non_dry_run_deployment_observed", False) if admission and
                                cfg["admission"].get("mode") == "non-dry-run" else None),
                            deployment_change_control_verified=False)
        return draft

    def _body_file_collector(self, consumption, capture, env, collection, output):
        from .native_b.dependency_diagnostics import review_dependency_diagnostics
        from .native_b.source_consumption import correlate_worker_body_files
        from .native_b.supply import validate_supply_receipt

        receipt = read_pinned_observer_document(consumption["body_file_receipt"],
                                               consumption["body_file_receipt_sha256"], 262144)
        if "guard_source_provenance.py" not in validate_supply_receipt(receipt):
            raise ValueError("SGLANG_SUP04_BODY_FILE_OBSERVER_REQUIRED")

        try:
            diagnostics = review_dependency_diagnostics(
                capture, receipt, environment_ref=env.ref().model_dump(mode="json"),
                target_sha256=collection["target_sha256"])
        except (KeyError, TypeError, ValueError):
            diagnostics = {"schema": "guard-sglang-bound-dependency-diagnostics/1",
                           "status": "DEPENDENCY_DIAGNOSTIC_ORIGINAL_UNVERIFIED", "whole_check_verified": False}
        output.append(("dependency-callback-diagnostics.json", canonical_json(diagnostics)))

        def collected(records, probe, probe_config, batches):
            try:
                body = correlate_worker_body_files(
                    capture, receipt, records, probe_envelope=probe, probe_config=probe_config,
                    batch_total_file_bytes=self.settings["record_set_budget"], collections=batches,
                    environment_ref=env.ref().model_dump(mode="json"), target_sha256=collection["target_sha256"],
                    capture_attempt_sha256=consumption["capture_attempt_sha256"],
                )
            except ValueError:
                body = {"schema": "guard-sglang-worker-body-file-diagnostic/1",
                        "status": "SOURCE_CORRESPONDENCE_UNVERIFIED", "whole_scope_complete": False}
            output.append(("worker-body-file-correspondence.json", canonical_json(body)))

        return collected

    def _review_admission(self, store, policy, study, target, inventory, approval, image_digest):
        if target.get("lab") is not True:
            raise ValueError("SGLANG_SUP04_ADMISSION_TARGET_INVALID")
        scope = strict_json(read_study_approval(store, policy, study, self.settings["side"], admission=True), limit=65536)
        workload = target["kubernetes"]["engine"]
        if scope["namespace"] != workload["namespace"] or scope["container"] != workload["container"]:
            raise ValueError("SGLANG_SUP04_ADMISSION_TARGET_INVALID")
        originals = self.settings["admission"]
        context = {"attempt_sha256": inventory["attempt_sha256"],
                   "approved_launch_sha256": strict_json(approval, limit=2 * 1024 * 1024)["launch_argv_sha256"],
                   "approved_image": image_digest}

        def pinned(case, cap):
            with Path(originals[case]).open("rb") as stream:
                raw = stream.read(cap + 1)
            if len(raw) > cap or sha256_hex(raw) != originals[case + "_sha256"]:
                raise ValueError("SGLANG_SUP04_ADMISSION_ORIGINAL_CHANGED")
            return raw

        if originals.get("mode") == "non-dry-run":
            audited = review_actual_deployment_admission(
                scope, {role: pinned(role, 262144) for role in ACTUAL_ADMISSION_ROLES}, **context)
        elif "export" in originals:
            audited = review_admission_export(scope, pinned("export", AUDIT_EXPORT_CAP), **context)
        else:
            audited = review_deployment_admission(scope, pinned("normal", 262144), pinned("changed", 262144), **context)
        return {**audited, "admission_approval_sha256": study["input_approval_refs"]["approved"][
                    self.settings["side"]]["admission_approval_sha256"],
                "external_audit_source_authentication": "operator-supplied",
                "persistent_deployment_denial_verified": False}

    def _append_selected_artifacts(self, draft, output, store, plan_ref, target, inventory,
                                   native_approval, image_digest, *, record_approval=None, body_collector=None):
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
        if "sha256:" + image_digest.partition("@sha256:")[2] != proof.get("root_digest"):
            draft.config["selected_artifact_status"] = "NORMAL_IMAGE_PROOF_DIGEST_MISMATCH"
            return
        probe_config = {**config, "image_proof_sha256": sha256_hex(canonical_json(proof))}

        def collect(planned, *, duration=120):
            return collect_supply_artifacts(store, plan_ref, self.settings["side"], target, planned, duration=duration)

        result = collect(probe_config)
        details = {key: value for key, value in result.items() if key not in {"raw_stdout", "artifact_envelope"}}
        output.extend([("selected-artifact-stdout.json", result["raw_stdout"]),
                       ("selected-artifact-review.json", canonical_json(details))])
        draft.config["selected_artifact_status"] = result["status"]
        if record_approval is not None:
            if result["status"] == "COLLECTED":
                records = record_set_approval(record_approval, version=inventory["version"], image_digest=image_digest,
                                              image_proof_sha256=probe_config["image_proof_sha256"])
                comparison, originals = collect_native_record_set(
                    records, result["artifact_envelope"], probe_config, budget=self.settings["record_set_budget"],
                    collect=collect, on_collected=body_collector)
                output.extend(originals)
                output.append(("record-set-review.json", canonical_json({
                    **comparison, "sealed_record_set_approval_sha256": sha256_hex(record_approval),
                })))
                draft.config["record_set_comparison_complete"] = comparison["declared_selected_file_comparison_complete"]
                return comparison
            return
        if native_approval is None:
            return
        if result["status"] != "COLLECTED":
            draft.config["native_scope_status"] = "NATIVE_SCOPE_PROBE_UNVERIFIED"
            return
        selection = bind_native_selection(native_approval, version=inventory["version"],
                                          image_digest=image_digest, proof=proof)
        review, originals = collect_native_scope(
            result["artifact_envelope"], probe_config, selection,
            approval_sha256=sha256_hex(native_approval), budget=self.settings["native_scope_budget"], collect=collect,
        )
        output.extend(originals)
        output.append(("native-scope-review.json", canonical_json(review)))
        draft.config["native_scope_status"] = (
            "BYTE_DEVIATION_RECORDED" if review["byte_mismatches"] else
            "APPROVED_SELECTION_COMPARISON_COMPLETE" if review["approved_selection_comparison_complete"]
            else "NATIVE_SCOPE_COVERAGE_INCOMPLETE"
        )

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
