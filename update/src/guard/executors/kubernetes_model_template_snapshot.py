"""Bind the SUP-13 model supply to an owned runtime without rendering a template."""
from pathlib import Path
import re

from guard.adapters.engine_provider import get_provider
from guard.collectors.file import load_bounded_json
from guard.collectors.installed_sources import capture
from guard.collectors.owned_profiler import collect
from guard.models import ExecStatus, canonical_json, sha256_hex, utcnow
from guard.runtime.kubernetes_http import KubernetesHTTP, REQUEST_BINDING_PROFILE
from .base import DraftArtifact, EvidenceDraft, record_origin_ceiling
from .template_sandbox import POLICY, PROFILE


OPTION = "model_template_snapshot_only"
FILES = {"chat_template.json", "tokenizer_config.json"}
SHA = re.compile(r"[0-9a-f]{64}")
NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,127}")


class KubernetesModelTemplateSnapshotExecutor:
    name = "template_validation"
    version = "0.1.0+k8s-model-template-snapshot"

    def __init__(self, cfg, *, runner=None, expected_target_sha256=None):
        self.cfg, self.runner, self.expected_target_sha256 = cfg, runner, expected_target_sha256

    def validate_policy(self, check, values):
        attributes = values.get(POLICY) if type(values) is dict else None
        if (check.id != "SUP-13" or check.collection_profile != PROFILE
                or type(attributes) is not list or values.keys() != {POLICY}
                or not 1 <= len(attributes) <= 64
                or any(type(item) is not str or NAME.fullmatch(item) is None for item in attributes)
                or len(set(attributes)) != len(attributes)):
            raise ValueError("MODEL_TEMPLATE_SNAPSHOT_POLICY_INVALID")

    def _configure(self, check, env, values):
        self.validate_policy(check, values)
        fields = {OPTION, "target", "prepared", "kubectl_binary", "observe_source_consumption"}
        if (type(self.cfg) is not dict or set(self.cfg) - fields or self.cfg.get(OPTION) is not True
                or 'observe_source_consumption' in self.cfg and self.cfg['observe_source_consumption'] is not True
                or any(type(self.cfg.get(key)) is not str or not self.cfg[key] for key in ("target", "prepared"))):
            raise ValueError("MODEL_TEMPLATE_SNAPSHOT_CONFIGURATION_INVALID")
        provider = get_provider(env.engine.name)
        strategy = provider.evidence_contract("model_template_supply", env, load_bounded_json(self.cfg["prepared"]))
        if strategy is None:
            raise ValueError("MODEL_TEMPLATE_SNAPSHOT_STRATEGY_UNAVAILABLE")
        if self.cfg.get('observe_source_consumption') is True and 'startup_inputs' not in strategy:
            raise ValueError('MODEL_TEMPLATE_CONSUMPTION_STRATEGY_UNAVAILABLE')
        return Path(self.cfg["target"]), strategy

    def _bound_target(self, env, path, strategy):
        target = load_bounded_json(path)
        transport = KubernetesHTTP(target, env, duration=150 if 'startup_inputs' in strategy else 90,
                                   runner=self.runner, profile=REQUEST_BINDING_PROFILE,
                                   binary=self.cfg.get("kubectl_binary", "kubectl"))
        launch = target["comparison_config"]["launch"]
        declared = launch.get("model_template_supply")
        argv = launch["argv"]
        if type(argv) is not list or len(argv) > 128 or any(type(item) is not str for item in argv):
            raise ValueError("MODEL_TEMPLATE_SNAPSHOT_TARGET_UNVERIFIED")
        flags = [item.split("=", 1)[0].replace("_", "-") for item in argv]
        if (target.get("lab") is not False
                or self.expected_target_sha256 is not None and self.expected_target_sha256 != transport.target_sha256
                or transport.model_mapping.get("container_mount") != "/models"
                or flags.count("--model-path") != 1 or "--model-path" not in argv
                or argv[argv.index("--model-path") + 1] != "/models"
                or set(flags) & {"--tokenizer-path", "--chat-template", "--python-chat-template",
                                 "--trust-request-chat-template", "--default-chat-template-kwargs"}
                or type(declared) is not dict or declared.keys() != {"inventory_sha256", "files"}
                or env.model.inventory_sha256 is None or declared["inventory_sha256"] != env.model.inventory_sha256
                or type(declared["files"]) is not dict or declared["files"].keys() != FILES
                or any(not self._valid_file(row, {"bytes", "sha256"}) for row in declared["files"].values())):
            raise ValueError("MODEL_TEMPLATE_SNAPSHOT_TARGET_UNVERIFIED")
        strategy["verify_launch"](target, {"command": target["engine"]["command"], "args": argv}, declaration_only=True)
        return target, transport, declared["files"]

    @staticmethod
    def _valid_file(row, keys):
        return (type(row) is dict and row.keys() == keys and type(row["bytes"]) is int
                and 0 < row["bytes"] <= 64 * 1024 and type(row["sha256"]) is str and SHA.fullmatch(row["sha256"]))

    def prepared_inputs(self, check, env, values, *, defer_target=False):
        path, strategy = self._configure(check, env, values)
        if defer_target and not (path.exists() or path.is_symlink()):
            return False
        self._bound_target(env, path, strategy)
        return True

    @staticmethod
    def _verify_mount(target, transport, strategy):
        pod = transport._verify()["engine"]
        spec = pod["spec"]
        engine, = [item for item in spec["containers"] if item["name"] == transport.binding["engine"]["container"]]
        strategy["verify_launch"](target, engine)
        mount, = [item for item in engine.get("volumeMounts", []) if item.get("mountPath") == "/models"]
        volume, = [item for item in spec["volumes"] if item.get("name") == mount["name"]]
        if (mount.get("readOnly") is not True or any(key in mount for key in ("subPath", "subPathExpr"))
                or volume.get("hostPath") != {"path": transport.model_mapping["host_snapshot"], "type": "Directory"}
                or any(item.get("mountPath", "").startswith("/models/") for item in engine["volumeMounts"])):
            raise ValueError("MODEL_TEMPLATE_SNAPSHOT_MOUNT_UNVERIFIED")

    def run(self, check, env, values, adapter, workdir):
        path, strategy = self._configure(check, env, values)
        target, transport, expected = self._bound_target(env, path, strategy)
        started, diagnostics = utcnow(), []
        provenance = {}
        verified = False
        try:
            self._verify_mount(target, transport, strategy)
            source = capture(transport, strategy["source_profile"], target_sha256=transport.target_sha256)
            assessment = strategy["assess_inventory"](source["inventory"], strategy["source_profile"])
            if not assessment["source_groups"][strategy["source_group"]]["source_bytes_match"]:
                raise ValueError("MODEL_TEMPLATE_SNAPSHOT_INSTALLED_SOURCE_UNVERIFIED")
            provenance["installed_source_inventory_sha256"] = source["inventory_sha256"]
            bootstrap = strategy["bootstrap_assets"]
            assets = capture(transport, bootstrap["reader"], target_sha256=transport.target_sha256)
            bootstrap["assess"](assets["inventory"])
            provenance["bootstrap_inventory_sha256"] = assets["inventory_sha256"]
            packet = capture(transport, strategy["model_reader"], target_sha256=transport.target_sha256)
            actual = packet["inventory"]
            if (actual.get("schema") != "guard-model-template-inventory/1" or actual["files"].keys() != FILES
                    or any(not self._valid_file(row, {"bytes", "sha256", "template_text_sha256"})
                           or type(row["template_text_sha256"]) is not str or not SHA.fullmatch(row["template_text_sha256"])
                           or {"bytes": row["bytes"], "sha256": row["sha256"]} != expected[name]
                           for name, row in actual["files"].items())):
                raise ValueError("MODEL_TEMPLATE_SNAPSHOT_BYTES_MISMATCH")
            self._verify_mount(target, transport, strategy)
            provenance.update(model_config_inventory_sha256=packet["inventory_sha256"], files=actual["files"],
                              binding_sha256=packet["binding_sha256"])
            if 'startup_inputs' in strategy:
                prepared = load_bounded_json(self.cfg['prepared'])
                expected_prepared = sha256_hex(canonical_json(prepared))
                native = collect(transport, strategy['startup_inputs']['collection'](prepared), target=target,
                    target_sha256=transport.target_sha256, kind='initialization', diagnostics=diagnostics)
                if native['binding_sha256'] != packet['binding_sha256']:
                    raise ValueError('MODEL_TEMPLATE_STARTUP_BINDING_CHANGED')
                live = strategy['startup_inputs']['analyze'](native, transport.target_sha256)
                hashes = {row['template_text_sha256'] for row in actual['files'].values()}
                for row in live['observations']:
                    row['selected_template_matches_declared_text'] = row['selected_tokenizer_template_sha256'] in hashes
                if sha256_hex(canonical_json(load_bounded_json(self.cfg['prepared']))) != expected_prepared:
                    raise ValueError('MODEL_TEMPLATE_STARTUP_PREPARED_CHANGED')
                provenance.update(startup_inputs=live, startup_capture=native)
                diagnostics.extend(live['gaps'])
                if self.cfg.get('observe_source_consumption') is True:
                    consumed = collect(transport,strategy['startup_inputs']['consumption_collection'](prepared),
                        target=target,target_sha256=transport.target_sha256,kind='supply',diagnostics=diagnostics)
                    if consumed['binding_sha256'] != packet['binding_sha256']:
                        raise ValueError('MODEL_TEMPLATE_CONSUMPTION_BINDING_CHANGED')
                    rendering = strategy['startup_inputs']['analyze_consumption'](consumed,transport.target_sha256)
                    for row in rendering['observations']:
                        row['selected_template_matches_declared_text'] = row['selected_template_sha256'] in hashes
                    provenance.update(source_consumption=rendering, source_consumption_capture=consumed)
                    diagnostics.extend(rendering['gaps'])
                if sha256_hex(canonical_json(load_bounded_json(self.cfg['prepared']))) != expected_prepared:
                    raise ValueError('MODEL_TEMPLATE_CONSUMPTION_PREPARED_CHANGED')
            verified = True
        except (KeyError, TypeError, AttributeError, ValueError, OSError, RuntimeError):
            diagnostics.append("MODEL_TEMPLATE_SNAPSHOT_UNVERIFIED")

        summary = {"schema": "guard-kubernetes-model-template-snapshot/1", "target_sha256": transport.target_sha256,
                   "model_files_verified": verified, "observed_template_selection": False,
                   "normal_rendering_verified": False, "runtime_qualified": False, "diagnostics": diagnostics,
                   "provenance": provenance}
        capture_cleanup = transport.report()["cleanup_errors"]
        artifact_path = Path(workdir) / "model-template-supply.json"
        with artifact_path.open("xb") as stream:
            stream.write(canonical_json(summary))
        observations = {item.key: {"value": None, "collected": False} for item in check.required_observations}
        observations["template_sandbox_scope_complete"] = {"value": False, "collected": True}
        return EvidenceDraft(
            status=ExecStatus.COMPLETED if verified else ExecStatus.ABORTED,
            data_origin=record_origin_ceiling(env.data_origin, local_example=transport.injected),
            normal_control={"attempted": False}, observations=observations,
            challenges=[{"step": step, "attempted": number == 0} for number, step in enumerate(check.challenge_steps)],
            artifacts=[DraftArtifact(name=artifact_path.name, path=artifact_path, collector=f"{self.name}/{self.version}")],
            config={"target_sha256": transport.target_sha256, "scope": summary["schema"]},
            abort_reason=None if verified else "MODEL_TEMPLATE_SNAPSHOT_UNVERIFIED",
            started_at=started, finished_at=utcnow(), cleanup_errors=capture_cleanup)
