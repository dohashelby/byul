"""Replay owned SGLang observer archives through Guard's existing report pipeline."""

import base64
from pathlib import Path
import re

from guard.collectors.file import load_bounded_json, load_environment, load_policy
from guard.configuration import CHECK_CONFIG
from guard.core.execution_recipe import bind_recipe
from guard.core.run import RunConfig
from guard.core.select import select
from guard.executors.base import DraftArtifact, EvidenceDraft
from guard.models import DataOrigin, ExecStatus, Mode, canonical_json, sha256_hex

from .campaign import publish_report
from .catalog import RELEASES, validate_pack_scope
from .field_preparation import ARCHIVE_LIMIT, read_pinned_observer_document

IMPLEMENTATION = "sglang-owned-observer-archive-v1"
EXECUTORS = {
    "LIF-01": "supply_boot", "LIF-07": "initialization", "OBS-02": "observation_state",
    "LIF-14": "profiler_observation", "REQ-20": "engine_sensor", "SUP-07": "supply_boot",
    "SUP-12": "supply_boot",
}
_GUARD_FILES = {
    "LIF-01": {"normal", "challenge", "record_producer"},
    "LIF-07": {"target", "prepared", "scenario"},
    "OBS-02": {"identity_target", "identity_prepared", "profiler_target", "profiler_prepared", "record_producer"},
    "LIF-14": {"target", "prepared"},
    "REQ-20": {"target", "prepared", "manifest"},
    "SUP-07": {"normal", "challenge", "record_producer"},
    "SUP-12": {"normal", "challenge", "record_producer"},
}
_HASH = re.compile(r"[0-9a-f]{64}")
_ARCHIVE_FILES = {"receipt", "envelope"}
_HISTORICAL_EXIT_FILES = _ARCHIVE_FILES | {"watch"}
_ARMED_EXIT_FILES = _ARCHIVE_FILES | {"armed_watch", "armed_stdout"}


def _guard_binding(check, root, binding):
    if (type(binding) is not dict or not binding.keys() <= {"files", "run"}
            or ("run" in binding and type(binding["run"]) is not dict)):
        raise ValueError("SGLANG_OBSERVER_ARCHIVE_GUARD_BINDING_INVALID")
    files = binding.get("files", {})
    if type(files) is not dict or not files.keys() <= _GUARD_FILES[check]:
        raise ValueError("SGLANG_OBSERVER_ARCHIVE_GUARD_BINDING_INVALID")
    resolved = {}
    for key, value in files.items():
        if key in {"normal", "challenge"}:
            if (type(value) is not dict or value.keys() != {"target", "prepared"}
                    or any(type(path) is not str or not path for path in value.values())):
                raise ValueError("SGLANG_OBSERVER_ARCHIVE_GUARD_BINDING_INVALID")
            resolved[key] = {name: str(root / path) for name, path in value.items()}
        elif type(value) is str and value:
            resolved[key] = str(root / value)
        else:
            raise ValueError("SGLANG_OBSERVER_ARCHIVE_GUARD_BINDING_INVALID")
    return resolved, binding.get("run")


class SavedObserverExecutor:
    """Project retained receipts and envelopes without contacting a target."""

    version = "0.1.0+sglang-owned-observer-archive"

    def __init__(self, name, settings):
        self.name = name
        self.settings = settings

    def prepare(self, check, env, values):
        from .native_b.graph_analysis import graph_evidence_inputs
        from .native_b.live import live_capture_contract
        from .native_b.profiler_analysis import profiler_evidence_inputs
        from .native_b.startup_budget import startup_evidence_inputs, startup_state_evidence_inputs
        from .native_b.supply_analysis import normal_supply_evidence_inputs
        from .native_c.asset_sources import asset_bytes

        cfg = self.settings
        if type(cfg) is dict and "episode_directory" in cfg:
            return self._configuration_episode(check, env, cfg)
        historical_exit = type(cfg) is dict and "watch" in cfg
        armed_exit = type(cfg) is dict and "armed_watch" in cfg
        fields = {"receipt", "receipt_sha256", "envelope", "envelope_sha256", "target_sha256", "binding_sha256"}
        if historical_exit:
            fields.update(("watch", "watch_sha256", "attempt_sha256"))
        if armed_exit:
            fields.update(("armed_watch", "armed_watch_sha256", "armed_stdout", "armed_stdout_sha256", "attempt_sha256"))
        if (check.executor != self.name or EXECUTORS.get(check.id) != self.name
                or env.engine.name != "sglang" or env.engine.version not in RELEASES.values()
                or not env.hash_ok() or type(cfg) is not dict
                or set(cfg) != fields or (historical_exit or armed_exit) and check.id != "OBS-02"
                or historical_exit and armed_exit
                or any(type(value) is not str or not value for value in cfg.values())
                or any(not _HASH.fullmatch(cfg[key]) for key in cfg if key.endswith("_sha256"))):
            raise ValueError("SGLANG_OBSERVER_ARCHIVE_SCOPE_INVALID")
        receipt = read_pinned_observer_document(cfg["receipt"], cfg["receipt_sha256"], 262144)
        if type(receipt) is not dict or receipt.get("version") != env.engine.version:
            raise ValueError("SGLANG_OBSERVER_ARCHIVE_WRONG_VERSION")
        envelope = read_pinned_observer_document(cfg["envelope"], cfg["envelope_sha256"], ARCHIVE_LIMIT)
        if armed_exit:
            return self._armed_exit(env, receipt, envelope)
        if historical_exit:
            return self._historical_exit(env, receipt, envelope)
        scope = {
            "environment_ref": env.ref().model_dump(mode="json"),
            "target_sha256": cfg["target_sha256"],
        }
        recipe = live_capture_contract(
            receipt, **scope, binding_sha256=cfg["binding_sha256"], data_origin="EXAMPLE",
            reader_template=asset_bytes("assets/sglang_profiler_recording_reader_v1.py.txt"),
            asset_inventory_template=asset_bytes("assets/sglang_profiler_asset_inventory_v1.py.txt"),
        )
        capture = recipe["project"](envelope)
        if not capture["collection_usable"]:
            return {
                "observations": {}, "collection_gaps": capture["collection_gaps"],
                "whole_scope_complete": False,
            }, False
        if receipt.get("schema") == "guard-sglang-passive-termination-session/1":
            if check.id != "OBS-02":
                raise ValueError("SGLANG_OBS02_TERMINATION_ARCHIVE_SCOPE_INVALID")
            from .native_b.termination_analysis import current_termination_evidence_inputs

            return current_termination_evidence_inputs(capture, receipt, **scope), True
        if check.id == "LIF-01":
            budget_values = {param.key: values[param.key] for param in check.policy_params}
            return startup_evidence_inputs(capture, budget_values, **scope), True
        if check.id == "SUP-12" and any(
            record["summary"].get("reader_parent_results")
            for record in capture["projection"]["recordings"]
        ):
            from .native_b.reader_parent_results import analyze_parent_results

            parent = analyze_parent_results(capture, **scope)
            return {**parent, "parent_result_correspondence": parent["observations"],
                    "observations": parent["evidence_observations"]}, True
        if check.id in {"SUP-07", "SUP-12"}:
            return normal_supply_evidence_inputs(capture, check_id=check.id, **scope), True
        projector = {"REQ-20": graph_evidence_inputs, "LIF-14": profiler_evidence_inputs}.get(
            check.id, startup_state_evidence_inputs
        )
        return projector(capture, **scope), True

    def _configuration_episode(self, check, env, cfg):
        from .obs02_episode_archive import review_episode_archive

        hashes = {"episode_receipt_sha256", "target_sha256", "binding_sha256", "attempt_sha256"}
        if (check.id != "OBS-02" or check.executor != self.name or not env.hash_ok()
                or env.engine.name != "sglang" or env.engine.version not in RELEASES.values()
                or set(cfg) != hashes | {"episode_directory"}
                or any(type(cfg[key]) is not str or not _HASH.fullmatch(cfg[key]) for key in hashes)
                or type(cfg["episode_directory"]) is not str or not cfg["episode_directory"]):
            raise ValueError("SGLANG_OBS02_EPISODE_SELECTION_INVALID")
        replay = review_episode_archive(cfg["episode_directory"], cfg["episode_receipt_sha256"],
            environment_sha256=env.ref().sha256, version=env.engine.version, target_sha256=cfg["target_sha256"],
            binding_sha256=cfg["binding_sha256"], attempt_sha256=cfg["attempt_sha256"])
        return replay, replay["original_files_verified"]

    def _historical_exit(self, env, receipt, envelope):
        from .native_b.initialization import CAUSE_SCHEMA
        from .native_b.startup_exit import startup_exit_collection_contract

        cfg = self.settings
        selected = read_pinned_observer_document(cfg["watch"], cfg["watch_sha256"], 262144)
        scope = {"environment_sha256": env.ref().sha256, **{
            key: cfg[key] for key in ("target_sha256", "binding_sha256", "attempt_sha256")
        }}
        watch = selected.get("watch") if type(selected) is dict else None
        if type(watch) is not dict or any(watch.get(key) != value for key, value in scope.items()):
            raise ValueError("SGLANG_OBS02_HISTORICAL_EXIT_SCOPE_INVALID")
        if type(envelope) is not dict or envelope.get("data_origin") != DataOrigin.EXAMPLE.value:
            raise ValueError("SGLANG_OBS02_HISTORICAL_EXIT_ORIGIN_INVALID")
        if receipt.get("schema") == CAUSE_SCHEMA:
            from .native_b.historical_cause import historical_startup_cause_evidence_inputs

            projected = historical_startup_cause_evidence_inputs(envelope, config=selected, receipt=receipt)
            historical = projected["review"]["historical_collection"]
            # Keep the archived exit artifact's facts contract while Guard consumes
            # the richer cause-aware observations and their original gaps.
            return {**projected, "facts": historical["facts"]}, historical["collection_usable"]
        reviewed = startup_exit_collection_contract(selected, receipt)["project"](envelope)
        return reviewed, reviewed["collection_usable"]

    def _armed_exit(self, env, receipt, envelope):
        from .native_b.armed_exit import armed_exit_contract

        cfg = self.settings
        selected = read_pinned_observer_document(cfg["armed_watch"], cfg["armed_watch_sha256"], 262144)
        watch = selected.get("watch") if type(selected) is dict else None
        if (type(watch) is not dict or watch.get("environment_sha256") != env.ref().sha256
                or any(watch.get(key) != cfg[key] for key in ("target_sha256", "binding_sha256", "attempt_sha256"))
                or type(envelope) is not dict or envelope.get("data_origin") != DataOrigin.EXAMPLE.value):
            raise ValueError("SGLANG_OBS02_ARMED_ARCHIVE_SCOPE_INVALID")
        recipe = armed_exit_contract(selected, receipt)
        arm = envelope.get("arm_raw")
        arm = base64.b64decode(arm, validate=True) if arm is not None else None
        raw = self._armed_stdout()
        if raw != (arm or b"") + canonical_json(envelope.get("packet")) + b"\n":
            raise ValueError("SGLANG_OBS02_ARMED_ARCHIVE_ORIGINAL_CHANGED")
        reviewed = recipe["project"]({**envelope, "arm_raw": arm})
        return reviewed, reviewed["collection_usable"]

    def _armed_stdout(self):
        with Path(self.settings["armed_stdout"]).open("rb") as stream:
            raw = stream.read(ARCHIVE_LIMIT + 1)
        if len(raw) > ARCHIVE_LIMIT or sha256_hex(raw) != self.settings["armed_stdout_sha256"]:
            raise ValueError("SGLANG_OBS02_ARMED_ARCHIVE_ORIGINAL_CHANGED")
        return raw

    def run(self, check, env, values, adapter, workdir):
        analysis, usable = self.prepare(check, env, values)
        workdir.mkdir(parents=True, exist_ok=True)
        path = workdir / "archived-observer-analysis.json"
        config = {
            "implementation": IMPLEMENTATION, "new_live_execution": False,
            "archive": {key: value for key, value in self.settings.items() if key.endswith("_sha256")},
        }
        with path.open("xb") as stream:
            stream.write(canonical_json({
                **analysis, **config, "check_id": check.id, "version": env.engine.version,
                "data_origin": DataOrigin.EXAMPLE.value, "whole_scope_complete": False,
            }))
        artifacts = [DraftArtifact(name=path.name, path=path, collector=IMPLEMENTATION)]
        if "armed_stdout" in self.settings:
            original = workdir / "termination-reader-original.jsonl"
            with original.open("xb") as stream:
                stream.write(self._armed_stdout())
            artifacts.append(DraftArtifact(name=original.name, path=original, collector=IMPLEMENTATION))
        return EvidenceDraft(
            status=ExecStatus.ABORTED, data_origin=DataOrigin.EXAMPLE,
            normal_control={"attempted": False, "succeeded": None},
            observations=analysis["observations"],
            artifacts=artifacts,
            config=config, abort_reason=("SGLANG_OBSERVER_ARCHIVE_PARTIAL" if usable
                                         else "SGLANG_OBSERVER_ARCHIVE_COLLECTION_UNVERIFIED"),
        )


def saved_observer_factory(executor, config):
    if type(config) is not dict or config.get("lab_activation") or config.get("record_attestation"):
        raise ValueError("SGLANG_OBSERVER_ARCHIVE_SCOPE_INVALID")
    section = config.get(executor)
    return SavedObserverExecutor(executor, section.get("archive") if type(section) is dict else None)


def replay_observers(pack, inputs, store_path):
    """Create a separate archive run from sealed environment and policy inputs."""
    validate_pack_scope(pack)
    doc = load_bounded_json(inputs)
    if (type(doc) is not dict or set(doc) != {"schema", "policy", "sides"}
            or doc["schema"] != "guard-sglang-observer-archive-run/1"
            or type(doc["sides"]) is not dict or doc["sides"].keys() != RELEASES.keys()):
        raise ValueError("SGLANG_OBSERVER_ARCHIVE_RUN_INPUT_INVALID")
    root = inputs.resolve().parent
    policy = load_policy(root / doc["policy"], pack)
    envs, sections = [], {}
    for side, version in RELEASES.items():
        item = doc["sides"][side]
        if type(item) is not dict or set(item) != {"environment", "captures"} or type(item["captures"]) is not dict:
            raise ValueError("SGLANG_OBSERVER_ARCHIVE_SIDE_INVALID")
        env = load_environment(root / item["environment"])
        if env.engine.name != "sglang" or env.engine.version != version:
            raise ValueError("SGLANG_OBSERVER_ARCHIVE_WRONG_VERSION")
        envs.append(env)
        sections[side] = item["captures"]
    plan = select(pack, envs, policy, mode=Mode.update)
    selected = {item.check_id for item in plan.items if item.selected}
    if not selected or not selected <= EXECUTORS.keys():
        raise ValueError("SGLANG_OBSERVER_ARCHIVE_SELECTION_INVALID")
    configs, supplemental = {}, []
    executors = {EXECUTORS[check]: IMPLEMENTATION for check in selected}
    for (side, env) in zip(RELEASES, envs, strict=True):
        if sections[side].keys() != selected:
            raise ValueError("SGLANG_OBSERVER_ARCHIVE_SELECTION_INVALID")
        raw, run_binding = {CHECK_CONFIG: {}}, {}
        for check in sorted(selected):
            settings = sections[side][check]
            if type(settings) is not dict or not (
                    {"receipt", "envelope"} <= settings.keys() or "episode_directory" in settings):
                raise ValueError("SGLANG_OBSERVER_ARCHIVE_SECTION_INVALID")
            section = {key: value for key, value in settings.items() if key != "guard_binding"}
            files = ({"episode_directory"} if "episode_directory" in settings else
                     _ARMED_EXIT_FILES if "armed_watch" in settings else
                     _HISTORICAL_EXIT_FILES if "watch" in settings else _ARCHIVE_FILES)
            if any(type(settings.get(key)) is not str or not settings[key] for key in files):
                raise ValueError("SGLANG_OBSERVER_ARCHIVE_SECTION_INVALID")
            section.update({key: str(root / settings[key]) for key in files})
            name = EXECUTORS[check]
            analysis, qualified = SavedObserverExecutor(name, section).prepare(
                pack.checks[check], env, policy.values[check]
            )
            supplemental.append({
                "check_id": check, "side": side, "version": env.engine.version,
                "receipt_sha256": section.get("receipt_sha256", section.get("episode_receipt_sha256")),
                "envelope_sha256": section.get("envelope_sha256"),
                "usable_candidate_projection": qualified, "analysis": analysis,
                "data_origin": DataOrigin.EXAMPLE.value, "new_live_execution": False,
            })
            # The unchanged Guard gate owns technical binding validation. Use
            # separately supplied original inputs, when available for a check.
            binding_files, run = _guard_binding(check, root, settings.get("guard_binding", {}))
            raw[CHECK_CONFIG][check] = {**binding_files, "archive": section}
            if run is not None:
                run_binding[check] = run
        if run_binding:
            raw["run_binding"] = run_binding
        configs[side] = RunConfig(executors=executors, adapter="sglang", raw=raw)
    requested = {"executors": executors, "adapter": {"name": "sglang"},
                 "sides": {side: config.raw for side, config in configs.items()}}
    plan = bind_recipe(plan, requested, envs)
    receipt = publish_report(pack, policy, envs, plan, RunConfig(side_configs=configs, requested=requested), store_path)
    return {"schema": "guard-sglang-observer-archive-report/1", **receipt,
            "supplemental_archive_review": supplemental,
            "new_live_execution": False, "whole_scope_complete": False}
