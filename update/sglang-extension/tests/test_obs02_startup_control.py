from pathlib import Path
import json

import pytest

from guard.adapters.engine_provider import get_provider
from guard.core.select import select
from guard.models import Mode, canonical_json, load_pack, sha256_hex
from guard.store import Store
from guard_sglang import obs02_startup_control
from guard_sglang.native_b import normal_episode, normal_episode_executor
from guard_sglang.obs02_startup_control import prepare_selected_startup
from test_native_c_role_execution import example
from tests.builders import policy


def test_startup_trial_uses_current_owned_target_and_approved_arguments(tmp_path, monkeypatch):
    pack = load_pack(Path(__file__).resolve().parents[2] / "packs" / "PACK-BASELINE")
    envs, targets = [], []
    for version in ("0.5.22", "0.5.23"):
        original = tmp_path / version
        original.mkdir()
        env, _, _, _, _, cfg = example(original, version)
        env = env.model_copy(update={"id": "ENV-S-" + version.replace(".", "-")}).seal()
        target = json.loads(Path(cfg["upstream"]["target"]).read_bytes())
        target.update(lab=True, environment_ref=env.ref().model_dump(mode="json"))
        envs.append(env)
        targets.append(target)
    selected = policy(pack.ref(), scope={"include": ["OBS-02"]},
                      values={"OBS-02": {"observation_state_required_components": ["engine"],
                                        "profiler_backend_kind": "none", "profiler_required_ranks": []}})
    plan = select(pack, envs, selected, mode=Mode.update)
    store = Store(tmp_path)
    store.put_many([*envs, selected, plan])
    def armed(*args, **kwargs):
        return kwargs["approved_control"]()

    monkeypatch.setattr(obs02_startup_control, "collect_armed_exit", armed)
    for env, owned in zip(envs, targets, strict=True):
        arguments = ["--config", "/protected/original.yml"]
        approval = {"plan": plan.ref().model_dump(mode="json"), "environment": env.ref().model_dump(mode="json"),
                    "target_sha256": sha256_hex(canonical_json(owned)), "argv_sha256": sha256_hex(canonical_json(arguments))}
        prepared = prepare_selected_startup(store, plan.ref(), env, owned, normal_arguments=arguments,
                                            attempt_id="ATTEMPT-OBS02-EXAMPLE", normal_launch=approval)
        assert prepared["policy_sha256"] == selected.ref().sha256
        assert prepared["target_sha256"] == approval["target_sha256"]
        assert [row["case"] for row in prepared["cases"]] == [
            "normal_start", "configuration_parse_rejection", "approved_normal_stop"]
        assert prepared["installed_support_verified"] is False
        scope = ("version", "environment_sha256", "target_sha256", "binding_sha256", "attempt_sha256")
        watch = {k: prepared[k] for k in scope}
        actions = []
        options = {"selected": prepared, "normal_arguments": arguments, "normal_launch": approval,
                   "attempt_id": "ATTEMPT-OBS02-EXAMPLE", "directory": tmp_path / env.id,
                   "approved_control": lambda: actions.append("owned-stop")}
        for bind in ({**watch, "attempt_sha256": "0" * 64}, watch):
            args = (store, plan.ref(), env, owned, {}, {"watch": bind}, {})
            if bind == watch:
                obs02_startup_control.execute_selected_normal_stop(*args, **options)
            else:
                with pytest.raises(ValueError, match="STOP_ATTEMPT_CHANGED"):
                    obs02_startup_control.execute_selected_normal_stop(*args, **options)
        assert actions == ["owned-stop"]
        records = {"data_origin": "EXAMPLE"}
        receipt = {"version": env.engine.version}
        writes = []

        def persist(envelope, **inputs):
            writes.append((envelope, inputs))
            return receipt

        monkeypatch.setattr(normal_episode, "write_normal_startup_evidence", persist)
        provider = get_provider("sglang")
        public_args = (store, plan.ref(), env, owned)
        original_args = {"normal_arguments": arguments, "normal_launch": approval,
                         "attempt_id": "ATTEMPT-OBS02-EXAMPLE", "cli_envelope": records,
                         "directory": tmp_path / "normal"}
        with pytest.raises(ValueError, match="NORMAL_ATTEMPT_CHANGED"):
            provider.evidence_contract("sglang_owned_obs02_selected_normal_originals", *public_args,
                selected={**prepared, "attempt_sha256": "0" * 64}, **original_args)
        configured = provider.evidence_contract("sglang_owned_obs02_selected_normal_originals", *public_args,
                                                selected=prepared, **original_args)
        assert len(writes) == 1
        assert writes[0][1]["preparation"] == prepared
        assert configured["observation_state"]["normal_startup_episode"]["receipt_sha256"] == sha256_hex(canonical_json(receipt))
        assert (provider.executor("observation_state", normal_episode_executor.IMPLEMENTATION, env.engine.version)
                is normal_episode_executor.normal_startup_episode_factory)
        with pytest.raises(ValueError, match="APPROVED_SCOPE_REQUIRED"):
            prepare_selected_startup(store, plan.ref(), env, owned, normal_arguments=arguments + ["--other"],
                                     attempt_id="ATTEMPT-OBS02-EXAMPLE", normal_launch=approval)
