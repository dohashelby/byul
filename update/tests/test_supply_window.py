"""Supply window: SUP-05 role inputs published after a side's main dispatch (2026-12-04 user decision).

Configuration and recipe: the role files are named before selection and their bytes are
deferred (`owned-supply-window/1`). Coordinator: main dispatch, `<side>-main-dispatched.txt`,
verified announcement, pinned window dispatch, `<side>-dispatched.txt`. Dispatch: the window
check reads only the announced bytes, and the run binding refuses anything else.
"""
from __future__ import annotations

from copy import deepcopy
import json
from pathlib import Path
import subprocess
from types import SimpleNamespace

import pytest

from guard import application
from guard.configuration import (REVIEWED_NORMAL_OPTION, SUPPLY_WINDOW_BINDING, SUPPLY_WINDOW_DIGEST_KEYS,
                                 for_side, requested_input_paths, reviewed_entry_scope, REVIEW_ALL_SELECTED,
                                 supply_window_checks, supply_window_roles, supply_window_settings)
from guard.core.execution_recipe import bind_recipe, configuration_sha256
from guard.core.select import select
from guard.executors import run_binding
from guard.executors.kubernetes_supply_boot import KubernetesSupplyBootExecutor
from guard.models import DataOrigin, ExecStatus, Side, canonical_json, load_pack, sha256_hex, utcnow
from guard.store import Store
from guard.store.packs import put_pack
from tests.builders import environment, policy
from tests.run_binding_support import run_locked_update_trial
from tests.test_lifecycle_capture import external  # noqa: F401

ROOT = Path(__file__).resolve().parents[1]
PACK = load_pack(ROOT / "packs/PACK-BASELINE")
SIDES = ("baseline", "candidate")
ROLES = ("normal", "challenge")


def _roles(folder, side):
    return {role: {name: str(folder / side / f"{role}-{name}.json") for name in ("target", "prepared")}
            for role in ROLES}


def _config(folder, *, window=True, checks=("SUP-05", "PLT-01"), binding="after_baseline"):
    config = {
        "executors":{"supply_boot": "kubernetes", "container_config": "kubernetes"},
        "update": {"mode": "external", REVIEWED_NORMAL_OPTION: True, "allowed_checks": list(checks),
                   "kubernetes_candidate_binding": binding},
        "sides": {},
    }
    if window:
        config["update"]["supply_window"] = {"mode": "after_main", "checks": ["SUP-05"], "wait_seconds": 5}
    for side in SIDES:
        producer = folder / side / "producer.pyz"
        producer.parent.mkdir(parents=True, exist_ok=True)
        producer.write_bytes(b"# EXAMPLE producer identity " + side.encode())
        main = folder / side / "main-target.json"
        main.write_text('{"EXAMPLE": "main"}')
        config["sides"][side] = {
            "supply_boot": {"target": str(main)}, "container_config": {"target": str(main)},
            "check_config": {"SUP-05": _roles(folder, side)},
            "run_binding": {"SUP-05": {"record_producer": str(producer)}},
        }
    return config


def test_window_option_is_explicit_closed_and_campaign_only(tmp_path):
    config = _config(tmp_path)
    assert supply_window_settings(config) == {"checks": frozenset({"SUP-05"}), "wait_seconds": 5}
    assert supply_window_settings(_config(tmp_path / "off", window=False)) is None
    assert supply_window_checks(_config(tmp_path / "off2", window=False)) == frozenset()
    damaged = []
    for change in ({"mode": "before_main"}, {"checks": []}, {"checks": ["SUP-08"]}, {"checks": ["SUP-05", "SUP-05"]},
                   {"wait_seconds": 0}, {"wait_seconds": 99999}, {"wait_seconds": "60"}, {"extra": True}):
        broken = deepcopy(config)
        broken["update"]["supply_window"].update(change)
        damaged.append(broken)
    not_campaign = deepcopy(config)
    del not_campaign["update"][REVIEWED_NORMAL_OPTION]
    outside_scope = deepcopy(config)
    outside_scope["update"]["allowed_checks"] = ["PLT-01"]
    as_string = deepcopy(config)
    as_string["update"]["supply_window"] = "after_main"
    for broken in (*damaged, not_campaign, outside_scope, as_string):
        with pytest.raises(ValueError, match="^SUPPLY_WINDOW_CONFIGURATION_INVALID$"):
            supply_window_settings(broken)


def test_each_side_names_two_distinct_role_files_and_its_record_producer(tmp_path):
    config = _config(tmp_path)
    for side in SIDES:
        assert supply_window_roles(for_side(config, side), "SUP-05") == _roles(tmp_path, side)
    for damage in ("missing-role", "extra-key", "same-path", "normal-only-option", "no-producer"):
        broken = deepcopy(config)
        side = broken["sides"]["candidate"]
        if damage == "missing-role":
            del side["check_config"]["SUP-05"]["challenge"]
        elif damage == "extra-key":
            side["check_config"]["SUP-05"]["normal"]["worker_shard_input"] = "x"
        elif damage == "same-path":
            side["check_config"]["SUP-05"]["challenge"]["target"] = side["check_config"]["SUP-05"]["normal"]["target"]
        elif damage == "normal-only-option":
            side["check_config"]["SUP-05"]["normal_approved_config_parser_only"] = True
        else:
            del side["run_binding"]["SUP-05"]
        with pytest.raises(ValueError, match="^SUPPLY_WINDOW_CONFIGURATION_INVALID$"):
            supply_window_roles(for_side(broken, "candidate"), "SUP-05")


def test_role_files_are_deferred_with_their_own_binding_on_both_sides(tmp_path):
    fields = {field: deferred for field, _, deferred in requested_input_paths(_config(tmp_path))
              if field[2:4] == ("check_config", "SUP-05")}
    assert set(fields) == {("sides", side, "check_config", "SUP-05", role, name)
                           for side in SIDES for role in ROLES for name in ("target", "prepared")}
    assert set(fields.values()) == {SUPPLY_WINDOW_BINDING}
    # Without the window the same declarations are ordinary inputs, bound at selection.
    off = {field: deferred for field, _, deferred in requested_input_paths(_config(tmp_path / "off", window=False))
           if field[2:4] == ("check_config", "SUP-05")}
    assert off and set(off.values()) == {False}
    # The producer is built before guard starts: the recipe binds its bytes.
    producers = {deferred for field, _, deferred in requested_input_paths(_config(tmp_path / "p"))
                 if field[-1] == "record_producer"}
    assert producers == {False}


def test_recipe_holds_when_role_files_appear_but_not_when_the_producer_changes(tmp_path):
    config = _config(tmp_path)
    before = configuration_sha256(config)
    for side in SIDES:
        for role, files in _roles(tmp_path, side).items():
            for name, path in files.items():
                Path(path).write_text(json.dumps({"EXAMPLE": [side, role, name]}))
    assert configuration_sha256(config) == before
    producer = Path(config["sides"]["candidate"]["run_binding"]["SUP-05"]["record_producer"])
    producer.write_bytes(producer.read_bytes() + b"#changed")
    assert configuration_sha256(config) != before


def test_window_check_leaves_the_reviewed_normal_entry_scope(tmp_path):
    config = _config(tmp_path)
    config["update"][REVIEW_ALL_SELECTED] = True
    assert reviewed_entry_scope(for_side(config, "baseline"), ["SUP-05", "SUP-07"]) == frozenset({"SUP-07"})
    off = _config(tmp_path / "off", window=False)
    off["update"][REVIEW_ALL_SELECTED] = True
    assert reviewed_entry_scope(for_side(off, "baseline"), ["SUP-05", "SUP-07"]) == frozenset({"SUP-05", "SUP-07"})


# --- Coordinator handshake --------------------------------------------------------------

class _Clock:
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now


class _Transition:
    candidate_binding = "after_baseline"
    executors = ("container_config", "supply_boot")

    def __init__(self):
        self.transports = {side: SimpleNamespace(target_sha256=str(i) * 64) for i, side in enumerate(SIDES, 1)}

    def prepare_baseline(self):
        pass

    def candidate_ready(self):
        pass

    def report(self):
        return {"schema": "EXAMPLE-transition"}


def _front_step(tmp_path, run_dir, config, mode):
    """A stand-in for the operator front step, driven by the coordinator's bounded wait."""
    published = []

    def act(side):
        main = run_dir / f"{side}-main-dispatched.txt"
        if not main.exists() or side in published:
            return
        published.append(side)
        attempt = main.read_text().strip()
        roles = config["sides"][side]["check_config"]["SUP-05"]
        if mode == "unavailable":
            document = {"schema": "byul-supply-window/1", "side": side, "attempt_id": attempt,
                        "diagnostics": {"unavailable": "SUPPLY_WINDOW_ROLE_RECORD_UNPUBLISHED"}}
        elif mode == "partial":
            # The front step names this window check unavailable on its own (window GPU checks).
            document = {"schema": "byul-supply-window/1", "side": side, "attempt_id": attempt, "checks": {},
                        "diagnostics": {"unavailable_checks": {"SUP-05": "SUPPLY_WINDOW_GPU_TIME_BUDGET"}}}
        else:
            checks = {}
            for role, files in roles.items():
                checks[role] = {}
                for name, path in files.items():
                    Path(path).write_text(json.dumps({"EXAMPLE": [side, role, name]}))
                    checks[role][name] = {"path": path, "sha256": sha256_hex(Path(path).read_bytes())}
            document = {"schema": "byul-supply-window/1", "side": side, "attempt_id": attempt,
                        "checks": {"SUP-05": checks}}
            if mode == "changed":
                Path(roles["challenge"]["prepared"]).write_text('{"EXAMPLE": "replaced after announcement"}')
            if mode == "other-attempt":
                document["attempt_id"] = "ATTEMPT-EXAMPLE-OTHER"
        (run_dir / f"{side}-supply-window.json").write_text(json.dumps(document))

    return act, published


@pytest.mark.parametrize("mode", ["published", "silent", "changed", "other-attempt", "unavailable", "partial"])
def test_coordinator_dispatches_the_window_after_main_and_pins_announced_bytes(tmp_path, monkeypatch, mode):
    config = _config(tmp_path)
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    clock = _Clock()
    act, published = _front_step(tmp_path, run_dir, config, mode)

    def sleep(seconds):
        clock.now += seconds
        if mode != "silent":
            for side in SIDES:
                act(side)

    monkeypatch.setattr(application, "_supply_window_clock", clock)
    monkeypatch.setattr(application, "_supply_window_sleep", sleep)
    monkeypatch.setattr(application, "_kubernetes_transition", lambda *args: _Transition())
    monkeypatch.setattr(application, "_finalize_shared_session", lambda *args: None)
    calls = []

    def fake_dispatch(store, pack, plan, cfg, *, only_side, check_ids=None):
        side_cfg = cfg.side_configs[only_side.value]
        markers = sorted(path.name for path in run_dir.glob("*.txt"))
        calls.append((only_side.value, check_ids, deepcopy(side_cfg.supply_window_digests), markers))
        rows = []
        for check in sorted(check_ids or {"SUP-05", "PLT-01"}):
            reason = side_cfg.abort_reason or side_cfg.check_abort_reasons.get(check)
            rows.append(SimpleNamespace(check_id=check, side=only_side, data_origin=DataOrigin.MEASURED,
                                        execution=SimpleNamespace(
                                            status=ExecStatus.ABORTED if reason else ExecStatus.COMPLETED,
                                            abort_reason=reason, attempt_id=cfg.attempt_id, cleanup_errors=())))
        return rows

    monkeypatch.setattr(application, "run_plan_locked", fake_dispatch)
    plan = SimpleNamespace(items=[SimpleNamespace(check_id=cid, selected=True) for cid in ("PLT-01", "SUP-05")])
    side_inputs = {side: for_side(config, side) for side in SIDES}
    rows, attempt, errors, refs, diagnostics = application._run_update_sides(
        Store(tmp_path / "store"), PACK, plan, [SimpleNamespace(), SimpleNamespace()], config, run_dir,
        ("external", side_inputs, {}), [], False, {}, {}, None)

    main, window = frozenset({"PLT-01"}), frozenset({"SUP-05"})
    baseline_calls = [call for call in calls if call[0] == "baseline"]
    assert [call[1] for call in baseline_calls] == [main, window]
    # The main pass ran before any marker; the window pass after the main-dispatched marker only.
    assert baseline_calls[0][3] == ["attempt.txt"]
    assert baseline_calls[1][3] == ["attempt.txt", "baseline-main-dispatched.txt"]
    reasons = {(row.side.value, row.check_id): row.execution.abort_reason for row in rows}
    assert reasons[("baseline", "PLT-01")] is None and reasons[("candidate", "PLT-01")] is None
    assert (run_dir / "baseline-dispatched.txt").exists() and (run_dir / "candidate-dispatched.txt").exists()
    if mode == "published":
        for side in SIDES:
            pins = [call[2] for call in calls if call[0] == side and call[1] == window][0]
            roles = config["sides"][side]["check_config"]["SUP-05"]
            assert set(pins["SUP-05"]) == SUPPLY_WINDOW_DIGEST_KEYS
            assert pins["SUP-05"]["challenge"] == sha256_hex(Path(roles["challenge"]["prepared"]).read_bytes())
            assert pins["SUP-05"]["normal_target"] == sha256_hex(Path(roles["normal"]["target"]).read_bytes())
            producer = Path(config["sides"][side]["run_binding"]["SUP-05"]["record_producer"])
            assert pins["SUP-05"]["record_producer"] == sha256_hex(producer.read_bytes())
            assert reasons[(side, "SUP-05")] is None
        assert published == list(SIDES)
        assert not errors and any("Supply window baseline" in ref and "pinned=True" in ref for ref in refs)
        return
    expected = {"silent": "SUPPLY_WINDOW_UNAVAILABLE", "unavailable": "SUPPLY_WINDOW_UNAVAILABLE",
                "partial": "SUPPLY_WINDOW_UNAVAILABLE"}.get(
        mode, "SUPPLY_WINDOW_INPUT_CHANGED")
    assert reasons[("baseline", "SUP-05")] == expected
    assert [call[2] for call in baseline_calls] == [{}, {}]
    # The reviewed rule carries the aborted baseline window check to the candidate, which then
    # never asks the front step for a window (no candidate main-dispatched marker, no wait).
    assert reasons[("candidate", "SUP-05")] == "REVIEWED_NORMAL_BASELINE_CHECK_ABORTED"
    assert not (run_dir / "candidate-main-dispatched.txt").exists()
    if mode == "silent":
        assert clock.now >= 5
    if mode in ("unavailable", "partial"):
        assert clock.now <= 2  # Stopped at the notice, not at the bound.
    if mode == "partial":
        assert any("Supply window baseline" in ref and "pinned=False" in ref for ref in refs)


def test_without_the_window_each_side_is_dispatched_once_as_before(tmp_path, monkeypatch):
    config = _config(tmp_path, window=False)
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    monkeypatch.setattr(application, "_kubernetes_transition", lambda *args: _Transition())
    monkeypatch.setattr(application, "_finalize_shared_session", lambda *args: None)
    calls = []

    def fake_dispatch(store, pack, plan, cfg, *, only_side):
        calls.append(only_side.value)
        return [SimpleNamespace(check_id=check, side=only_side, data_origin=DataOrigin.MEASURED,
                                execution=SimpleNamespace(status=ExecStatus.COMPLETED, abort_reason=None,
                                                          attempt_id=cfg.attempt_id, cleanup_errors=()))
                for check in ("PLT-01", "SUP-05")]

    monkeypatch.setattr(application, "run_plan_locked", fake_dispatch)
    plan = SimpleNamespace(items=[SimpleNamespace(check_id=cid, selected=True) for cid in ("PLT-01", "SUP-05")])
    application._run_update_sides(
        Store(tmp_path / "store"), PACK, plan, [SimpleNamespace(), SimpleNamespace()], config, run_dir,
        ("external", {side: for_side(config, side) for side in SIDES}, {}), [], False, {}, {}, None)
    assert calls == list(SIDES)
    assert sorted(path.name for path in run_dir.glob("*.txt")) == [
        "attempt.txt", "baseline-dispatched.txt", "candidate-dispatched.txt"]


# --- Dispatch and run binding -------------------------------------------------------------

def _window_pair(external, check_id="SUP-05"):  # noqa: F811
    from tests.test_sup15_owned_record_admission import _prepare_roles
    from tools.mvp_versions import versions

    cfg = {"adapter": {"name": "vllm"}, "executors": {"supply_boot": "kubernetes"},
           "update": {"mode": "external", REVIEWED_NORMAL_OPTION: True, "allowed_checks": [check_id],
                      "kubernetes_candidate_binding": "prebound",
                      "supply_window": {"mode": "after_main", "checks": [check_id]}},
           "sides": {}}
    envs, pins = [], {}
    for index, (side, version) in enumerate(versions().items()):
        root = external / side
        root.mkdir()
        env = environment(id=f"ENV-SUPPLY-WINDOW-{side.upper()}",
                          engine={"name": version["engine"], "version": version["version"], "image_digest": version["image"]},
                          runtime={"gpu_count": 1, "gpu_model": "EXAMPLE GPU", "driver": "EXAMPLE driver"})
        envs.append(env)
        settings, _, _, _ = _prepare_roles(root, env, late_owner_change=False, first_owner=1 + 2 * index)
        producer = root / "exact-producer.pyz"
        producer.write_bytes(b"# EXAMPLE identity only\n")
        main = root / "main-target.json"
        main.write_text('{"EXAMPLE": "main workload target"}')
        cfg["sides"][side] = {"supply_boot": {"target": str(main)}, "check_config": {check_id: settings},
                              "run_binding": {check_id: {"record_producer": str(producer)}}}
        pins[side] = {**{role: sha256_hex(Path(settings[role]["prepared"]).read_bytes()) for role in ROLES},
                      **{role + "_target": sha256_hex(Path(settings[role]["target"]).read_bytes()) for role in ROLES},
                      "record_producer": sha256_hex(producer.read_bytes())}
    # SUP-12 and LIF-01 are the window checks with enterprise policy parameters (VE-NURI values, EXAMPLE policy).
    values = {"SUP-12": {"SUP-12": {"supply_allowed_readers": ["safetensors"]}},
              "LIF-01": {"LIF-01": {"supply_stage_budget_ms": {"resolve": 60000, "fetch": 600000, "verify": 120000,
                                                               "load": 600000},
                                    "supply_stage_budget_bytes": {"resolve": 1048576, "fetch": 17179869184,
                                                                  "verify": 17179869184, "load": 17179869184},
                                    "supply_total_budget_ms": 1800000}}}.get(check_id, {})
    return envs, policy(PACK.ref(), scope={"include": [check_id]}, values=values), cfg, pins


@pytest.mark.parametrize("check_id", ["LIF-01", "SUP-05", "SUP-07", "SUP-09", "SUP-10", "SUP-11", "SUP-12"])
def test_run_binding_reads_only_the_announced_role_bytes(external, check_id):  # noqa: F811
    envs, _, cfg, pins = _window_pair(external, check_id)
    check = PACK.checks[check_id]
    assert run_binding.is_supply_window_binding(check)
    settings = cfg["sides"]["baseline"]["check_config"][check_id]
    run_cfg = cfg["sides"]["baseline"]["run_binding"][check_id]
    document, values = run_binding.compute(check, settings, envs[0], side="baseline", attempt_id="ATTEMPT-EXAMPLE",
                                           issued_at=utcnow(), run_cfg=run_cfg,
                                           expected_supply_record_digests=pins["baseline"])
    for role in ROLES:
        assert values[f"supply_{role}_target_sha256"] == sha256_hex(
            canonical_json(json.loads(Path(settings[role]["target"]).read_bytes())))
    assert values["supply_record_source_sha256"] == pins["baseline"]["record_producer"]
    assert document["files"]["supply_challenge_prepared_sha256"] == values["supply_challenge_prepared_sha256"]
    with pytest.raises(run_binding.RunBindingUnavailable, match="^RUN_BINDING_SUPPLY_RECORD_FILE_SCOPE_INVALID$"):
        run_binding.compute(check, settings, envs[0], side="baseline", attempt_id="A", issued_at=utcnow(),
                            run_cfg=run_cfg, expected_supply_record_digests={
                                key: pins["baseline"][key] for key in ("normal", "challenge", "record_producer")})
    target = Path(settings["challenge"]["target"])
    target.write_bytes(target.read_bytes() + b"\n")
    with pytest.raises(run_binding.RunBindingUnavailable, match="^RUN_BINDING_SUPPLY_CHALLENGE_TARGET_CHANGED$"):
        run_binding.compute(check, settings, envs[0], side="baseline", attempt_id="A", issued_at=utcnow(),
                            run_cfg=run_cfg, expected_supply_record_digests=pins["baseline"])


@pytest.mark.parametrize("check_id", ["LIF-01", "SUP-05", "SUP-07", "SUP-09", "SUP-10", "SUP-11", "SUP-12"])
@pytest.mark.parametrize("pinned", ["absent", "announced", "other-bytes"])
def test_window_check_dispatches_only_with_pins_and_without_the_main_target(external, tmp_path, monkeypatch,
                                                                           pinned, check_id):  # noqa: F811
    envs, pol, cfg, pins = _window_pair(external, check_id)
    store = Store(tmp_path / "store")
    put_pack(store, PACK.path)
    store.put_many([*envs, pol])
    plan = bind_recipe(select(PACK, envs, pol, mode="update"), cfg, envs)
    store.put(plan)
    monkeypatch.setattr(subprocess, "Popen", lambda *a, **k: pytest.fail("no runtime request in this fixture"))
    seen = []

    def role_reader(executor, target, env, prepared):
        seen.append(target["run_id"])
        raise ValueError("EXAMPLE detached reader")

    monkeypatch.setattr(KubernetesSupplyBootExecutor, "_role_reader", role_reader)
    run_cfg = application.run_config(cfg)
    if pinned != "absent":
        digests = dict(pins["baseline"])
        if pinned == "other-bytes":
            digests["normal"] = "0" * 64
        run_cfg.side_configs["baseline"].supply_window_digests[check_id] = digests
    evd, = run_locked_update_trial(store, PACK, plan, run_cfg, only_side=Side.baseline)
    if pinned == "absent":
        assert evd.execution.status == ExecStatus.NOT_RUN
        assert evd.execution.abort_reason == "SUPPLY_WINDOW_INPUTS_UNPINNED" and seen == []
    elif pinned == "other-bytes":
        assert evd.execution.status == ExecStatus.NOT_RUN
        assert evd.execution.abort_reason == "RUN_BINDING_SUPPLY_NORMAL_PREPARED_CHANGED" and seen == []
    else:
        # Both role sessions were reached with the paired configuration (no main `target`), and the
        # origin stays what the executor yields for an unauthenticated producer.
        assert seen == ["guard-normal", "guard-challenge"]
        assert evd.execution.status == ExecStatus.ABORTED
        assert evd.data_origin in {DataOrigin.DECLARED, DataOrigin.EXAMPLE}
        assert evd.observations["supply_boot_record_authenticated"].value is False
        files = evd.execution.run_binding["files"]
        assert files["record_producer_sha256"] == pins["baseline"]["record_producer"]
        normal = cfg["sides"]["baseline"]["check_config"][check_id]["normal"]
        assert files["supply_normal_prepared_sha256"] == sha256_hex(
            canonical_json(json.loads(Path(normal["prepared"]).read_bytes())))
        if check_id in {"LIF-01", "SUP-07", "SUP-09", "SUP-10", "SUP-11", "SUP-12"}:
            # No record could be read, so no change is claimed and the challenge is not marked attempted.
            assert evd.observations["supply_boot_change_applied"].value in (False, None)
            assert not any(step.attempted for step in evd.challenges)


def test_window_prepared_pins_are_accepted_only_for_window_and_recipe_pinned_checks():
    pins = {"normal": "a" * 64, "challenge": "b" * 64}
    executor = KubernetesSupplyBootExecutor({}, expected_prepared_sha256_by_role=pins)
    with pytest.raises(ValueError, match="^SUPPLY_BOOT_PREPARED_PINS_INVALID$"):
        executor.validate_policy(PACK.checks["LIF-02"], {})
    # The window checks pass the pin scope and reach their own policy check (empty values are refused there).
    for check_id in ("LIF-01", "SUP-07", "SUP-09", "SUP-10", "SUP-11", "SUP-12"):
        with pytest.raises(ValueError, match="^SUPPLY_BOOT_POLICY_INVALID$"):
            executor.validate_policy(PACK.checks[check_id], {})
