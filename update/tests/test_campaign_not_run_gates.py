"""No NOT_RUN in the one-boot campaign except a recorded pending user decision (2026-12-04 goal).

User goal (2026-12-04): no check of the single-L4 campaign may end NOT_RUN. A NOT_RUN row
is written only by the pre-dispatch gates of `guard.core.run._run_one` (scope and executor
resolution, check config, supply window pins, reviewed record recipe, REQ-13 route target,
the stock lab-target / producer-registration gate, the per-run technical binding, the staged
target pin and the reviewed-normal dispatch gates `eligible` / `required_input_gap`). This
test drives exactly those gates, offline, on the campaign the front step assembles:

- 43 single-L4 checks, vLLM 0.30.0 (baseline) and 0.31.0 (candidate) environments with
  their pinned images, stock `lab: false` targets carrying the declared sensor overlay the
  front step attaches (lifecycle + engine-callback parts, lifecycle middleware alone);
- the front step's own assembly (`campaign_update.campaign_configuration`): each version's
  real lifecycle and callback preparations, the callback case manifests, the LIF-07
  scenarios, the OBS-11 record session, REQ-13 route target and role settings;
- the confirmed enterprise policy the front step runs (`campaign_update.campaign_policy`);
- the product's own update preparation (`application._prepare_update_inputs`), the
  recipe-bound PLAN and `run_plan_locked` with the per-side target pins the transition sets.

Only the executors' `run` is replaced (no engine I/O); sockets and subprocesses are blocked.
Every gate before `run` therefore runs as in the campaign, and every NOT_RUN it writes shows
up here with its exact cause. The targets carry the read-only additions the front step pins from
the cluster that a gate reads (PLT-07 Cilium agent pin), declared in the same shape. PLT-08 is
dispatched as a projection of the PLT-01 run artifact; with PLT-01's run replaced it stops at
that artifact read, which is accepted only as `RUN_STAND_IN_NOT_RUN` describes.

The supply window is switched on in the campaign TOML as the front step does (role files
named, role producer present). Its checks (front step `SUPPLY_WINDOW_CHECKS`) are dispatched
by the coordinator inside the per-version window after the front step announces their role
files; their window pins only exist then, so they are not dispatched here (main pass only).

A NOT_RUN that is not listed in `EXPECTED_NOT_RUN` fails with its check, side and cause. The
list only holds checks whose stop waits on a recorded user decision; a newly found NOT_RUN
path is not added to it, it is fixed or reported.
"""
from __future__ import annotations

import ast
from copy import deepcopy
from datetime import timedelta
import json
from pathlib import Path
import secrets
import socket
import subprocess
import tomllib

import pytest

from tests.test_mvp_metadata_wiring import sources  # noqa: F401 - shared paired fixture (0.30.0 -> 0.31.0)
from guard import application
from guard.collectors import engine_callbacks, lifecycle
from guard.configuration import (KUBERNETES_BOUND_CHECK_OPTIONS, SUPPLY_WINDOW_SUPPORTED_CHECKS, reviewed_check_settings,
                                 reviewed_normal_executors)
from guard.core import run
from guard.core.execution_recipe import bind_recipe
from guard.core.select import select
from guard.executors import execution_scope, passive_api_hop, registry
from guard.executors.base import EvidenceDraft
from guard.executors.kubernetes_lab_targets import (LAB_TARGET_CAUSES, LAB_TARGET_CHECKS, LOCAL_USAGE_CHECKS,
                                                    REGISTERED_PRODUCER_CHECKS, SENSOR_OVERLAY_CHECKS,
                                                    STOCK_OVERLAY_PARTS)
from guard.executors.kubernetes_passive_egress_policy import CILIUM_AGENT_IMAGE, CILIUM_AGENT_IMAGE_ID
from guard.executors.sensor_overlay_target import statically_declared, stock_container_record
from guard.models import DataOrigin, Environment, ExecStatus, Mode, Side, canonical_json, sha256_hex, utcnow
from guard.store import Store
from guard.store.packs import put_pack
from tools import campaign_config as campaign

REPOSITORY = Path(__file__).resolve().parents[2]
FRONT_STEP = REPOSITORY / ".github/scripts/gpu63"
SRC = Path(__file__).resolve().parents[1] / "src/guard"
SIDES = ("baseline", "candidate")
VERSIONS = {"baseline": "0.30.0", "candidate": "0.31.0"}

# check -> exact NOT_RUN cause on both sides. Only checks whose stop waits on a recorded user decision.
# Empty since 2026-12-11 (user goal "NOT_RUN 0"): OBS-05 (usage report), the last entry, runs OBS-04's local
# observation entry on the stock target because VE-NURI declares usage_allowed=false. Its allowed branch
# (usage sink Pod, engine env) keeps the lab gate (`LAB_CAUSE_USAGE_SINK_AND_ENGINE_ENV`) outside that entry.
EXPECTED_NOT_RUN = {}
# check -> NOT_RUN cause raised inside the check's own dispatch (not a pre-dispatch gate) because the
# census replaced another check's run. PLT-08 has no executor `run`: run.py dispatches it as the
# passive projection of the same attempt's PLT-01 run artifact (`probe_log.jsonl`, written by the real
# container_config run the census replaces). The projection verifies the source scope, policy, target
# pin and target binding first and then reads that artifact; the stand-in PLT-01 evidence carries none.
# Accepted only when the census recorded that read for the side (see `_campaign_dispatch`).
RUN_STAND_IN_NOT_RUN = {"PLT-08": "PASSIVE_API_HOP_ARTIFACT_UNVERIFIED"}
# Stock launch argv of the minimal Deployment the overlay is attached to (the overlay args follow it).
ARGV = ["serve", "/models"]


@pytest.fixture
def front(monkeypatch):
    monkeypatch.syspath_prepend(str(FRONT_STEP))
    import campaign_update
    return campaign_update


def _blocked(*_args, **_kwargs):
    raise OSError("CAMPAIGN_NOT_RUN_GATES_IO_BLOCKED")


def _overlay_target(front, original, folder):
    """The stock target plus the overlay declaration the front step records (stock_capture)."""
    hosts = {name: str(folder / "hosts" / name) for name in
             ("sensor-chain", "lifecycle-assets", "lifecycle-data", "profiler-traces", "engine-callbacks",
              "record-transport")}
    container = {"name": "engine", "args": list(ARGV), "env": [], "volumeMounts": []}
    deployment = {"spec": {"template": {"spec": {"containers": [container], "volumes": []}}}}
    metadata = {"launch": {"argv": list(ARGV)}}
    stock_pod = {"spec": deepcopy(deployment["spec"]["template"]["spec"])}
    front.attach_sensors(deployment, metadata, hosts, {"lifecycle": "0" * 64, "engine_callbacks": "1" * 64},
                         middleware=True)
    target = deepcopy(original)
    target["lab"] = False
    target["guard_sensor_overlay"] = deepcopy(metadata["sensor_overlay"]["declaration"])
    target["guard_sensor_mounts"] = {"schema": execution_scope.SENSOR_MOUNTS_SCHEMA,
                                     "mounts": deepcopy(metadata["sensor_overlay"]["mounts"]),
                                     "volumes": deepcopy(metadata["sensor_overlay"]["volumes"])}
    target["guard_stock_container"] = stock_container_record(stock_pod, "engine")
    # PLT-07: the front step (`campaign_update.cilium_agent_pin`) reads the Cilium agent Pod on the
    # engine's node and pins it into the target before publishing it. The census cannot read a cluster;
    # it declares a pin of the same shape (`_agent_readback`), as it declares the stock target itself.
    target["cilium_agent"] = {
        "namespace_uid": "11111111-1111-1111-1111-111111111111",
        "daemonset_uid": "22222222-2222-2222-2222-222222222222", "pod": "cilium-census-agent",
        "pod_uid": "33333333-3333-3333-3333-333333333333", "container_id": "containerd://" + "3" * 64,
        "image": CILIUM_AGENT_IMAGE, "image_id": CILIUM_AGENT_IMAGE_ID, "node": target["kubernetes"]["engine"]["node"],
        "restart_count": 0, "started_at": "2026-11-01T00:00:00Z"}
    return target


def _front_step_state(front, folder, env, target, cases):
    """One version's lifecycle and callback preparations and case manifests (front step `prepare_side`)."""
    folder.mkdir(parents=True)
    assets = folder / "lifecycle-prepared"
    lifecycle.prepare_assets(assets, REPOSITORY, profile=front.campaign_profile(env.engine.version))
    callbacks = folder / "engine-callbacks"
    callback = engine_callbacks.prepare_assets(callbacks)
    front.callback_manifests(callback, env, target, cases, folder / "callback-manifests")
    return {"lifecycle_prepared": assets / "manifest.json", "callback_prepared": callbacks / "manifest.json",
            "callback_manifests": folder / "callback-manifests"}


def _campaign_dispatch(tmp_path, monkeypatch, front, sources):  # noqa: F811
    """{(check, side): Evidence} of every main-dispatch check, plus the window checks left to the window."""
    pack, paths, _ = sources
    envs = [Environment.model_validate_json(paths[side]["environment"].read_bytes()) for side in SIDES]
    assert [env.engine.version for env in envs] == [VERSIONS[side] for side in SIDES]
    checks = campaign.single_gpu_checks(pack)
    policy = front.campaign_policy(pack, checks, utcnow() + timedelta(hours=6))
    assert campaign.selected_checks(pack, envs, policy) == checks

    targets, target_paths = {}, {}
    published = tmp_path / "published"
    published.mkdir()
    for side in SIDES:
        targets[side] = _overlay_target(front, json.loads(paths[side]["target"].read_bytes()), tmp_path / side)
        target_paths[side] = published / f"{side}-target.json"
    # The candidate target is published only after the baseline dispatch (`after_baseline`): the
    # transition refuses a candidate target that already exists (KUBERNETES_CANDIDATE_BINDING_MUST_BE_FRESH).
    target_paths["baseline"].write_bytes(canonical_json(targets["baseline"]))
    cases = front.callback_cases(tmp_path / "callback-cases")
    states = {side: _front_step_state(front, tmp_path / "front" / side, env, targets[side], cases)
              for side, env in zip(SIDES, envs, strict=True)}
    # Supply window (front step `run`): the window is switched on in the campaign TOML from the start;
    # each side's role files are only named (published inside the window) and the role producer
    # exists before guard starts. Its bytes are not read by any gate driven here.
    window = [cid for cid in front.SUPPLY_WINDOW_CHECKS if cid in checks]
    assert window
    producers = {}
    for side in SIDES:
        producer = tmp_path / "supply-window-producer" / side / "producer.pyz"
        producer.parent.mkdir(parents=True)
        producer.write_bytes(b"census producer placeholder\n")
        producers[side] = producer
    # OBS-11: one collection session per version (front step, before the campaign config).
    sides = front.supply_window.merge_sides(
        {side: {"run_binding": {"OBS-11": {"record_session": secrets.token_hex(16)}}} for side in SIDES},
        front.supply_window.side_declarations(published, producers, window,
                                              extras=front.supply_window.before_extras(states, window)))
    store_root = tmp_path / "guard-store"
    config, _ = front.campaign_configuration(
        pack, envs, checks, target_paths, states, store_root, tmp_path / "scenarios", sides=sides,
        roles=front.role_settings(policy.values), functional_roles=front.functional_role_settings(policy.values),
        supply_window={"checks": window, "wait_seconds": front.supply_window.guard_wait_seconds(window)})
    config = tomllib.loads(campaign.write(config, tmp_path / "campaign.toml"))
    assert config["update"]["allowed_checks"] == checks
    main = frozenset(checks) - set(window)

    # REQ-01·03·06 principal tokens exist only in the guard process (front step).
    for name in front.ROLE_KEY_ENV.values():
        monkeypatch.setenv(name, secrets.token_urlsafe(24))
    monkeypatch.setattr(socket, "socket", _blocked)
    monkeypatch.setattr(subprocess, "Popen", _blocked)
    monkeypatch.setattr(subprocess, "run", _blocked)
    build_executor = registry.build_executor

    def no_io(*args, **kwargs):
        executor = build_executor(*args, **kwargs)

        def run_without_engine(check, env, values, adapter, workdir, **options):
            return EvidenceDraft(status=ExecStatus.COMPLETED, data_origin=DataOrigin.EXAMPLE,
                                 normal_control={"attempted": True, "succeeded": True})
        try:
            object.__setattr__(executor, "run", run_without_engine)
        except (AttributeError, TypeError):
            pass  # Its real run stays; blocked I/O turns it into its own ABORTED, never a NOT_RUN.
        return executor

    monkeypatch.setattr(registry, "build_executor", no_io)
    # PLT-08 (`RUN_STAND_IN_NOT_RUN`): record each side whose passive projection reached the read of the
    # PLT-01 run artifact, i.e. verified the source scope, policy, target pin and target binding before it.
    read_summary = passive_api_hop._read_summary
    artifact_reads = {}

    def recorded_read(store, source):
        artifact_reads[source.side.value] = source.ref()
        return read_summary(store, source)

    monkeypatch.setattr(passive_api_hop, "_read_summary", recorded_read)

    # `guard update` (application.execute_update) up to the side dispatch.
    requested = deepcopy(config)
    try:
        (mode, side_cfgs, _), allowed_checks = application._prepare_update_inputs(pack, envs, requested)
    except ValueError as exc:
        pytest.fail(f"campaign update preparation stopped before any check: {exc}")
    assert mode == "external"
    store = Store(store_root)
    put_pack(store, pack.path)
    store.put_many([*envs, policy])
    plan = select(pack, envs, policy, mode=Mode.update)
    try:
        passive_api_hop.validate_scope(pack, side_cfgs.values(), allowed_checks, plan=plan,
                                       explicitly_requested=passive_api_hop.requested(requested))
    except ValueError as exc:
        pytest.fail(f"campaign update scope stopped before any check: {exc}")
    plan = bind_recipe(plan, requested, envs)
    store.put(plan)
    rc = application.run_config(requested, side_settings=side_cfgs)
    rows = {}
    for side in (Side.baseline, Side.candidate):
        if side == Side.candidate:
            target_paths["candidate"].write_bytes(canonical_json(targets["candidate"]))
        side_cfg = rc.side_configs[side.value]
        # The lifecycle transition pins the side's owned workload target for every staged executor.
        pin = sha256_hex(canonical_json(targets[side.value]))
        side_cfg.kubernetes_target_pins = dict.fromkeys(reviewed_normal_executors(side_cfg.raw), pin)
        try:
            evidence = run.run_plan_locked(store, pack, plan, rc, only_side=side, check_ids=main)
        except ValueError as exc:
            pytest.fail(f"{side.value} main dispatch stopped before any check: {exc}")
        rows.update({(e.check_id, e.side.value): e for e in evidence})
    assert set(rows) == {(cid, side) for cid in main for side in SIDES}
    return pack, checks, window, rows, artifact_reads


def test_campaign_has_no_not_run_beyond_pending_decisions(tmp_path, monkeypatch, front, sources):  # noqa: F811
    pack, checks, window, rows, artifact_reads = _campaign_dispatch(tmp_path, monkeypatch, front, sources)
    assert len(checks) == 43
    actual = {key: evd.execution.abort_reason for key, evd in rows.items()
              if evd.execution.status == ExecStatus.NOT_RUN}
    # A stand-in NOT_RUN counts as dispatched only when its projection read the stand-in PLT-01 evidence
    # of the same side (COMPLETED, no `probe_log.jsonl`): every gate before the read passed.
    for cid, cause in RUN_STAND_IN_NOT_RUN.items():
        for side in SIDES:
            if actual.get((cid, side)) != cause:
                continue
            source = rows[(passive_api_hop.SOURCE_CHECK, side)]
            assert source.execution.status == ExecStatus.COMPLETED
            assert not [item for item in source.artifacts if item.name == "probe_log.jsonl"]
            assert artifact_reads.get(side) == source.ref(), (cid, side, artifact_reads)
            del actual[(cid, side)]
    expected = {(cid, side): cause for cid, cause in EXPECTED_NOT_RUN.items() for side in SIDES}
    unexpected = {key: reason for key, reason in actual.items() if expected.get(key) != reason}
    resolved = {key: cause for key, cause in expected.items() if key not in actual}
    lines = [f"  {cid} [{side}] ({pack.checks[cid].executor}): {reason}"
             for (cid, side), reason in sorted(unexpected.items())]
    lines += [f"  {cid} [{side}] no longer NOT_RUN ({cause}): remove it from EXPECTED_NOT_RUN"
              for (cid, side), cause in sorted(resolved.items())]
    assert not lines, ("NOT_RUN outside a recorded pending user decision (check [side] (executor): cause):\n"
                       + "\n".join(lines))
    # The window checks are not dispatched in the main pass; each has an implemented window path.
    assert set(window) <= SUPPLY_WINDOW_SUPPORTED_CHECKS
    assert not set(window) & set(EXPECTED_NOT_RUN)


def test_expected_not_run_is_only_the_undecided_lab_gate():
    # 2026-12-11: no NOT_RUN waits on a decision. OBS-05 stays the one lab-only gate outside the overlay
    # declarations, but the campaign gives it the local observation entry that this gate does not read.
    assert EXPECTED_NOT_RUN == {}
    assert ("OBS-05", "boundary_egress") in LAB_TARGET_CHECKS - SENSOR_OVERLAY_CHECKS
    assert LAB_TARGET_CAUSES[("OBS-05", "boundary_egress")] == "LAB_CAUSE_USAGE_SINK_AND_ENGINE_ENV"
    assert ("OBS-05", "boundary_egress") in LOCAL_USAGE_CHECKS
    entry = reviewed_check_settings("OBS-05")
    assert entry == {KUBERNETES_BOUND_CHECK_OPTIONS["OBS-05"]: True}


def test_overlay_targets_declare_every_stock_overlay_part_the_campaign_reads(tmp_path, front, sources):  # noqa: F811
    # The harness target is not itself a NOT_RUN cause: the lifecycle readers, LIF-07, LIF-14 and REQ-06
    # pass the static declaration. The producer-registered full paths are not the campaign's entries
    # (REQ-08·09·10·19·20 run their normal-only entries, which this gate does not read).
    _, paths, _ = sources
    target = _overlay_target(front, json.loads(paths["baseline"]["target"].read_bytes()), tmp_path)
    for key, parts in STOCK_OVERLAY_PARTS.items():
        if key not in REGISTERED_PRODUCER_CHECKS:
            assert statically_declared(target, parts), key


def _not_run_sites(path):
    tree = ast.parse(path.read_text(encoding="utf-8"))
    sites = []
    for function in ast.walk(tree):
        if not isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for node in ast.walk(function):
            if (isinstance(node, ast.Attribute) and node.attr == "NOT_RUN"
                    and isinstance(node.value, ast.Name) and node.value.id == "ExecStatus"):
                sites.append((function.name, node.lineno))
    return sites


def test_not_run_is_written_only_by_the_run_gates_this_census_drives():
    # Every NOT_RUN status in core/run.py comes from `_run_one` (its nested `stopped`), which the
    # dispatch above runs. No executor or adapter returns NOT_RUN from `run`, which the census replaces.
    outside = sorted({name for name, _ in _not_run_sites(SRC / "core/run.py")} - {"_run_one", "stopped"})
    assert not outside, outside
    producers = sorted(str(path.relative_to(SRC)) for folder in ("executors", "adapters")
                       for path in (SRC / folder).rglob("*.py") if _not_run_sites(path))
    assert not producers, producers
