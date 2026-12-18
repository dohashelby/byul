"""No NOT_RUN in the one-boot SGLang campaign (2026-12-13 user goal: the vLLM measures applied to SGLang).

The same census as `test_campaign_not_run_gates.py` (vLLM 0.30.0 → 0.31.0), on the SGLang pair the front
step runs with `--pair 0.5.22,0.5.23 --engine sglang`:

- 43 single-L4 checks, SGLang 0.5.22 (baseline) and 0.5.23 (candidate) environments with the pinned images
  of `adapters/assets/sglang_release_profiles.json`, stock `lab: false` targets carrying only the release
  rows' lifecycle and engine-callback overlays (2026-12-18: the sensor chain's lifecycle and `engine_callbacks`
  parts, environment and mounts, no argument; no profiler part), declared by the front step's own `attach_sensors`
  on its own render;
- the front step's own assembly (`campaign_update.campaign_configuration`) with the stock-only states (the
  overlay's `/2` lifecycle prepared for LIF-10, LIF-12 and REQ-12 only; the release-row callback session and its
  case manifests for REQ-17 and REQ-18 only), the OBS-11 record session and REQ-13 route target and roles;
  the supply window on for exactly the checks the release rows name (`stock_campaign.supply_window`,
  2026-12-15 user decision; `campaign_update.campaign_window_checks`), role files named and the role producer
  present as the front step does; those checks are dispatched inside the per-version window after the front
  step announces their role files, so they are not dispatched here (main pass only, as on vLLM);
- the confirmed enterprise policy the front step runs (`campaign_update.campaign_policy`);
- the product's own update preparation, the recipe-bound PLAN and `run_plan_locked` with the per-side
  target pins the transition sets.

Only the executors' `run` is replaced (no engine I/O); sockets and subprocesses are blocked. Every gate
before `run` runs as in the campaign, and every NOT_RUN it writes shows up with its exact cause. A NOT_RUN
not listed in `EXPECTED_NOT_RUN` fails with its check, side and cause; the list is empty (user goal).
"""
from __future__ import annotations

from copy import deepcopy
from datetime import timedelta
from pathlib import Path
import json
import secrets
import socket
import subprocess
import tomllib

import pytest

from guard import application
from guard.adapters.engine_provider import get_provider
from guard.adapters.sglang_release_profiles import callback_overlay, lifecycle_overlay, release_profile
from guard.collectors import engine_callbacks, lifecycle
from guard.core import run
from guard.core.execution_recipe import bind_recipe
from guard.core.select import select
from guard.configuration import reviewed_normal_executors
from guard.executors import execution_scope, passive_api_hop, registry
from guard.executors.sensor_overlay_target import stock_container_record
from guard.executors.base import EvidenceDraft
from guard.executors.kubernetes_passive_egress_policy import CILIUM_AGENT_IMAGE, CILIUM_AGENT_IMAGE_ID
from guard.models import DataOrigin, Environment, ExecStatus, Mode, Side, canonical_json, load_pack, sha256_hex, utcnow
from guard.store import Store
from guard.store.packs import put_pack
from tests.test_campaign_not_run_gates import REPOSITORY, RUN_STAND_IN_NOT_RUN, _blocked, front  # noqa: F401 - shared fixture
from tests.test_model_preparation_integration import full_inputs
from tools import campaign_config as campaign

SIDES = ("baseline", "candidate")
VERSIONS = {"baseline": "0.5.22", "candidate": "0.5.23"}
# check -> exact NOT_RUN cause on both sides. Empty: the 2026-12-13 goal is zero NOT_RUN on SGLang too.
EXPECTED_NOT_RUN = {}


def _write(path, obj):
    path.write_bytes(canonical_json(obj))
    return path


@pytest.fixture
def sglang_sources(tmp_path):
    """The SGLang pair as the front step declares it: ENV per release row, stock target without an overlay."""
    pack = load_pack(campaign.ROOT / "packs/PACK-BASELINE")
    seed_env, original_target = full_inputs()
    sides = {}
    for side, version in VERSIONS.items():
        row = release_profile(version)
        image = row["images"][0]
        env = seed_env.model_copy(update={
            "id": f"ENV-EXAMPLE-SGLANG-{side.upper()}", "data_origin": DataOrigin.DECLARED,
            "engine": seed_env.engine.model_copy(update={"name": "sglang", "version": version, "image_digest": image}),
            "runtime": seed_env.runtime.model_copy(update={"gpu_count": 1, "gpu_model": "Fixture GPU",
                                                           "driver": "Fixture driver", "tp_size": 1}),
            "model": seed_env.model.model_copy(update={"inventory_sha256": "a" * 64}),
        }).seal()
        target = deepcopy(original_target)
        target["environment_ref"] = env.ref().model_dump(mode="json")
        target["model_mapping"].update(environment_ref=target["environment_ref"],
                                       inventory_sha256=env.model.inventory_sha256)
        target["engine"].update(image_digest=image, command=list(row["launch"]["command"]))
        target["kubernetes"]["engine"].update(image=image, image_id=image)
        target.update(lab=False, observed_version=version, engine_kind="sglang")
        for key in ("guard_sensor_overlay", "guard_sensor_mounts", "guard_stock_container", "guard_overlay_code"):
            target.pop(key, None)
        sides[side] = {"environment": _write(tmp_path / f"{side}-env.json", env.to_dict()),
                       "target": _write(tmp_path / f"{side}-target.json", target)}
    return pack, sides, None


def _stock_target(original):
    """The stock SGLang target plus the read-only additions the front step pins (PLT-07 Cilium agent)."""
    target = deepcopy(original)
    target["lab"] = False
    target["cilium_agent"] = {
        "namespace_uid": "11111111-1111-1111-1111-111111111111",
        "daemonset_uid": "22222222-2222-2222-2222-222222222222", "pod": "cilium-census-agent",
        "pod_uid": "33333333-3333-3333-3333-333333333333", "container_id": "containerd://" + "3" * 64,
        "image": CILIUM_AGENT_IMAGE, "image_id": CILIUM_AGENT_IMAGE_ID, "node": target["kubernetes"]["engine"]["node"],
        "restart_count": 0, "started_at": "2026-11-01T00:00:00Z"}
    return target


def _campaign_dispatch(tmp_path, monkeypatch, front, sglang_sources):  # noqa: F811
    pack, paths, _ = sglang_sources
    envs = [Environment.model_validate_json(paths[side]["environment"].read_bytes()) for side in SIDES]
    assert [(env.engine.name, env.engine.version) for env in envs] == [("sglang", VERSIONS[side]) for side in SIDES]
    checks = campaign.single_gpu_checks(pack)
    # The front step builds the SGLang pair policy for its engine (`--engine sglang`): the engine-scoped OBS-09
    # values (2026-12-18 "SGLang 새 정책") apply.
    policy = front.campaign_policy(pack, checks, utcnow() + timedelta(hours=6), engine="sglang")
    assert policy.values["OBS-09"]["collector_profile"] == "guard-sglang-request-log-v1"
    assert campaign.selected_checks(pack, envs, policy) == checks

    targets, target_paths = {}, {}
    published = tmp_path / "published"
    published.mkdir()
    # The launch each target records is the front step's own SGLang render of that release row
    # (`stock.render_side`: stock launch, approved guard chat template, request logging, response store).
    import stock_capture as stock
    releases = stock.pair_releases(tuple(VERSIONS[side] for side in SIDES), "sglang")
    # The render only builds the manifests (no file is written); its host paths follow the lab path form, which
    # the CI temporary directory (`/home/runner/work/_temp/...`) does not, so the paths are fixed node paths.
    host = Path("/srv/byul-census")
    for side in SIDES:
        metadata, deployment, _, _ = stock.render_side(host / "render", f"census-sglang-{side}", releases[side],
                                                       host / "model", approved_template=True, request_logging=True,
                                                       responses_store=True)
        stock_pod = {"spec": deepcopy(deployment["spec"]["template"]["spec"])}
        # The release rows' lifecycle and callback overlays (2026-12-18), attached exactly as `attach_stock_lifecycle` does.
        hosts = {name: str(host / side / name) for name in
                 ("sensor-chain", "lifecycle-assets", "lifecycle-data", "profiler-traces", "engine-callbacks")}
        front.attach_sensors(deployment, metadata, hosts, {"lifecycle": "0" * 64, "engine_callbacks": "1" * 64},
                             middleware=False)
        assert metadata["sensor_overlay"]["args"] == [] and deployment["spec"]["template"]["spec"]["containers"][0][
            "args"] == metadata["launch"]["argv"]
        original = json.loads(paths[side]["target"].read_bytes())
        original["engine"]["command"] = list(metadata["launch"]["command"])
        original["comparison_config"] = {**original.get("comparison_config", {}),
                                         "launch": stock.comparison_launch(metadata)}
        original["guard_sensor_overlay"] = deepcopy(metadata["sensor_overlay"]["declaration"])
        original["guard_sensor_mounts"] = {"schema": execution_scope.SENSOR_MOUNTS_SCHEMA,
                                           "mounts": deepcopy(metadata["sensor_overlay"]["mounts"]),
                                           "volumes": deepcopy(metadata["sensor_overlay"]["volumes"])}
        original["guard_stock_container"] = stock_container_record(stock_pod, "engine")
        targets[side] = _stock_target(original)
        target_paths[side] = published / f"{side}-target.json"
    # The candidate target is published only after the baseline dispatch (`after_baseline`).
    target_paths["baseline"].write_bytes(canonical_json(targets["baseline"]))
    # Stock-only states (front step `prepare_stock_side`): the overlay's /2 lifecycle prepared of each release for
    # the checks the rows name (LIF-10, LIF-12, REQ-12), and the release-row callback session with its case manifests
    # for the callback overlay's checks (REQ-17, REQ-18), bound to that version's ENV and target.
    cases = front.callback_cases(tmp_path / "callback-cases")
    states = {}
    for side, env in zip(SIDES, envs, strict=True):
        declared, callback = lifecycle_overlay(VERSIONS[side]), callback_overlay(VERSIONS[side])
        folder = tmp_path / "front" / side
        assets = folder / "lifecycle-prepared"
        assets.parent.mkdir(parents=True)
        lifecycle.prepare_assets(assets, REPOSITORY, profile=declared["profile"], release=VERSIONS[side])
        callbacks = folder / "engine-callbacks"
        session = engine_callbacks.prepare_assets(callbacks, profile=callback["profile"], release=VERSIONS[side])
        front.callback_manifests(session, env, targets[side], cases, folder / "callback-manifests",
                                 checks=callback["checks"])
        states[side] = {"lifecycle_prepared": assets / "manifest.json", "lifecycle_checks": list(declared["checks"]),
                        "callback_prepared": callbacks / "manifest.json", "callback_manifests": folder / "callback-manifests",
                        "callback_checks": list(callback["checks"])}
    # Supply window (2026-12-15): the release rows' checks, planned as the front step plans them; the role
    # producer exists before guard starts and the role files are only named (published inside the window).
    window = [cid for cid in front.campaign_window_checks(front.stock_release_pair(stock, releases), "sglang")
              if cid in checks]
    assert window
    producers = {}
    for side in SIDES:
        producer = tmp_path / "supply-window-producer" / side / "producer.pyz"
        producer.parent.mkdir(parents=True)
        producer.write_bytes(b"census producer placeholder\n")
        producers[side] = producer
    sides = front.supply_window.merge_sides(
        {side: {"run_binding": {"OBS-11": {"record_session": secrets.token_hex(16)}}} for side in SIDES},
        front.supply_window.side_declarations(published, producers, window,
                                              extras=front.supply_window.before_extras(states, window),
                                              engine="sglang"))
    store_root = tmp_path / "guard-store"
    config, _ = front.campaign_configuration(
        pack, envs, checks, target_paths, states, store_root, tmp_path / "scenarios", sides=sides,
        roles=front.role_settings(policy.values), functional_roles=front.functional_role_settings(policy.values),
        supply_window={"checks": window, "wait_seconds": front.supply_window.guard_wait_seconds(window)})
    config = tomllib.loads(campaign.write(config, tmp_path / "campaign.toml"))
    assert config["update"]["allowed_checks"] == checks
    assert config["update"]["supply_window"]["checks"] == sorted(window)
    main = frozenset(checks) - set(window)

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
    read_summary = passive_api_hop._read_summary
    artifact_reads = {}

    def recorded_read(store, source):
        artifact_reads[source.side.value] = source.ref()
        return read_summary(store, source)

    monkeypatch.setattr(passive_api_hop, "_read_summary", recorded_read)

    requested = deepcopy(config)
    try:
        (mode, side_cfgs, _), allowed_checks = application._prepare_update_inputs(pack, envs, requested)
    except ValueError as exc:
        pytest.fail(f"SGLang campaign update preparation stopped before any check: {exc}")
    assert mode == "external"
    store = Store(store_root)
    put_pack(store, pack.path)
    store.put_many([*envs, policy])
    plan = select(pack, envs, policy, mode=Mode.update)
    try:
        passive_api_hop.validate_scope(pack, side_cfgs.values(), allowed_checks, plan=plan,
                                       explicitly_requested=passive_api_hop.requested(requested))
    except ValueError as exc:
        pytest.fail(f"SGLang campaign update scope stopped before any check: {exc}")
    plan = bind_recipe(plan, requested, envs)
    store.put(plan)
    rc = application.run_config(requested, side_settings=side_cfgs)
    rows = {}
    for side in (Side.baseline, Side.candidate):
        if side == Side.candidate:
            target_paths["candidate"].write_bytes(canonical_json(targets["candidate"]))
        side_cfg = rc.side_configs[side.value]
        pin = sha256_hex(canonical_json(targets[side.value]))
        side_cfg.kubernetes_target_pins = dict.fromkeys(reviewed_normal_executors(side_cfg.raw), pin)
        try:
            evidence = run.run_plan_locked(store, pack, plan, rc, only_side=side, check_ids=main)
        except ValueError as exc:
            pytest.fail(f"{side.value} main dispatch stopped before any check: {exc}")
        rows.update({(e.check_id, e.side.value): e for e in evidence})
    assert set(rows) == {(cid, side) for cid in main for side in SIDES}
    return pack, checks, window, rows, artifact_reads, config


def test_sglang_campaign_admits_every_executor_of_the_43_checks(sglang_sources):  # noqa: F811
    pack, paths, _ = sglang_sources
    envs = [Environment.model_validate_json(paths[side]["environment"].read_bytes()) for side in SIDES]
    checks = campaign.single_gpu_checks(pack)
    selection = campaign.kubernetes_selection(pack, envs, checks)
    executors = sorted({pack.checks[cid].executor for cid in checks if pack.checks[cid].executor})
    assert [name for name in executors if selection.get(name) != "kubernetes"] == []


def test_sglang_campaign_has_no_not_run(tmp_path, monkeypatch, front, sglang_sources):  # noqa: F811
    pack, checks, window, rows, artifact_reads, _ = _campaign_dispatch(tmp_path, monkeypatch, front, sglang_sources)
    assert len(checks) == 43
    actual = {key: evd.execution.abort_reason for key, evd in rows.items()
              if evd.execution.status == ExecStatus.NOT_RUN}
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
    lines = [f"  {cid} [{side}] ({pack.checks[cid].executor}): {reason}"
             for (cid, side), reason in sorted(unexpected.items())]
    assert not lines, "SGLang NOT_RUN (check [side] (executor): cause):\n" + "\n".join(lines)
    # The window checks are not dispatched in the main pass; each has an implemented window path and is
    # not declared engine-record absent on either release (2026-12-15; since 2026-12-17 the rows declare no
    # supply_boot absence at all, every supply-boot check is in the window).
    from guard.configuration import SUPPLY_WINDOW_SUPPORTED_CHECKS
    assert set(window) <= SUPPLY_WINDOW_SUPPORTED_CHECKS and not set(window) & set(EXPECTED_NOT_RUN)
    provider = get_provider("sglang")
    for version in VERSIONS.values():
        assert provider.engine_record_absence(version, "supply_boot") is None
        for executor in ("initialization", "profiler_observation", "engine_sensor"):
            assert not set(window) & set(provider.engine_record_absence(version, executor)["checks"])
        # The request-lifecycle checks read the rows' lifecycle overlay (2026-12-18): nothing declared absent.
        assert provider.engine_record_absence(version, "request_termination") is None


def test_sglang_release_rows_declare_the_engine_record_absences_the_campaign_relies_on():
    provider = get_provider("sglang")
    for version in VERSIONS.values():
        for executor in ("initialization", "profiler_observation", "engine_sensor"):
            absence = provider.engine_record_absence(version, executor)
            assert absence is not None and absence["cause"].startswith("SGLANG_")
        assert provider.engine_record_absence(version, "request_termination") is None
        assert provider.lifecycle_overlay(version)["checks"] == ["LIF-10", "LIF-12", "REQ-12"]
        # REQ-17·18 read the callback overlay's engine records (2026-12-18); only REQ-19·20 stay declared absent.
        assert provider.callback_overlay(version) == {"profile": "sglang-engine-callback-metadata/1",
                                                      "checks": ["REQ-17", "REQ-18"]}
        assert provider.engine_record_absence(version, "engine_sensor")["checks"] == ["REQ-19", "REQ-20"]
        assert provider.engine_record_absence(version, "direct_route") is None
    vllm = get_provider("vllm")
    assert all(vllm.engine_record_absence(v, "request_termination") is None for v in ("0.30.0", "0.31.0"))
    assert all(vllm.callback_overlay(v) is None for v in ("0.30.0", "0.31.0"))
