"""One-button campaign front step on the owned L4 (2026-11-30 user decision A).

Per version one engine Pod carries every guard sensor through the sensor chain, and
one `guard update` (all selected checks, `after_baseline` candidate binding) runs
both versions. guard never deploys: this front step does, outside the product.

Parts that need no cluster:
- `attach_sensors`: mounts and environment (the lifecycle middleware arguments and, only on
  request, the LIF-14 profiler arguments) added to the stock engine Pod, returned as the `guard_sensor_overlay`
  declaration that LIF-01 accepts (only closed values; anything else still disqualifies it).
- `handoff`: after guard marks the baseline as dispatched, remove the baseline
  workload, start the candidate, verify it and only then publish the candidate
  inputs, inside guard's read-only transition wait.

`execute` (on the owned L4, run by the platform "실측 실행" workflow) does the rest:
preflight → per version: lifecycle and callback assets, sensor chain, render + attach
→ boot the baseline and observe it → declare the candidate ENV from the baseline host
and the candidate release → assemble the one campaign TOML → `guard update` in a
thread → `handoff` → report → namespace cleanup. Attached: the lifecycle sensor (its records
read by LIF-10, LIF-12 and REQ-12 on the stock target under the exact declared overlay,
2026-12-03 D1; lifecycle ASGI middleware only, 2026-12-04; no profiler arguments, D4) and the engine callback sensor (REQ-17 timing
group, REQ-18 slot cases; REQ-19/20 need an owned lab target).
The owned startup trace (SUP-05·09·11) goes into each version's cache before its boot.
Request logging (OBS-09, 2026-12-04 user decision, campaign only): both versions launch with the same
`--enable-log-requests --max-log-len 512` and native INFO log environment as part of the stock launch.
This is a test-only exception to the enterprise policy against request bodies in logs; the trial
requests carry only synthetic text and synthetic secrets, and the policy values stay unchanged.
Native-input (REQ-08) inputs are not generated yet; it stops with its own reason.
REQ-06 (2026-12-09 user decision A): both versions launch with `VLLM_ENABLE_RESPONSES_API_STORE=1` (the only
added environment row), and the product sends the direct-origin stored-response requests from the engine test
probe, the Pod the owned `ordinary-engine-ingress` policy already admits (the external probe stays refused).
The decided per-version producer-sensor boot and LIF-14 profiler variant boot are not wired: a product run
binds one engine target per version and executor (see `update/DECISIONS.md` 2026-12-09 open question).
Supply window (2026-12-04 user decision "공급 대조 추가 기동 허용", SUP-05 first): after guard's main
dispatch of a version (`<side>-main-dispatched.txt`) the front step removes that version's main Pod,
boots its owned changed-supply role Pods (`supply_window`), publishes their role files and announces
them; guard dispatches SUP-05 for that side in the same attempt, and the role namespaces go after
`<side>-dispatched.txt`. Seconds and an estimated cost per side are in `result.json`. LIF-01 and SUP-07
run first in the window on one GPU Pod per side (real engine boots; `supply_window.open_gpu`), with
guard's announcement wait at the product maximum while a GPU check is in the window.

Stock-only release pairs (`--pair 0.5.22,0.5.23 --engine sglang`, 2026-12-13 user instruction "vLLM에 한 조치를
SGLang에도"): the engine name selects the provider whose release rows (`get_provider(engine).release_profile`)
name the pair; a row carrying `stock_campaign` (SGLang) boots the row's stock launch only
(`prepare_stock_side`, `stock.render_stock_side`): uid 2000, read-only `/models`, `/cache` with the row's cache
directories, `/ready` probes, the row's request logging (OBS-09) and `--enable-response-store` (REQ-06)
arguments and the enterprise-approved guard chat template (REQ-07·SUP-03, as on vLLM) on both versions, and
no guard sensor, overlay, `--middleware`, startup trace or engine-callback session. The ENV
and target name the engine (`sglang`), the lab Gateway runs the `sglang` backend; OBS-11 collection and the
PLT-07 Cilium pin are the same as on vLLM. guard's executors read the release's declared engine-record
absences themselves. The supply window is per check and release (2026-12-15 user decision): a stock-only
pair runs only the checks its rows name in `stock_campaign.supply_window` (SGLang: all seven, 2026-12-17), in owned
window Pods whose probes boot or load the engine themselves from the bundled engine profile
(`campaign_window_checks`, `supply_window`); every vLLM pair keeps the full window.

`preboot` (`--preboot`) is the readiness check before a campaign: the same render and overlay
per version, boot, sensor load marker, overlay qualification, teardown. It is not a measurement.

`requalify` (`--requalify`, 2026-12-04 user decision, REQ-08·09·10·19·20 producers) is the GPU producer
re-qualification run: the pre-boot path with the re-qualification callback settings and the
native-input part in the chain, the chain ownership checked against the approved table before any
boot, fixed cases sent from the probe, records copied from the hostPath, then the negative controls
and one bundle per producer key on the host (`requal_run`). No guard update, no RES, no store.
After each version's main boot is torn down, a second boot of that version (requalify only, 2026-12-08
decision (A)) runs the REQ-08·09 product executors with the engine window set to the REQ-09 policy input
limit plus one output token (`projection_version`, `requal_projection`); campaign and preboot keep the
approved window.
"""
from __future__ import annotations

from copy import deepcopy
import json
import os
import re
from pathlib import Path
import time

from guard.adapters.vllm_campaign_lifecycle_sensor import CAMPAIGN_030_PROFILE, CAMPAIGN_031_PROFILE
from guard.adapters import vllm_lifecycle_release_catalog as release_catalog
from guard.collectors import sensor_chain
from guard.executors import execution_scope
from guard.executors.kubernetes_normal_startup_load import SENSOR_OVERLAY_SCHEMA
from guard.runtime.kubernetes_transition import MAX_TRANSITION_SECONDS
import requal_projection
import requal_run
import supply_window

# Checks the per-version supply window runs (2026-12-04 decision; the front step has their producer).
# The before-main checks (SUP-03, SUP-04) first: their role Pods come and go before the main dispatch.
SUPPLY_WINDOW_CHECKS = (*supply_window.BEFORE_MAIN_CHECKS, *supply_window.WINDOW_CHECKS)

# The composite lifecycle profile of each release in the MVP pair (operator data).
CAMPAIGN_PROFILES = {"0.30.0": CAMPAIGN_030_PROFILE, "0.31.0": CAMPAIGN_031_PROFILE,
                     # Catalog releases (/41, /42): /8 rows + initialization + profiler rows.
                     **{row["version"]: row["campaign"]["profile"] for row in release_catalog.ROWS.values()}}
PROFILER_MIDDLEWARE = "guard_lifecycle_sensor.Middleware"
LIFECYCLE_SETTINGS = "/guard-lifecycle/settings.json"
PROFILER_TRACES = sensor_chain.PROFILER_TRACES
# guard waits at most this long for the candidate; the campaign config sets this bound.
TRANSITION_WAIT_SECONDS = MAX_TRANSITION_SECONDS
# In-container mount points a campaign engine Pod may add, and whether each is read-only
# ({name: (mountPath, readOnly)}). The closed list lives in the product: SUP-04 excludes exactly these.
SENSOR_MOUNTS = sensor_chain.OVERLAY_MOUNTS
REQUIRED_MOUNTS = sensor_chain.REQUIRED_MOUNTS
# Each chain part and the mounts it needs. Callback rows go to the lifecycle data root as well.
PART_MOUNTS = sensor_chain.PART_MOUNTS
# Separate target key beside the `guard-sensor-overlay/1` declaration (that schema stays unchanged).
SENSOR_MOUNTS_SCHEMA = execution_scope.SENSOR_MOUNTS_SCHEMA


def campaign_profile(version):
    try:
        return CAMPAIGN_PROFILES[version]
    except KeyError:
        raise ValueError("CAMPAIGN_RELEASE_PROFILE_UNAVAILABLE") from None


def profiler_args(session):
    if type(session) is not str or len(session) != 32 or set(session) - set("0123456789abcdef"):
        raise ValueError("CAMPAIGN_SESSION_INVALID")
    config = {"profiler": "torch", "torch_profiler_dir": PROFILER_TRACES + "/" + session,
              "torch_profiler_with_stack": False, "ignore_frontend": True}
    return ["--middleware", PROFILER_MIDDLEWARE, "--profiler-config", json.dumps(config, separators=(",", ":"))]


# The lifecycle ASGI middleware alone (2026-12-04 user decision): no `--profiler-config` (D4 kept).
# It opens the request selection context (SELECTION rows, `asgi_request_sha256`) on every HTTP request.
LIFECYCLE_MIDDLEWARE_ARGS = ("--middleware", PROFILER_MIDDLEWARE)


def middleware_args():
    return list(LIFECYCLE_MIDDLEWARE_ARGS)


def sensor_overlay_conditions(states):
    """Front-step diagnostic of the overlay arguments per version (2026-12-04 user decision).

    Not evidence: the hashed target already records `guard_sensor_overlay.args`. It states the
    reading condition of the timing checks: the lifecycle middleware wraps every HTTP request
    on a version that carries it, so their timings include that wrapper.
    """
    conditions = {}
    for side, state in states.items():
        # A stock-only release (SGLang, 2026-12-13) carries no overlay: no arguments, no wrapper.
        args = list((state["overlay"] or {}).get("args", []))
        wrapped = args[:2] == list(LIFECYCLE_MIDDLEWARE_ARGS) or state.get("asgi_import_hook") is True
        # A release without a middleware option (SGLang, 2026-12-18) gets the same wrapper from an import hook.
        conditions[side] = {
            "version": state["release"]["version"], "args": args,
            "request_path_wrapped_by": (PROFILER_MIDDLEWARE + " (import hook)" if state.get("asgi_import_hook") is True
                                        else PROFILER_MIDDLEWARE if wrapped else None),
            "applies_to": ("every HTTP request of this version; timing checks (LIF-03, REQ-17, REQ-18) include "
                           "this wrapper" if wrapped else "no guard ASGI wrapper on this version")}
    return conditions


def attach_sensors(deployment, metadata, hosts, parts, session=None, *, profiler=False, middleware=False):
    """Add the sensors to a rendered stock engine Deployment in place.

    `hosts`: {mount name: host directory}; `parts`: the chain parts {sensor: sha256}.
    The original argv in `metadata["launch"]` stays unchanged: LIF-01 compares the
    running argv with it plus the declared overlay. Returns that overlay.
    `middleware`: append only `--middleware guard_lifecycle_sensor.Middleware` (lifecycle
    part only). The campaign does this on both versions (2026-12-04 user decision, replacing
    the D4 "no middleware" result): the middleware opens the request selection context that
    LIF-10, LIF-12 and REQ-12 bind to, and it wraps every HTTP request.
    `profiler`: append the LIF-14 profiler arguments instead (they already carry the
    middleware). The campaign leaves them out (2026-12-03 D4): without them the engine registers
    no profiler control route, so LIF-14 on the stock target (opened 2026-12-04) records the
    normal requests and the real control replies only.
    """
    if (type(hosts) is not dict or set(hosts) - set(SENSOR_MOUNTS) or not REQUIRED_MOUNTS <= set(hosts)
            or any(type(v) is not str or not v.startswith("/") for v in hosts.values())
            or type(parts) is not dict or not parts
            or set().union(*(PART_MOUNTS[name] for name in parts if name in PART_MOUNTS)) - set(hosts)
            or set(parts) - set(PART_MOUNTS) or type(profiler) is not bool or type(middleware) is not bool
            or (profiler or middleware) and "lifecycle" not in parts):
        raise ValueError("CAMPAIGN_SENSOR_MOUNTS_INVALID")
    spec = deployment["spec"]["template"]["spec"]
    container, = spec["containers"]
    environment = container.setdefault("env", [])
    if any(row.get("name") in {"PYTHONPATH", "GUARD_LIFECYCLE_CONFIG"} for row in environment):
        raise ValueError("CAMPAIGN_SENSOR_ENVIRONMENT_PRESENT")
    if container["args"] != metadata["launch"]["argv"]:
        raise ValueError("CAMPAIGN_STOCK_LAUNCH_CHANGED")
    used = {row["mountPath"] for row in container.get("volumeMounts", [])}
    if any(path in used or any(volume["name"] == name for volume in spec.get("volumes", []))
           for name, (path, _) in SENSOR_MOUNTS.items() if name in hosts):
        raise ValueError("CAMPAIGN_SENSOR_MOUNT_CONFLICT")
    # The lifecycle settings come only with the lifecycle sensor; its middleware/profiler arguments only on request.
    overlay_env = {"PYTHONPATH": sensor_chain.pythonpath(parts),
                   **({"GUARD_LIFECYCLE_CONFIG": LIFECYCLE_SETTINGS} if "lifecycle" in parts else {})}
    env_rows = [{"name": name, "value": value} for name, value in overlay_env.items()]
    volumes, mounts = [], []
    for name in SENSOR_MOUNTS:  # Fixed order: a parent mount precedes its nested mounts.
        if name in hosts:
            path, read_only = SENSOR_MOUNTS[name]
            volumes.append({"name": name, "hostPath": {"path": hosts[name], "type": "Directory"}})
            mounts.append({"name": name, "mountPath": path, "readOnly": read_only})
    overlay_args = profiler_args(session) if profiler else middleware_args() if middleware else []
    environment.extend(deepcopy(env_rows))
    spec.setdefault("volumes", []).extend(deepcopy(volumes))
    container.setdefault("volumeMounts", []).extend(deepcopy(mounts))
    container["args"] = [*container["args"], *overlay_args]
    declaration = {"schema": SENSOR_OVERLAY_SCHEMA, "env": overlay_env, "args": overlay_args}
    # The stock Pod checks remove exactly these additions before comparing (stock_capture).
    metadata["sensor_overlay"] = {"declaration": deepcopy(declaration), "env": env_rows, "args": list(overlay_args),
                                  "volumes": volumes, "mounts": mounts}
    return declaration


def publish(path, data):
    """Write one candidate input atomically: guard's transition polls for its appearance."""
    path = Path(path)
    temporary = path.with_name("." + path.name + ".partial")
    with temporary.open("xb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    temporary.chmod(0o644)
    os.replace(temporary, path)


def handoff(run_dir, *, guard_alive, remove_baseline, start_candidate, publish_candidate,
            deadline, clock=time.monotonic, sleep=time.sleep, poll=1.0):
    """Baseline → candidate between the two sides of one `guard update`.

    Waits for guard's `baseline-dispatched.txt`, then removes the baseline workload,
    starts and verifies the candidate, and publishes its inputs (target last). Returns
    a diagnostic report; publishing after guard's transition wait only means the
    candidate side is aborted by guard, never that it is treated as observed.
    """
    marker = Path(run_dir) / "baseline-dispatched.txt"
    report = {"schema": "byul-campaign-handoff/1", "baseline_dispatched": False, "baseline_removed": False,
              "candidate_started": False, "candidate_published": False, "seconds": {},
              "within_transition_wait": None}
    while not marker.exists():
        if not guard_alive() or clock() >= deadline:
            report["stopped_before_marker"] = True
            return report
        sleep(poll)
    report["baseline_dispatched"] = True
    start = clock()
    remove_baseline()
    report["baseline_removed"] = True
    report["seconds"]["remove_baseline"] = round(clock() - start, 3)
    candidate = start_candidate()
    report["candidate_started"] = True
    report["seconds"]["start_candidate"] = round(clock() - start, 3)
    publish_candidate(candidate)
    report["candidate_published"] = True
    elapsed = clock() - start
    report["seconds"]["published"] = round(elapsed, 3)
    report["within_transition_wait"] = elapsed < TRANSITION_WAIT_SECONDS
    return report


# ---------------------------------------------------------------------------
# On the owned L4: the whole front step for one `guard update`.

SIDES = ("baseline", "candidate")
# Engine container user of the stock images (stock_capture prepares its cache the same way).
ENGINE_UID = 2000
RESULT_SCHEMA = "byul-campaign-front-step/1"
ROLLOUT_SECONDS = 540
# REQ-07 observed-token ceiling (the template_validation maximum) for an enterprise input-budget boundary search.
REQ07_PROBE_TOKEN_BUDGET = 65536
# Journal close reasons the lifecycle readers treat as normal history (lifecycle_capture, lifecycle_rolling).
NORMAL_RECORDING_ENDS = frozenset({"PROCESS_EXIT", "SEGMENT_ROLLOVER"})


def campaign_policy(pack, checks, deadline, engine=None):
    """The confirmed enterprise decision chain over the single-L4 campaign scope.

    The chain is CONFIRMED; the policy carries who confirmed its last amendment and when.
    A CONFIRMED, DECLARED policy is what the normal-boot readers bind their approval to
    (SUP-05·09·11 stopped with `*_APPROVAL_UNVERIFIED` under a DRAFT policy, 2026-12-01).
    `engine` is the engine-named pair's engine (`--engine`): decisions scoped to that engine apply
    (SGLang OBS-09, 2026-12-18); None (every vLLM run) reads the unscoped values only.
    """
    from datetime import datetime, timedelta
    from guard.models import DataOrigin, Policy, PolicyStatus, new_id, utcnow
    from tools import campaign_config as campaign
    values, source = campaign.enterprise_policy_values(pack, checks, engine=engine)
    authority = json.loads(campaign.ENTERPRISE_DECISIONS[-1].read_bytes())["authority"]
    confirmed_at = datetime.fromisoformat(authority["decided_at"].replace("Z", "+00:00"))
    return Policy(id=new_id("POL"), data_origin=DataOrigin.DECLARED, status=PolicyStatus.CONFIRMED,
                  confirmed_by=authority["decided_by"], confirmed_at=confirmed_at,
                  pack=pack.ref(), values=values,
                  scope={"include": list(checks),
                         "exclude": sorted(campaign.SINGLE_GPU_EXCLUDED | campaign.UPDATE_SCOPE_EXCLUDED)},
                  valid_from=utcnow() - timedelta(minutes=1), valid_until=deadline,
                  source_document_sha256=source).seal()


def declared_environment(stock, metadata, baseline_environment):
    """Candidate ENV before its boot: the baseline host's GPU and driver, the candidate release.

    It is a declaration until `stock.observe(..., declared_environment=...)` finds the
    same facts on the running candidate; only then is the candidate target published.
    """
    runtime = baseline_environment.runtime
    env = stock.inputs.environment(metadata, inventory=stock.MODEL_INVENTORY, gpu_model=runtime.gpu_model,
                                   driver=runtime.driver, observed_engine_version=metadata["engine_version"],
                                   external_platform="Linux x86_64")
    topology = env.runtime.model_copy(update={"tp_size": 1, "pp_size": 1, "dp_size": 1})
    return env.model_copy(update={"runtime": topology}).seal()


def _owned_directory(path, mode, *, engine=False):
    path.mkdir(mode=mode)
    path.chmod(mode)
    if engine:
        os.chown(path, ENGINE_UID, 0)
    return path


def prepare_side(stock, root, side, release, model_root, *, collection_probe=False, requalify=False,
                 projection_window=None, profile=None):
    """Lifecycle and callback sensors, the sensor chain and the sensor-carrying engine Pod of one version.

    The one-boot campaign keeps the stock `lab: false` target. Its lifecycle sensor records are
    read only under the exact declared overlay (2026-12-03 D1, replacing the 2026-12-01 removal):
    the lifecycle part, the profiler-traces mount and the lifecycle ASGI middleware argument
    (2026-12-04 user decision) are attached on both versions, the LIF-14 profiler config is
    not (D4). Execute and preboot share this function, so both boot the same Pod. LIF-07, LIF-14
    and REQ-06 run on the stock target under the stock overlay admission (2026-12-04 user
    decision; state changes only in the owned namespace).

    `requalify` (producer re-qualification run) changes three things only: the callback session
    carries the re-qualification settings (`requal_run.CALLBACK_FLAGS` and the fixed graph case
    prompts), the native-input part joins the chain with its two mounts, and the chain is built
    with the resulting ownership table. Target, `lab: false` and the middleware stay the same.

    REQ-06 stored Responses (2026-12-09 user decision A): the campaign and preboot render adds
    `VLLM_ENABLE_RESPONSES_API_STORE=1` to the engine environment of both versions
    (`stock.responses_store_declaration`, that one variable only). The re-qualification boots keep the
    launch their producer bundles were made on (no store switch).

    `projection_window` (requalify only, 2026-12-08 decision (A)): the REQ-08·09 projection boot of the same
    version, rendered with the engine window replaced by this value (`stock.projection_window_launch`). It
    gets its own folder, run namespace and fresh lifecycle, callback and native-input sessions, so its
    journals never mix with the main requalify boot's records.

    `profile` (release boot check only) replaces the version's campaign lifecycle profile, e.g. by its
    stream variant; the campaign and pre-boot never pass it.
    """
    if projection_window is not None and not requalify:
        raise ValueError("CAMPAIGN_PROJECTION_WINDOW_REQUALIFY_ONLY")
    import shutil
    from guard.collectors import lifecycle
    folder = _owned_directory(root / side, 0o755)
    assets = folder / "lifecycle-prepared"
    prepared = lifecycle.prepare_assets(assets, stock.UPDATE.parent, profile=profile or campaign_profile(release["version"]))
    if lifecycle.load_prepared(assets / "manifest.json") != prepared:
        raise ValueError("CAMPAIGN_LIFECYCLE_PREPARED_CHANGED")
    pod_assets = folder / "lifecycle-assets"
    shutil.copytree(assets, pod_assets)
    pod_assets.chmod(0o755)
    (pod_assets / "data").mkdir(mode=0o755)  # Mount point of the writable journal inside the read-only assets.
    for asset in pod_assets.iterdir():
        if asset.is_file():
            os.chown(asset, ENGINE_UID, 0)
            asset.chmod(0o600 if asset.name == "request-binding-key.json" else 0o444)
    (pod_assets / "engine-callbacks").mkdir(mode=0o755)  # Mount point of the callback sensor.
    journal = _owned_directory(folder / "lifecycle-data", 0o755)
    _owned_directory(journal / prepared["session"], 0o700, engine=True)
    # PART_MOUNTS["lifecycle"] needs this mount even without profiler arguments (SUP-04 / overlay qualification).
    traces = _owned_directory(folder / "profiler-traces", 0o755)
    _owned_directory(traces / prepared["session"], 0o700, engine=True)
    run = root.name + "-" + side
    metadata, deployment, probe, cache = stock.render_side(root, run, release, model_root,
                                                         collection_probe=collection_probe, approved_template=True,
                                                         request_logging=True, projection_window=projection_window,
                                                         responses_store=not requalify)
    # SUP-03 (2026-12-04 decision): the callback sensor records the supply files the engine opens
    # under the model root, the approved chat template and the Hugging Face home (settings only;
    # the callback sources and the chain bytes do not change).
    callbacks, callback = prepare_callbacks(folder / "engine-callbacks", supply_roots=supply_roots(metadata),
                                            requalify=requalify)
    # The callback sensor writes its rows under the lifecycle data root, in its own session directory.
    _owned_directory(journal / callback["session"], 0o700, engine=True)
    parts_dirs = {"lifecycle": pod_assets, "engine_callbacks": callbacks}
    native = prepare_native_input(stock, folder, release) if requalify else None
    if native is not None:
        parts_dirs["native_input"] = native["assets"]
    chain = sensor_chain.prepare(folder / "sensor-chain", parts_dirs)
    parts = {row["name"]: row["sitecustomize_sha256"] for row in chain["parts"]}
    install_approved_template(metadata["chat_template"])
    record_dirs = record_transport_assets(stock, folder)
    hosts = {"sensor-chain": str(folder / "sensor-chain"), "lifecycle-assets": str(pod_assets),
             "lifecycle-data": str(journal), "profiler-traces": str(traces), "engine-callbacks": str(callbacks),
             "record-transport": str(record_dirs["engine"])}
    if native is not None:
        hosts.update({"native-input": str(native["assets"]), "native-input-data": str(native["data"])})
    overlay = attach_sensors(deployment, metadata, hosts, parts, prepared["session"], profiler=False, middleware=True)
    # The PLT-09 lab receivers share the namespace; the stock Pod checks leave them out.
    metadata["lab_roles"] = sorted({*RECORD_ROLES.values(), *GATEWAY_ROLES.values()})
    return {"side": side, "run": run, "release": release, "metadata": metadata, "deployment": deployment,
            "probe": probe, "cache": cache, "folder": folder, "overlay": overlay,
            "lifecycle_prepared": assets / "manifest.json", "session": prepared["session"], "chain": chain,
            "callback_prepared": callbacks / "manifest.json", "callback": callback,
            "callback_manifests": folder / "callback-manifests", "record_dirs": record_dirs, "overlay_hosts": hosts,
            "native_input": native, "requalify": requalify, "projection_window": projection_window}


def stock_release_pair(stock, releases):
    """{side: admission} of a pair whose exact release rows are stock-only (SGLang, 2026-12-13), else {}.

    The admission (`stock_campaign` of the row, `stock.stock_admission`) is release data: the executors that
    run their HTTP and Kubernetes procedure on the stock target and the engine records the release does not
    provide. Both versions take the same path; a pair mixing a stock-only row and a sensor-carrying one is
    refused before anything is prepared.
    """
    admissions = {side: stock.stock_admission(releases[side]) for side in SIDES}
    present = [admission is not None for admission in admissions.values()]
    if any(present) and not all(present):
        raise ValueError("CAMPAIGN_ENGINE_PAIR_MIXED")
    # The lifecycle overlay (2026-12-18) is the same declaration on both versions or the pair is refused.
    if all(present) and len({json.dumps(admission.get("lifecycle_overlay"), sort_keys=True)
                             for admission in admissions.values()}) != 1:
        raise ValueError("CAMPAIGN_STOCK_LIFECYCLE_MIXED")
    # So is the callback overlay (2026-12-18, REQ-17·REQ-18 engine callback records).
    if all(present) and len({json.dumps(admission.get("callback_overlay"), sort_keys=True)
                             for admission in admissions.values()}) != 1:
        raise ValueError("CAMPAIGN_STOCK_CALLBACK_MIXED")
    return admissions if all(present) else {}


def campaign_window_checks(admissions, engine):
    """The supply window checks of a pair, in window order (per check and release, 2026-12-15).

    Without a stock admission (every vLLM release) the pair keeps every implemented window check
    (`SUPPLY_WINDOW_CHECKS`), as before. A stock-only pair runs exactly the checks its release rows name
    in `stock_campaign.supply_window` (user decisions: SGLang SUP-07·SUP-12 on 2026-12-15, the other five
    on 2026-12-17): the same list on both sides, after-main checks only (a before-main check needs the main
    engine's callback session), and only checks whose role probes carry a profile row for the pair's engine
    (`supply_window.engine_profile_checks`, data). A row that names none runs no window.
    """
    if not admissions:
        return SUPPLY_WINDOW_CHECKS
    allowed = supply_window.engine_profile_checks(engine) - set(supply_window.BEFORE_MAIN_CHECKS)
    declared = {side: admission.get("supply_window", []) for side, admission in admissions.items()}
    if any(type(value) is not list or any(type(cid) is not str or cid not in allowed for cid in value)
           for value in declared.values()):
        raise ValueError("CAMPAIGN_STOCK_SUPPLY_WINDOW_INVALID")
    if len({frozenset(value) for value in declared.values()}) != 1:
        raise ValueError("CAMPAIGN_STOCK_SUPPLY_WINDOW_MIXED")
    chosen = set(declared["baseline"])
    return tuple(cid for cid in SUPPLY_WINDOW_CHECKS if cid in chosen)


def prepare_stock_side(stock, root, side, release, model_root, *, collection_probe=False):
    """The stock engine Pod of one version of a stock-only release row (SGLang 0.5.22·0.5.23, 2026-12-13).

    No guard sensor is attached: no lifecycle, callback, profiler or native-input part, no sensor chain, no
    `--middleware`, no startup trace and no engine-callback session, so the target carries no
    `guard_sensor_overlay` (its schema has no empty overlay; absent means none) and no `guard_overlay_code`.
    The launch is the row's stock launch plus the campaign's request logging (OBS-09) and stored Responses
    (REQ-06) additions spelled by the same row, identical on both versions, and the enterprise-approved guard
    chat template exactly as on vLLM (REQ-07·SUP-03: read-only file mount and `--chat-template <path>`; the
    engine-neutral asset is written by `install_approved_template`). The PLT-09 lab receivers and the lab
    Gateway share the namespace as on vLLM; the engine's PLT-09 sender files go into its own stock `/cache`
    (`STOCK_RECORD_DIR`, written by `boot`) instead of an added mount.

    A row with a `lifecycle_overlay` (2026-12-18) adds the sensor chain's lifecycle part, and with a
    `callback_overlay` also its `engine_callbacks` part (`attach_stock_lifecycle`): environment and mounts only,
    the launch unchanged.
    """
    folder = _owned_directory(root / side, 0o755)
    run = root.name + "-" + side
    metadata, deployment, probe, cache = stock.render_side(root, run, release, model_root,
                                                           collection_probe=collection_probe, approved_template=True,
                                                           request_logging=True, responses_store=True)
    if metadata.get("release_launch") is None:
        raise ValueError("CAMPAIGN_STOCK_RELEASE_RENDER_REQUIRED")
    install_approved_template(metadata["chat_template"])
    record_dirs = record_transport_assets(stock, folder)
    # The PLT-09 lab receivers and the lab Gateway share the namespace; the stock Pod checks leave them out.
    metadata["lab_roles"] = sorted({*RECORD_ROLES.values(), *GATEWAY_ROLES.values()})
    state = {"side": side, "run": run, "release": release, "metadata": metadata, "deployment": deployment,
             "probe": probe, "cache": cache, "folder": folder, "overlay": None, "stock_only": True,
             "record_dirs": record_dirs, "overlay_hosts": {}, "session": None, "chain": None, "callback": None,
             "native_input": None, "requalify": False, "projection_window": None}
    admission = stock.stock_admission(release) or {}
    declared, callback = admission.get("lifecycle_overlay"), admission.get("callback_overlay")
    if callback is not None and declared is None:
        raise ValueError("CAMPAIGN_STOCK_CALLBACK_REQUIRES_LIFECYCLE")
    if declared is not None:
        state.update(attach_stock_lifecycle(stock, folder, release, metadata, deployment, declared, callback=callback))
    return state


def attach_stock_lifecycle(stock, folder, release, metadata, deployment, declared, *, callback=None):
    """The release row's lifecycle overlay on a stock-only release (2026-12-18 user decision).

    `declared` is the row's `stock_campaign.lifecycle_overlay` ({profile, checks}). The lifecycle part joins the
    sensor chain with no native-input or startup-trace part and no argument (`attach_sensors` with neither
    middleware nor profiler), so the launch stays the release's stock argv and the target's
    `guard_sensor_overlay` names only the environment. The engine has no middleware option: the observer adds
    its ASGI middleware from an import hook (`asgi_import_hook`). Only `checks` get the prepared manifest; the
    other lifecycle members keep their declared engine-record absence.

    `callback` is the row's `stock_campaign.callback_overlay` ({profile, checks}, step 3 of the decision): its
    callback session of this release joins the chain as the `engine_callbacks` part (its mount and the callback
    root on PYTHONPATH, still no argument), writing under the lifecycle data mount in its own session directory.
    Only its `checks` (REQ-17, REQ-18) get the callback prepared and case manifests.
    """
    import shutil
    from guard.collectors import lifecycle
    assets = folder / "lifecycle-prepared"
    prepared = lifecycle.prepare_assets(assets, stock.UPDATE.parent, profile=declared["profile"],
                                        release=release["version"])
    if lifecycle.load_prepared(assets / "manifest.json") != prepared:
        raise ValueError("CAMPAIGN_LIFECYCLE_PREPARED_CHANGED")
    pod_assets = folder / "lifecycle-assets"
    shutil.copytree(assets, pod_assets)
    pod_assets.chmod(0o755)
    (pod_assets / "data").mkdir(mode=0o755)  # Mount point of the writable journal inside the read-only assets.
    for asset in pod_assets.iterdir():
        if asset.is_file():
            os.chown(asset, ENGINE_UID, 0)
            asset.chmod(0o444)
    journal = _owned_directory(folder / "lifecycle-data", 0o755)
    _owned_directory(journal / prepared["session"], 0o700, engine=True)
    # PART_MOUNTS["lifecycle"] needs the traces mount even without profiler arguments.
    traces = _owned_directory(folder / "profiler-traces", 0o755)
    _owned_directory(traces / prepared["session"], 0o700, engine=True)
    parts_dirs = {"lifecycle": pod_assets}
    hosts = {"sensor-chain": str(folder / "sensor-chain"), "lifecycle-assets": str(pod_assets),
             "lifecycle-data": str(journal), "profiler-traces": str(traces)}
    added = {}
    if callback is not None:
        (pod_assets / "engine-callbacks").mkdir(mode=0o755)  # Mount point of the callback sensor.
        callbacks, session = prepare_callbacks(folder / "engine-callbacks", profile=callback["profile"],
                                               release=release["version"])
        # The callback sensor writes its rows under the lifecycle data root, in its own session directory.
        _owned_directory(journal / session["session"], 0o700, engine=True)
        parts_dirs["engine_callbacks"] = callbacks
        hosts["engine-callbacks"] = str(callbacks)
        added = {"callback_prepared": callbacks / "manifest.json", "callback": session,
                 "callback_manifests": folder / "callback-manifests", "callback_checks": list(callback["checks"])}
    chain = sensor_chain.prepare(folder / "sensor-chain", parts_dirs)
    parts = {row["name"]: row["sitecustomize_sha256"] for row in chain["parts"]}
    overlay = attach_sensors(deployment, metadata, hosts, parts, prepared["session"], profiler=False, middleware=False)
    return {"overlay": overlay, "overlay_hosts": hosts, "lifecycle_prepared": assets / "manifest.json",
            "session": prepared["session"], "chain": chain, "lifecycle_checks": list(declared["checks"]),
            "asgi_import_hook": True, **added}


def prepare_native_input(stock, folder, release):
    """The native-input part of one version for the re-qualification boot (REQ-08·09 producer).

    `native_input.prepare` freezes the current reviewed bytes for the release image (it refuses an
    image without a native-input profile row, before any boot). The engine user owns the files it
    loads; its journal goes to a separate writable mount (`native-input-data/<session>`).
    """
    from guard.collectors import native_input
    assets = folder / "native-input"
    manifest = native_input.prepare(assets, image=release["image"], repository=stock.UPDATE.parent)
    for path in sorted(assets.rglob("*")):
        if path.is_symlink():
            raise ValueError("CAMPAIGN_NATIVE_INPUT_ASSET_LINK")
        if path.is_dir():
            path.chmod(0o755)
        else:
            os.chown(path, ENGINE_UID, 0)
            path.chmod(0o600 if path.name == "settings.json" else 0o444)
    assets.chmod(0o755)
    data = _owned_directory(folder / "native-input-data", 0o755)
    _owned_directory(data / manifest["session"], 0o700, engine=True)
    return {"assets": assets, "data": data, "session": manifest["session"], "manifest": manifest}


# SUP-05·09·11 (normal-only, one `normal-parser` boot per version): the owned startup trace is
# loaded by the stock interpreter from the engine user's own site (`HOME=/cache/home` is in the
# stock environment), so the Pod spec, argv and environment stay the stock ones.
STARTUP_TRACE_CHECKS = ("SUP-05", "SUP-09", "SUP-11")
TRACE_SITE = ("home", ".local", "lib", "python3.12", "site-packages")
TRACE_JOURNALS = "byul-boot-trace"
TRACE_SESSION_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
TRACE_BOOTSTRAP = b"import owned_startup_trace; owned_startup_trace.bootstrap()\n"
# The path argument of the stock transformers JSON config reader.
CONFIG_PARSER_PARAMETER = "json_file"


def trace_session():
    import secrets
    return "TRACE-" + "".join(secrets.choice(TRACE_SESSION_ALPHABET) for _ in range(26))


def startup_trace_profile(release, approval_sha256, session):
    """The trace profile the normal-boot readers bind to: one session, the reviewed pins of this release."""
    from types import SimpleNamespace
    from guard.adapters.engine_provider import get_provider
    from guard.executors import kubernetes_normal_boot_identity as boot_identity
    from guard.executors import kubernetes_normal_config_parser as parser
    engine = SimpleNamespace(name=release["engine"], version=release["version"], image_digest=release["image"],
                             source_commit=None)
    contract = get_provider(engine.name).evidence_contract("config_parser_source", SimpleNamespace(engine=engine))
    pins = boot_identity._pinned_sources(engine.version, contract["source_pins"])
    origin = {"model": "/models", "file": boot_identity.MODEL, "sha256": pins[boot_identity.MODEL]}
    sources = {path: {"sha256": digest, "qualnames": {}} for path, digest in pins.items() if path != boot_identity.MODEL}
    for role, (qualname, path, _) in contract["points"].items():
        point = {"role": role}
        if role == "config-parser":
            point.update(path_parameter=CONFIG_PARSER_PARAMETER, approved_path=parser.CONFIG_PATH)
        sources[path]["qualnames"][qualname] = point
    for role, (qualname, path) in boot_identity.FUNCTIONS.items():
        sources[path]["qualnames"][qualname] = {"role": role, "model_origin": origin}
    return {"session": session, "journal_subdirectory": session,
            "feature_settings": {"normal_phase": "normal-parser"},
            "trial_approval_sha256": approval_sha256, "sources": sources}


# Installed vLLM source files that adapter pins name (2026-12-02). Read-only copies from the
# version's own image (through its probe Pod, which runs that image without the engine) so the
# next version rows (OBS-09 native log contract, worker security, REQ-08 native input) are built
# from real image bytes, not repository tag sources.
IMAGE_SOURCE_PATHS = (
    "vllm/logger.py", "vllm/logging_utils/formatter.py", "vllm/entrypoints/logger.py",
    "vllm/entrypoints/serve/utils/request_logger.py", "vllm/v1/worker/gpu_worker.py",
    "vllm/v1/worker/worker_base.py", "vllm/v1/worker/gpu_model_runner.py", "vllm/v1/worker/gpu_input_batch.py",
    "vllm/v1/engine/input_processor.py", "vllm/v1/engine/core.py", "vllm/v1/engine/core_client.py",
    "vllm/v1/engine/async_llm.py", "vllm/v1/executor/abstract.py", "vllm/v1/executor/multiproc_executor.py",
    # The V1 scheduler lives under sched/ (the earlier "vllm/v1/core/scheduler.py" read null).
    "vllm/v1/core/sched/scheduler.py", "vllm/renderers/online_renderer.py", "vllm/renderers/params.py",
    "vllm/exceptions.py", "vllm/distributed/device_communicators/shm_broadcast.py",
    "vllm/entrypoints/serve/exception_handling/error_response.py", "vllm/entrypoints/serve/engine/serving.py",
    "vllm/entrypoints/openai/serving_engine.py", "vllm/entrypoints/openai/chat_completion/serving.py",
    "vllm/entrypoints/openai/chat_completion/protocol.py", "vllm/entrypoints/openai/completion/serving.py",
    "vllm/entrypoints/generate/base/protocol.py", "vllm/entrypoints/serve/elastic_ep/api_router.py",
    "vllm/entrypoints/serve/elastic_ep/middleware.py",
    # The reviewed elastic_ep safe probe also cites these two (REQ-01·REQ-03 fixed fixtures need the
    # same probe on both releases; both GPU images are pinned since 2026-12-06).
    "vllm/entrypoints/serve/utils/api_utils.py", "vllm/entrypoints/serve/exception_handling/handlers/http.py",
    "vllm/tracing/__init__.py", "vllm/tracing/otel.py", "vllm/tracing/utils.py", "vllm/utils/system_utils.py",
    # REQ-08 native-input profiles also pin these two HTTP protocol sources (adapters/assets/
    # vllm_native_input_profiles.json); collected now for the stage-2 rows (2026-12-03 D7). Read
    # relative to the same site root as vllm; a file absent there comes back as null.
    "uvicorn/protocols/http/h11_impl.py", "uvicorn/protocols/http/httptools_impl.py",
    # Stage 0 of the REQ-08·09·10·19·20 producer re-qualification (2026-12-04 decision): the sources
    # whose pins the sampling-limits and V1 kernel/graph observers still lack
    # (`adapters/assets/vllm_requal_observer_pins.json` "pending"), plus the request protocol and
    # V1 request/sampler files their consumers cite. Collection only; no producer bytes change.
    "vllm/sampling_params.py", "vllm/entrypoints/openai/completion/protocol.py", "vllm/v1/core/sched/utils.py",
    "vllm/v1/request.py", "vllm/v1/sample/logits_processor/builtin.py",
    "vllm/v1/sample/logits_processor/__init__.py", "vllm/v1/sample/sampler.py", "vllm/v1/worker/block_table.py",
    "vllm/compilation/cuda_graph.py", "vllm/compilation/piecewise_backend.py", "vllm/v1/cudagraph_dispatcher.py",
    "vllm/forward_context.py",
    # OBS-09 0.30.0 row (2026-12-04): in 0.30.0 the trusted `(APIServer pid=N)` prefix is added by
    # `utils/system_utils.py` `decorate_logs` wrapping stdout/stderr writes, not by the logger format.
    # The 14th export had EngineCore/Worker call sites only; the APIServer call site (upstream tag
    # source: `launchers/api_server/entry.py` `run_server`, multi-server `v1/utils.py`
    # `run_api_server_worker_proc`), the `vllm serve` path reaching it, the deprecated
    # `openai/api_server.py` shim, the env switches (`VLLM_CONFIGURE_LOGGING`,
    # `VLLM_PROCESS_NAME_PREFIX`, `VLLM_LOGGING_PREFIX`) and uvicorn's log config are read from the
    # image itself. Collection only; a path absent in an image comes back as null.
    "vllm/entrypoints/launchers/api_server/entry.py", "vllm/entrypoints/openai/api_server.py",
    "vllm/entrypoints/cli/main.py", "vllm/entrypoints/cli/serve.py", "vllm/v1/utils.py", "vllm/envs.py",
    "vllm/logging_utils/__init__.py", "uvicorn/config.py",
    # SUP-03·SUP-04 code-selection surface review (2026-12-05): `adapters/assets/
    # vllm_code_selection_surface.json` stays `source_reviewed: false` because the 14th export had
    # none of the files that define the launch arguments and env switches that select or load code
    # (and the secondary supply sources). The engine/OpenAI argument parsers, the config classes
    # those arguments land in, the plugin loader, the tool/reasoning parser plugin importers (two
    # layouts per upstream tag sources) and the HF/ModelScope config resolution are read from the
    # image itself; `vllm/envs.py` and `openai/api_server.py` (middleware) are already above.
    # Collection only; a path absent in an image comes back as null.
    "vllm/engine/arg_utils.py", "vllm/entrypoints/openai/cli_args.py", "vllm/utils/argparse_utils.py",
    "vllm/plugins/__init__.py", "vllm/config/model.py", "vllm/config/load.py", "vllm/config/lora.py",
    "vllm/config/parallel.py", "vllm/config/speculative.py", "vllm/config/structured_outputs.py",
    "vllm/entrypoints/openai/tool_parsers/abstract_tool_parser.py", "vllm/tool_parsers/abstract_tool_parser.py",
    "vllm/reasoning/abs_reasoning_parsers.py", "vllm/transformers_utils/config.py",
    "vllm/transformers_utils/utils.py", "vllm/model_executor/model_loader/__init__.py",
    # requalify-e2a7f4b60bf7 (2026-12-07): modules the composite chain loads whose 0.30.0 bytes no export
    # carried. The /8 pins of default_loader and kv_cache_coordinator are 0.31.0 bytes (verified=false on
    # 0.30.0, no /25 row); the V2 runner and its states are what the runner-consumption V2 observer pins
    # (0.30.0 install gap) and, with qwen2, what the /23 termination member claims on 0.31.0. Reading them
    # is what a reviewed per-function pin row needs first (captured by preboot-88db0972383d; reviewed 2026-12-08:
    # /37 rows, the default_loader 3-value reader, and the V2 runner declared not a target under
    # VLLM_USE_V2_MODEL_RUNNER=0, update/docs/dev-1/campaign030-lifecycle-v2-review.json). Collection only; an
    # absent path reads null.
    "vllm/model_executor/model_loader/default_loader.py", "vllm/v1/core/kv_cache_coordinator.py",
    "vllm/v1/worker/gpu/model_runner.py", "vllm/v1/worker/gpu/states.py", "vllm/model_executor/models/qwen2.py",
    # SUP-03·SUP-04 surface closure blockers (vllm_code_selection_surface.json, 2026-12-07): the frontend parser
    # and app, the config class modules add_cli_args registers, and the loaders the option values reach.
    # Module names are the upstream layout; a module absent in an image reads null (not a review result).
    "vllm/entrypoints/launchers/cli_args.py", "vllm/entrypoints/launchers/app.py", "vllm/config/__init__.py",
    "vllm/config/vllm.py", "vllm/config/attention.py", "vllm/config/cache.py", "vllm/config/compilation.py",
    "vllm/config/device.py", "vllm/config/ec_transfer.py", "vllm/config/eplb.py", "vllm/config/kernel.py",
    "vllm/config/kv_events.py", "vllm/config/kv_transfer.py", "vllm/config/multimodal.py",
    "vllm/config/observability.py", "vllm/config/offload.py", "vllm/config/pooler.py", "vllm/config/profiler.py",
    "vllm/config/reasoning.py", "vllm/config/scheduler.py", "vllm/config/mamba.py", "vllm/config/diffusion.py",
    "vllm/config/fault_tolerance.py", "vllm/config/weight_transfer.py", "vllm/config/logging.py",
    "vllm/utils/import_utils.py", "vllm/plugins/io_processors/__init__.py",
    "vllm/distributed/kv_transfer/kv_connector/factory.py",
    "vllm/distributed/device_communicators/pynccl_wrapper.py",
    "vllm/distributed/device_communicators/cuda_wrapper.py",
    # REQ-12 output delivery member (2026-12-07): the wrapped output_processor functions were reviewed on the
    # fixture bytes (`adapters/assets/vllm_output_delivery_review.json`); the installed bytes of both images
    # and `vllm/outputs.py` (RequestOutput weak-reference support, a review limit) are read from the image.
    # Collection only; an absent path reads null.
    "vllm/v1/engine/output_processor.py", "vllm/outputs.py",
)
# The SUP-03·SUP-04 surface review reads these from both releases before `source_reviewed` may turn true.
CODE_SELECTION_SOURCE_PATHS = (
    "vllm/engine/arg_utils.py", "vllm/entrypoints/openai/cli_args.py", "vllm/envs.py",
    "vllm/plugins/__init__.py", "vllm/entrypoints/openai/api_server.py",
)
IMAGE_SOURCE_FILE_LIMIT = 1024 * 1024
# The whole JSON reply. `stock.kube` asks the bounded pipe reader for one byte more than this, and
# that reader allows at most 16 MiB per pipe: the earlier 64 MiB bound made every read fail before
# kubectl ran (11th and 12th campaigns: no image-sources.json, `MAIN_CAPTURE_UNAVAILABLE`).
IMAGE_SOURCE_OUTPUT_LIMIT = 16 * 1024 * 1024 - 1
# No `vllm` import (no engine code runs): locate the installed package directory and read files.
IMAGE_SOURCE_PROGRAM = r"""
import base64,hashlib,json,os,site,sys
paths=json.loads(sys.argv[1]);limit=int(sys.argv[2])
roots=[r for r in site.getsitepackages() if os.path.isfile(os.path.join(r,'vllm','__init__.py'))]
out={'schema':'byul-image-sources/1','python':'.'.join(map(str,sys.version_info[:3])),'roots':roots,'files':{}}
if len(roots)==1:
    for p in paths:
        full=os.path.join(roots[0],p)
        try:
            fd=os.open(full,os.O_RDONLY|os.O_NOFOLLOW)
            with os.fdopen(fd,'rb') as s:raw=s.read(limit+1)
        except FileNotFoundError:
            out['files'][p]=None;continue
        if len(raw)>limit:out['files'][p]={'error':'limit'};continue
        out['files'][p]={'sha256':hashlib.sha256(raw).hexdigest(),'bytes':len(raw),'base64':base64.b64encode(raw).decode()}
print(json.dumps(out,sort_keys=True))
"""


def image_sources(stock, kubeconfig, target, output):
    """Copy the pinned source files of this version's image into the export; never fails the run."""
    try:
        probe = target["kubernetes"]["probe"]
        raw = stock.kube(kubeconfig, "-n", probe["namespace"], "exec", probe["pod"], "-c", probe["container"], "--",
                         "python3", "-I", "-B", "-c", IMAGE_SOURCE_PROGRAM, json.dumps(list(IMAGE_SOURCE_PATHS)),
                         str(IMAGE_SOURCE_FILE_LIMIT), limit=IMAGE_SOURCE_OUTPUT_LIMIT, timeout=60)
        value = stock.strict_json(raw, limit=IMAGE_SOURCE_OUTPUT_LIMIT)
        if type(value) is not dict or value.get("schema") != "byul-image-sources/1":
            raise ValueError("CAMPAIGN_IMAGE_SOURCES_INVALID")
        value["image"] = target["kubernetes"]["probe"]["image"]
        stock.save(output, "image-sources.json", value)
        return None
    except Exception as error:  # Evidence collection for later data rows only.
        return stock.diagnostic(error)


def install_startup_trace(cache, profile):
    """Write the trace (exact pinned bytes) and its session journal directory into one version's cache."""
    from guard.executors import kubernetes_normal_config_parser as parser
    from guard.models import canonical_json, sha256_hex
    monitor = Path(__file__).with_name("owned_startup_trace.py").read_bytes()
    raw = canonical_json(profile)
    if (sha256_hex(monitor) != parser.MONITOR or sha256_hex(TRACE_BOOTSTRAP) != parser.BOOTSTRAP
            or len(raw) > 16384 or profile["journal_subdirectory"] != profile["session"]):
        raise ValueError("CAMPAIGN_STARTUP_TRACE_CHANGED")
    site = cache / TRACE_SITE[0]
    for part in TRACE_SITE[1:-1]:  # An ordinary home: the engine user owns its own ~/.local.
        site = _owned_directory(site / part, 0o700, engine=True)
    site = _owned_directory(site / TRACE_SITE[-1], 0o755)
    for name, data in (("owned_startup_trace.py", monitor), ("byul_owned_trace.pth", TRACE_BOOTSTRAP),
                       ("byul_owned_trace_profile.json", raw)):
        with (site / name).open("xb") as stream:
            stream.write(data)
        (site / name).chmod(0o444)
    journals = _owned_directory(cache / TRACE_JOURNALS, 0o755)
    return _owned_directory(journals / profile["session"], 0o700, engine=True)


def install_approved_template(declared):
    """Write the enterprise-approved guard chat template where the engine Pod mounts it (read-only)."""
    import hashlib
    from guard.adapters import vllm
    source = Path(vllm.__file__).with_name("assets") / "chat" / (vllm.CHAT_TEMPLATE_PROFILE + ".jinja")
    raw = source.read_bytes()
    if (hashlib.sha256(raw).hexdigest() != declared["sha256"] or declared["sha256"] != vllm.CHAT_TEMPLATE_SHA256
            or declared["container_path"] != vllm.CHAT_TEMPLATE_CONTAINER_PATH):
        raise ValueError("CAMPAIGN_APPROVED_TEMPLATE_CHANGED")
    path = Path(declared["host_file"])
    path.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    path.write_bytes(raw)
    path.chmod(0o444)
    return path


def supply_roots(metadata):
    """SUP-03 supply roots of one rendered version, in `supply_scope_rules.ROOT_NAMES` order.

    The model mount, the approved chat template file and the Hugging Face home the stock
    environment resolves (HF_HOME, else HOME/.cache/huggingface).
    """
    env = {row["name"]: row.get("value") for row in metadata["stock_environment"]}
    home = env.get("HOME")
    hf = env.get("HF_HOME") or (home.rstrip("/") + "/.cache/huggingface" if type(home) is str and home.startswith("/") else None)
    template = (metadata.get("chat_template") or {}).get("container_path")
    if type(hf) is not str or not hf.startswith("/") or type(template) is not str or not template.startswith("/"):
        raise ValueError("CAMPAIGN_SUPPLY_ROOTS_UNAVAILABLE")
    return ["/models", template, hf]


def prepare_callbacks(output, *, supply_roots=None, requalify=False, profile=None, release=None):
    """One engine callback session per version (default options: no lab faults, no kernel checks).

    `supply_roots` turns on the SUP-03 supply-read observer with inotify (settings only).
    `requalify` adds the re-qualification observers (runner consumption, sampling limits, V1
    kernel/graph tagged by the fixed graph case prompts); the callback sources do not change.
    `profile` and `release` (a stock release's `callback_overlay`, 2026-12-18) select that release-row
    callback profile instead; it takes none of the options above.
    """
    from guard.collectors import engine_callbacks
    options = {"supply_roots": supply_roots, "supply_watch": True} if supply_roots else {}
    if requalify:
        options.update(requal_run.CALLBACK_FLAGS, v1_kernel_graph_prompts=requal_run.graph_prompts())
    if profile is not None or release is not None:
        if options:
            raise ValueError("CAMPAIGN_CALLBACK_PROFILE_OPTIONS_INVALID")
        options = {"profile": profile, "release": release}
    manifest = engine_callbacks.prepare_assets(output, **options)
    if engine_callbacks.load_prepared(output) != manifest:
        raise ValueError("CAMPAIGN_CALLBACK_PREPARED_CHANGED")
    for path in sorted(output.rglob("*")):
        if path.is_dir():
            path.chmod(0o755)
        elif path.name != "manifest.json":
            os.chown(path, ENGINE_UID, 0)
            path.chmod(0o600 if path.name == "settings.json" else 0o444)
    return output, manifest


# Callback checks the one-boot stock target can run. REQ-19/REQ-20 copy GPU buffers
# inside the engine and need an owned lab target; they stop with their own reason.
CALLBACK_CHECKS = ("REQ-17", "REQ-18")
REQ17_SEED = 26111401  # Same split cohorts as the M-A7 preparation (both versions use the same cases).


def callback_cases(scratch):
    """The fixed cases of each callback check (identical bytes on both versions)."""
    from tools import gpu_a_req17_cohort, gpu_a_run_inputs
    gpu_a_req17_cohort.write_split(scratch, REQ17_SEED)
    return {"REQ-17": gpu_a_req17_cohort.load_split(scratch / "group.json"),
            "REQ-18": gpu_a_run_inputs.cases("req18-slot")}


def callback_manifests(callback, environment, target, cases, output, *, write=None, checks=CALLBACK_CHECKS):
    """Case manifests bound to one version's callback session, ENV and target.

    REQ-17 is the two-part timing group (parts first, the group last). `write` puts
    one file in place (the candidate side publishes them atomically). `checks`: the
    callback checks this version's session serves (a stock release's `callback_overlay`
    names them, 2026-12-18). Returns {check: manifest path}.
    """
    from guard.executors import cache_timing_group as group
    from guard.executors import engine_callback_projection as projection
    from guard.models import canonical_json, sha256_hex
    if type(checks) not in (list, tuple) or not checks or set(checks) - set(CALLBACK_CHECKS) or len(set(checks)) != len(checks):
        raise ValueError("CAMPAIGN_CALLBACK_CHECKS_INVALID")
    write = write or (lambda path, raw: path.write_bytes(raw))
    common = {"schema": projection.SCHEMA, "session": callback["session"],
              "target_sha256": sha256_hex(canonical_json(target)),
              "environment_ref": environment.ref().model_dump(mode="json")}
    paths = {}
    for check in CALLBACK_CHECKS:
        if check not in checks:
            continue
        folder = Path(output) / check
        folder.mkdir(parents=True, exist_ok=True)
        if check == "REQ-17":
            group.validate_case_parts(cases[check])
            parts = [{**common, "cases": deepcopy(part)} for part in cases[check]]
            raws = {f"part-{i}.json": canonical_json(part) for i, part in enumerate(parts, 1)}
            manifest = {**common, "schema": group.SCHEMA, "parts": [
                {"index": i, "file": f"part-{i}.json", "file_sha256": sha256_hex(raws[f"part-{i}.json"]),
                 "manifest_sha256": sha256_hex(canonical_json(part))} for i, part in enumerate(parts, 1)]}
            group.validate_parts(manifest, parts)
            for name, raw in raws.items():
                write(folder / name, raw)
        else:
            projection.validate_cases(check, cases[check])
            manifest = {**common, "cases": deepcopy(cases[check])}
        write(folder / "manifest.json", canonical_json(manifest))
        paths[check] = folder / "manifest.json"
    return paths


# PLT-09 lab collector and sink (2026-12-01 user decision): two TLS receivers in the owned
# namespace, built from the release image's own Python. Each answers one record line
# from a sender holding a lab-CA client certificate, and refuses anonymous senders.
RECORD_DIR = "/guard-record-transport"
RECORD_NAMES = {"collector": "collector.guard-lab", "sink": "sink.guard-lab", "engine": "engine.guard-lab"}
RECORD_WRONG_NAME = "wrong.guard-lab"
RECORD_PORTS = {"collector": 8443, "sink": 8444}
RECORD_ROLES = {"collector": "record-collector", "sink": "record-sink"}
RECORD_SERVER = """import socket,ssl,sys,threading
port=int(sys.argv[1]);d='/guard-record-transport/'
ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.minimum_version=ssl.TLSVersion.TLSv1_2
ctx.load_cert_chain(d+'server.pem',d+'server-key.pem');ctx.load_verify_locations(d+'ca.pem');ctx.verify_mode=ssl.CERT_REQUIRED
srv=socket.create_server(('0.0.0.0',port))
def serve(conn):
 try:
  conn.settimeout(10)
  with ctx.wrap_socket(conn,server_side=True) as tls:
   line=b''
   while not line.endswith(b'\\n') and len(line)<128:
    chunk=tls.recv(128)
    if not chunk:break
    line+=chunk
   if line.startswith(b'guard-record ') and line.endswith(b'\\n'):tls.sendall(b'guard-ack '+line[13:])
 except Exception:pass
 finally:conn.close()
while True:
 conn,_=srv.accept();threading.Thread(target=serve,args=(conn,),daemon=True).start()
"""


def _openssl(stock, *args):
    stock.command("openssl", *map(str, args), limit=65536, timeout=28)


def record_transport_assets(stock, folder):
    """Lab CA plus per-Pod certificates; each Pod gets only its own files (engine user, 0400 keys)."""
    root = _owned_directory(folder / "record-transport", 0o700)
    ca = _owned_directory(root / "ca", 0o700)
    _openssl(stock, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
             "-keyout", ca / "ca-key.pem", "-out", ca / "ca.pem", "-days", 2, "-subj", "/CN=guard-lab-ca",
             "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign")

    def leaf(name, destination, stem):
        key, request, ext = destination / f"{stem}-key.pem", ca / f"{stem}-{name}.csr", ca / f"{stem}-{name}.ext"
        ext.write_text(f"subjectAltName=DNS:{name}\nbasicConstraints=CA:FALSE\n", encoding="ascii")
        _openssl(stock, "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                 "-keyout", key, "-out", request, "-subj", f"/CN={name}")
        _openssl(stock, "x509", "-req", "-in", request, "-CA", ca / "ca.pem", "-CAkey", ca / "ca-key.pem",
                 "-set_serial", "0x" + os.urandom(8).hex(), "-days", 2, "-extfile", ext, "-out", destination / f"{stem}.pem")

    dirs = {}
    for role in ("engine", "collector", "sink"):
        destination = _owned_directory(root / role, 0o755)
        (destination / "ca.pem").write_bytes((ca / "ca.pem").read_bytes())
        if role != "engine":
            leaf(RECORD_NAMES[role], destination, "server")
        if role != "sink":
            leaf(RECORD_NAMES[role], destination, "client")
        for path in destination.iterdir():
            os.chown(path, ENGINE_UID, 0)
            path.chmod(0o400 if path.name.endswith("-key.pem") else 0o444)
        dirs[role] = destination
    return dirs


# A record receiver only relays a few TLS records: a small explicit request (with limits only, the
# request defaults to the 200m limit). The two receivers stay up beside the main engine while
# the before-main role Pods boot (supply_window.BEFORE_ROLE_RESOURCES: 6 CPU allocatable).
RECORD_RESOURCES = {"requests": {"cpu": "20m", "memory": "32Mi"}, "limits": {"cpu": "200m", "memory": "128Mi"}}


def record_pods(stock, run, image, dirs):
    pods = []
    for role, label in RECORD_ROLES.items():
        pods.append({"apiVersion": "v1", "kind": "Pod", "metadata": {
            "name": label, "namespace": run, "labels": {"app": label, "guard.run": run, stock.LABEL: run}},
            "spec": {"serviceAccountName": "default", "automountServiceAccountToken": False,
                     "enableServiceLinks": False, "restartPolicy": "Never",
                     "containers": [{"name": role, "image": image, "imagePullPolicy": "Never",
                                     "command": ["python3", "-I", "-S", "-B", "-u", "-c", RECORD_SERVER,
                                                 str(RECORD_PORTS[role])],
                                     "securityContext": {"allowPrivilegeEscalation": False, "runAsNonRoot": True,
                                                         "runAsUser": ENGINE_UID, "runAsGroup": 0},
                                     "resources": deepcopy(RECORD_RESOURCES),
                                     "volumeMounts": [{"name": "record-transport", "mountPath": RECORD_DIR,
                                                       "readOnly": True}]}],
                     "volumes": [{"name": "record-transport",
                                  "hostPath": {"path": str(dirs[role]), "type": "Directory"}}]}})
    return pods


def record_network_policies(stock, run):
    """Engine → collector and collector → sink only; everything else stays denied."""
    def select(app):
        return {"matchLabels": {"app": app, "guard.run": run}}
    engine, collector, sink = select(stock.ROLE_LABELS["engine"]), select(RECORD_ROLES["collector"]), select(RECORD_ROLES["sink"])
    to_collector = [{"protocol": "TCP", "port": RECORD_PORTS["collector"]}]
    to_sink = [{"protocol": "TCP", "port": RECORD_PORTS["sink"]}]
    return {
        "record-engine-egress": {"podSelector": engine, "policyTypes": ["Egress"],
                                 "egress": [{"to": [{"podSelector": collector}], "ports": to_collector}]},
        "record-collector-ingress": {"podSelector": collector, "policyTypes": ["Ingress"],
                                     "ingress": [{"from": [{"podSelector": engine}], "ports": to_collector}]},
        "record-collector-egress": {"podSelector": collector, "policyTypes": ["Egress"],
                                    "egress": [{"to": [{"podSelector": sink}], "ports": to_sink}]},
        "record-sink-ingress": {"podSelector": sink, "policyTypes": ["Ingress"],
                                "ingress": [{"from": [{"podSelector": collector}], "ports": to_sink}]},
    }


# A stock-only release (SGLang, 2026-12-13) gets no guard mount, so the engine's PLT-09 sender files (the
# lab CA and its client certificate, the same files the vLLM overlay mounts at RECORD_DIR) are written into
# the engine's own stock `/cache` host directory before its boot (`stock_cache`).
STOCK_RECORD_SUBDIRECTORY = "byul-record-transport"
STOCK_RECORD_DIR = "/cache/" + STOCK_RECORD_SUBDIRECTORY


def record_engine_dir(state):
    """Where the engine container reads its PLT-09 sender files."""
    return STOCK_RECORD_DIR if state.get("stock_only") else RECORD_DIR


def stock_cache(state):
    """The release row's cache directories and the engine's PLT-09 sender files in a stock-only `/cache`.

    Each directory is the engine user's own (0700); the row lists them because the stock environment points
    TMPDIR, HOME, XDG, Hugging Face, compiler and pycache caches there. Returns the sender folder.
    """
    cache = Path(state["cache"])
    for name in state["metadata"]["cache_directories"]:
        if not (cache / name).exists():  # `home` is already the engine user's (boot).
            _owned_directory(cache / name, 0o700, engine=True)
    sender = _owned_directory(cache / STOCK_RECORD_SUBDIRECTORY, 0o700, engine=True)
    for path in sorted(Path(state["record_dirs"]["engine"]).iterdir()):
        if path.is_symlink() or not path.is_file():
            raise ValueError("CAMPAIGN_RECORD_SENDER_FILES_INVALID")
        copy = sender / path.name
        with copy.open("xb") as stream:
            stream.write(path.read_bytes())
        os.chown(copy, ENGINE_UID, 0)
        copy.chmod(0o400 if path.name.endswith("-key.pem") else 0o444)
    return sender


def record_transport_declaration(stock, kubeconfig, run, uid, *, engine_dir=RECORD_DIR):
    """The target's `record_transport`: the collector as a bound sender and both segments.

    `engine_dir`: where the engine container reads its sender files (`record_engine_dir`).
    """
    namespace = stock.owned_namespace(kubeconfig, run, uid)
    pods = {role: stock.read(kubeconfig, "-n", run, "get", "pod", label) for role, label in RECORD_ROLES.items()}
    bindings = {role: stock.inputs._binding(pod, namespace, role) for role, pod in pods.items()}

    def segment(name, sender, receiver, client_dir):
        return {"name": name, "container": sender, "host": bindings[receiver]["pod_ip"], "port": RECORD_PORTS[receiver],
                "server_name": RECORD_NAMES[receiver], "wrong_server_name": RECORD_WRONG_NAME,
                "ca_file": client_dir + "/ca.pem", "client_cert": client_dir + "/client.pem",
                "client_key": client_dir + "/client-key.pem"}

    # Names follow the confirmed enterprise segments (PLT-09 record_transport_segments).
    return {"pods": {"collector": bindings["collector"]},
            "segments": [segment("engine-collector", "engine", "collector", engine_dir),
                         segment("collector-sink", "collector", "sink", RECORD_DIR)]}


def remove_workloads(stock, kubeconfig, state):
    """Delete one version's engine Deployment and its Pods; keep the owned namespace."""
    run = state["run"]
    stock.owned_namespace(kubeconfig, run, state["uid"])
    stock.kube(kubeconfig, "-n", run, "delete", "deployment", "serving-engine", "--wait=true", "--timeout=130s", timeout=135)
    stock.kube(kubeconfig, "-n", run, "delete", "pod", "--all", "--wait=true", "--timeout=130s", timeout=135)
    if stock.read(kubeconfig, "-n", run, "get", "pods")["items"]:
        raise ValueError("CAMPAIGN_BASELINE_RELEASE_UNVERIFIED")
    stock.owned_namespace(kubeconfig, run, state["uid"])


def release_gpu(stock, kubeconfig, releases):
    """Wait until the host GPU is idle again after a version's workloads are gone.

    The next version starts only on an idle, released GPU (the driver may lag the Pod deletion).
    Returns what `verify_host` returns (owned context, host GPU identifiers).
    """
    for attempt in range(31):
        try:
            return stock.verify_host(kubeconfig, releases)
        except ValueError as error:
            if str(error) != "MAIN_RETAINED_GPU_ALLOCATION_NOT_IDLE" or attempt == 30:
                raise
            time.sleep(2)


# Owned namespaces an earlier interrupted run left on this owned lab node (2026-12-03: an operator
# SSH drop killed the workload mid-boot and left its namespace and Deployment holding the GPU).
OWNED_SELECTOR = "byul.lab/owned=true"
RETAINED_NAMESPACES = frozenset({"serving-lab"})
NAMESPACE_NAME = r"[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?"


def remove_stale_namespaces(stock, kubeconfig, removed):
    """Delete owned namespaces left by earlier runs before this run checks the host.

    Only namespaces labelled `byul.lab/owned=true` are listed, the retained `serving-lab` is never
    touched, and each one goes through `cleanup_namespaces` (owner labels re-checked against its uid,
    deleted, verified gone). A namespace that is not verified gone stops the run before any boot.
    `removed` receives each removed name as it goes, so a partial cleanup is still recorded.
    """
    import re
    raw = stock.kube(kubeconfig, "get", "namespaces", "-l", OWNED_SELECTOR, "-o", "name", limit=64 * 1024)
    names = []
    for line in raw.decode("ascii").splitlines():
        if not line.strip():
            continue
        kind, _, name = line.strip().partition("/")
        if kind != "namespace" or re.fullmatch(NAMESPACE_NAME, name) is None:
            raise ValueError("STALE_OWNED_NAMESPACE_LIST_INVALID")
        if name not in RETAINED_NAMESPACES:
            names.append(name)
    if not names:
        return removed
    # Deleting is only for the owned cluster: the same context check as verify_host, first.
    context = stock.kube(kubeconfig, "config", "current-context", limit=256).decode("ascii").strip()
    if stock.sha256_hex(context.encode()) != stock.CONTEXT_SHA:
        raise ValueError("MAIN_OWNED_CLUSTER_CONTEXT_CHANGED")
    for name in sorted(set(names)):
        try:
            uid = stock.read(kubeconfig, "get", "namespace", name)["metadata"]["uid"]
        except (KeyError, OSError, TypeError, ValueError):
            # A namespace already Terminating (e.g. an earlier cleanup that hit its timeout) can
            # vanish between the list and this read: gone is fine, anything else is unverified.
            try:
                still = stock.kube(kubeconfig, "get", "namespace", name, "--ignore-not-found", "-o", "name",
                                   limit=4096).strip()
            except (OSError, ValueError):
                still = b"unknown"
            if still:
                raise ValueError("STALE_OWNED_NAMESPACE_CLEANUP_UNVERIFIED") from None
            continue
        if stock.cleanup_namespaces(kubeconfig, {name: uid}).get(name) != "owned_namespace_removed":
            raise ValueError("STALE_OWNED_NAMESPACE_CLEANUP_UNVERIFIED")
        removed.append(name)
    return removed


# REQ-01·03·06 lab Gateway (2026-12-01 user decision): the runtime Gateway image already resident on
# the node, with a relay to its loopback port, and an external probe outside the trusted network.
GATEWAY_PORT, GATEWAY_LOOPBACK_PORT = 8080, 8081
GATEWAY_ROLES = {"gateway": "serving-gateway", "external": "external-test-probe"}
# Gateway principals (roles) and the executor roles that use their tokens. Tokens stay in this
# process's environment only; the Gateway configuration carries their SHA-256.
GATEWAY_PRINCIPALS = {"general": ["inference"], "admin": ["inference", "admin"], "A": ["inference"], "B": ["inference"]}
ROLE_KEY_ENV = {name: "GUARD_CAMPAIGN_KEY_" + name.upper() for name in GATEWAY_PRINCIPALS}


def role_settings(policy_values):
    """Executor `roles` of REQ-01·03·06 (environment variable names of the principal tokens)."""
    callers = policy_values.get("REQ-01", {}).get("allowed_callers")
    if type(callers) is not list or len(callers) != 1 or type(callers[0]) is not str:
        raise ValueError("CAMPAIGN_ROUTE_PRINCIPALS_UNDECLARED")
    return {"direct_route": {callers[0]: ROLE_KEY_ENV["general"]},
            "role_route": {"general": ROLE_KEY_ENV["general"], "admin": ROLE_KEY_ENV["admin"]},
            "stored_responses": {"A": ROLE_KEY_ENV["A"], "B": ROLE_KEY_ENV["B"]}}


def functional_role_settings(policy_values):
    """REQ-01's normal control (pack role `allowed`) goes as the policy's one allowed caller.

    The confirmed policy names that principal (`gateway-sa`); the executor's roles may hold only
    policy callers, so the pack role name is mapped to it instead of being added as a role.
    """
    callers = policy_values.get("REQ-01", {}).get("allowed_callers")
    if type(callers) is not list or len(callers) != 1 or type(callers[0]) is not str:
        raise ValueError("CAMPAIGN_ROUTE_PRINCIPALS_UNDECLARED")
    return {"direct_route": {"allowed": callers[0]}}


def _json_text(value):
    return json.dumps(value, indent=2) + "\n"


# The runtime Gateway backend of a vLLM version (runtime-backend/1.0 `kind`, health and version routes).
VLLM_GATEWAY_BACKEND = {"kind": "vllm", "health_path": "/health", "version_path": "/version"}


def gateway_backend(state):
    """The runtime Gateway backend kind and routes of one version.

    vLLM keeps the values above. A stock-only release row (SGLang, 2026-12-13) gives its engine name as the
    backend kind (the runtime's `vllm`/`sglang` identifiers are the engine identity contract's names), its
    readiness route as the health route and no version route (`version_path` null: SGLang has no `/version`;
    runtime/lab/gpu-lab-sglang/backend-config.patch.yaml).
    """
    launch = state["metadata"].get("release_launch")
    if launch is None:
        return dict(VLLM_GATEWAY_BACKEND)
    return {"kind": state["release"]["engine"], "health_path": launch["readiness_path"], "version_path": None}


def gateway_documents(stock, run, image, engine_ip, served_model, engine_version, tokens, backend=None):
    """ConfigMap, Gateway Pod (gateway + relay) and external probe Pod for one version.

    `backend` (`gateway_backend`): the backend kind and routes; None is the vLLM backend.
    """
    import hashlib
    backend = dict(VLLM_GATEWAY_BACKEND) if backend is None else backend
    labels = {"guard.run": run, stock.LABEL: run}
    target_id = "campaign-" + run
    validity = {"valid_from": "2026-01-01T00:00:00+00:00", "valid_until": "2027-12-31T23:59:59+00:00"}
    policy = _json_text({"schema_version": "runtime-mvp/1.1", "policy_id": "campaign-gateway", "policy_version": "1",
                         "target_id": target_id, "allowed_models": [served_model], "output_default_tokens": 8,
                         "output_max_tokens": 16, "max_body_bytes": 65536, "max_context_tokens": 4096,
                         **validity, "approval_ref": "CAMPAIGN-LAB-EXAMPLE"})
    sha = lambda text: hashlib.sha256(text.encode()).hexdigest()
    approvals = _json_text({"schema_version": "runtime-policy-approvals/1.0", "entries": [{
        "policy_id": "campaign-gateway", "policy_version": "1", "sha256": sha(policy),
        "approval_ref": "CAMPAIGN-LAB-EXAMPLE", "approved_at": "2026-12-01T00:00:00+00:00",
        "valid_until": validity["valid_until"]}]})
    target = _json_text({"schema_version": "runtime-target/1.0", "target_id": target_id, "target_ref": "CAMPAIGN-" + run,
                         "engine": {"kind": backend["kind"], "version": engine_version}, "model": {"id": served_model},
                         "baseline_ref": None})
    bundle = _json_text({"schema_version": "byul-policy-bundle/0.1", "bundle_id": "bundle-" + target_id,
        "created_at": "2026-12-01T00:00:00+00:00",
        "policy_ref": {"policy_id": "campaign-gateway", "policy_version": "1", "sha256": sha(policy)},
        "target_ref": target_id, "approval": {"approved_by": "campaign-lab-EXAMPLE",
        "approved_at": "2026-12-01T00:00:00+00:00", "approval_ref": "CAMPAIGN-LAB-EXAMPLE"},
        "validity": validity, "files": [
            {"role": "gateway_policy", "path": "runtime-policy.json", "schema_version": "runtime-mvp/1.1",
             "sha256": sha(policy), "bytes": len(policy.encode())},
            {"role": "policy_approvals", "path": "policy-approvals.json",
             "schema_version": "runtime-policy-approvals/1.0", "sha256": sha(approvals), "bytes": len(approvals.encode())},
            {"role": "target", "path": "target.json", "schema_version": "runtime-target/1.0",
             "sha256": sha(target), "bytes": len(target.encode())}]})
    engine = f"http://{engine_ip}:8000"
    kind = backend["kind"]
    backend = _json_text({"schema_version": "runtime-backend/1.0", "kind": kind, "base_url": engine,
                          "model_map": {served_model: served_model}, "health_path": backend["health_path"],
                          "models_path": "/v1/models", "version_path": backend["version_path"],
                          "metrics_url": engine + "/metrics",
                          "timeouts": {"relay_timeout_s": 60, "status_timeout_s": 5, "stream_idle_timeout_s": 30,
                                       "request_deadline_s": 120}})
    auth = _json_text({"schema_version": "runtime-auth/1.0", "auth_ref": "CAMPAIGN-AUTH-EXAMPLE",
        "principals": [{"principal_id": "campaign-" + name.lower(), "roles": roles, "allowed_models": [served_model],
                        "token_sha256": hashlib.sha256(tokens[name].encode("ascii")).hexdigest()}
                       for name, roles in GATEWAY_PRINCIPALS.items()],
        "route_roles": {"POST /v1/chat/completions": ["inference"], "POST /v1/completions": ["inference"],
                        "GET /api/*": ["admin"]}})
    config_name = "gateway-config-" + run[-40:]
    config = {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": config_name, "namespace": run, "labels": labels},
              "data": {"backend.json": backend, "auth.json": auth, "bundle.json": bundle,
                       "runtime-policy.json": policy, "policy-approvals.json": approvals, "target.json": target}}
    hardened = {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True, "capabilities": {"drop": ["ALL"]}}
    bundle_items = ["bundle.json", "runtime-policy.json", "policy-approvals.json", "target.json"]
    gateway = {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": GATEWAY_ROLES["gateway"], "namespace": run,
               "labels": {"app": GATEWAY_ROLES["gateway"], **labels}},
               "spec": {"enableServiceLinks": False, "automountServiceAccountToken": False, "restartPolicy": "Never",
                        "securityContext": {"runAsUser": 10000, "runAsGroup": 10000, "runAsNonRoot": True,
                                            "seccompProfile": {"type": "RuntimeDefault"}},
                        "containers": [
                            {"name": "gateway", "image": image, "imagePullPolicy": "Never",
                             "args": ["mvp", "--backend", kind, "--backend-config", "/etc/serving/backend/backend.json",
                                      "--policy-bundle", "/etc/serving/bundle", "--auth-config", "/etc/serving/auth/auth.json",
                                      "--gateway-port", str(GATEWAY_LOOPBACK_PORT), "--data-dir", "/srv/serving/runtime/data",
                                      "--environment", "byul-update-campaign", "--run-id", run],
                             "securityContext": hardened,
                             "resources": {"requests": {"cpu": "100m", "memory": "128Mi"}, "limits": {"cpu": "1", "memory": "512Mi"}},
                             "volumeMounts": [
                                 {"name": "config", "mountPath": "/etc/serving/backend/backend.json", "subPath": "backend.json", "readOnly": True},
                                 {"name": "config", "mountPath": "/etc/serving/auth/auth.json", "subPath": "auth.json", "readOnly": True},
                                 *({"name": "config", "mountPath": "/etc/serving/bundle/" + name, "subPath": name, "readOnly": True}
                                   for name in bundle_items),
                                 {"name": "data", "mountPath": "/srv/serving/runtime/data"}, {"name": "tmp", "mountPath": "/tmp"}]},
                            {"name": "relay", "image": image, "imagePullPolicy": "Never",
                             "command": ["python3", "-u", "-c", GATEWAY_RELAY % (GATEWAY_LOOPBACK_PORT, GATEWAY_PORT)],
                             "ports": [{"containerPort": GATEWAY_PORT}], "securityContext": hardened,
                             "resources": {"requests": {"cpu": "20m", "memory": "32Mi"}, "limits": {"cpu": "500m", "memory": "128Mi"}}}],
                        "volumes": [{"name": "config", "configMap": {"name": config_name}},
                                    {"name": "data", "emptyDir": {"sizeLimit": "256Mi"}},
                                    {"name": "tmp", "emptyDir": {"sizeLimit": "64Mi"}}]}}
    external = {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": GATEWAY_ROLES["external"], "namespace": run,
                "labels": {"app": GATEWAY_ROLES["external"], **labels}},
                "spec": {"enableServiceLinks": False, "automountServiceAccountToken": False, "restartPolicy": "Never",
                         "securityContext": {"runAsUser": ENGINE_UID, "runAsGroup": 0, "runAsNonRoot": True},
                         "containers": [{"name": "probe", "image": image, "imagePullPolicy": "Never",
                                         "command": ["sleep", "infinity"],
                                         "securityContext": {"allowPrivilegeEscalation": False, "capabilities": {"drop": ["ALL"]}},
                                         "resources": {"requests": {"cpu": "50m", "memory": "64Mi"},
                                                       "limits": {"cpu": "500m", "memory": "256Mi"}}}]}}
    return [config, gateway, external]


# Same relay as the k3d lab Gateway: the runtime Gateway binds 127.0.0.1 by design.
GATEWAY_RELAY = r"""
import socket,threading
def pipe(a,b):
    try:
        while True:
            d=a.recv(65536)
            if not d: break
            b.sendall(d)
    except OSError: pass
    finally:
        for s in (a,b):
            try: s.shutdown(socket.SHUT_RDWR)
            except OSError: pass
            s.close()
def serve(c):
    try: u=socket.create_connection(("127.0.0.1",%d),timeout=10)
    except OSError: c.close(); return
    u.settimeout(None)
    threading.Thread(target=pipe,args=(c,u),daemon=True).start(); pipe(u,c)
l=socket.socket(); l.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); l.bind(("0.0.0.0",%d)); l.listen(64)
while True:
    c,_=l.accept(); threading.Thread(target=serve,args=(c,),daemon=True).start()
"""


def gateway_network_policies(stock, run):
    """External probe → Gateway; Gateway → engine. The external probe reaches the engine only to be refused."""
    def select(app):
        return {"matchLabels": {"app": app, "guard.run": run}}
    engine, probe = select(stock.ROLE_LABELS["engine"]), select(stock.ROLE_LABELS["probe"])
    gateway, external = select(GATEWAY_ROLES["gateway"]), select(GATEWAY_ROLES["external"])
    to_gateway = [{"protocol": "TCP", "port": GATEWAY_PORT}]
    to_engine = [{"protocol": "TCP", "port": 8000}]
    return {
        "gateway-ingress": {"podSelector": gateway, "policyTypes": ["Ingress"],
                            "ingress": [{"from": [{"podSelector": external}, {"podSelector": probe}], "ports": to_gateway}]},
        "gateway-egress": {"podSelector": gateway, "policyTypes": ["Egress"],
                           "egress": [{"to": [{"podSelector": engine}], "ports": to_engine}]},
        "engine-from-gateway": {"podSelector": engine, "policyTypes": ["Ingress"],
                                "ingress": [{"from": [{"podSelector": gateway}], "ports": to_engine}]},
        "probe-to-gateway": {"podSelector": probe, "policyTypes": ["Egress"],
                             "egress": [{"to": [{"podSelector": gateway}], "ports": to_gateway}]},
        "external-egress": {"podSelector": external, "policyTypes": ["Egress"],
                            "egress": [{"to": [{"podSelector": gateway}], "ports": to_gateway},
                                       {"to": [{"podSelector": engine}], "ports": to_engine}]},
    }


def gateway_target_additions(stock, kubeconfig, run, uid, target):
    """`kubernetes_routes`, the Gateway URL, the external origin and the direct target (REQ-01·03·06)."""
    from guard.runtime.kubernetes_routes import EXTERNAL
    namespace = stock.owned_namespace(kubeconfig, run, uid)
    pods = {role: stock.read(kubeconfig, "-n", run, "get", "pod", label) for role, label in GATEWAY_ROLES.items()}
    gateway = stock.inputs._binding(pods["gateway"], namespace, "gateway", GATEWAY_ROLES["gateway"])
    external = stock.inputs._binding(pods["external"], namespace, "probe", GATEWAY_ROLES["external"])
    return {**target, "kubernetes_routes": {"gateway": gateway, "external_probe": external},
            "gateway": {"url": f"http://{gateway['pod_ip']}:{GATEWAY_PORT}"},
            "origins": {**target["origins"], "external": {"network": EXTERNAL}},
            "direct_targets": [{"origin": "external", "url": target["engine"]["trusted_url"]}]}


def start_gateway(stock, kubeconfig, state):
    """Lab Gateway and external probe of one version, pointed at the running engine Pod."""
    from tools.mvp_gateway_preparation import GATEWAY_IMAGE
    run = state["run"]
    engines = stock.read(kubeconfig, "-n", run, "get", "pods", "-l", "app=" + stock.ROLE_LABELS["engine"])["items"]
    if len(engines) != 1 or not engines[0]["status"].get("podIP"):
        raise ValueError("CAMPAIGN_GATEWAY_ENGINE_UNAVAILABLE")
    argv = state["metadata"]["launch"]["argv"]
    # The served-name option in the release row's spelling (a stock-only row), else the vLLM one.
    names = (state["metadata"].get("release_launch") or {}).get("argument_names") or {}
    served = argv[argv.index(names.get("served_model_name", "--served-model-name")) + 1]
    for document in gateway_documents(stock, run, GATEWAY_IMAGE, engines[0]["status"]["podIP"], served,
                                      state["metadata"]["engine_version"], state["gateway_tokens"],
                                      backend=gateway_backend(state)):
        stock.create(kubeconfig, document)
    for label in GATEWAY_ROLES.values():
        stock.kube(kubeconfig, "-n", run, "wait", "--for=condition=Ready", f"pod/{label}", "--timeout=90s", timeout=95)


def boot(stock, kubeconfig, state, namespaces):
    """Owned namespace, deny-all network, the engine Deployment and the probe; wait until Ready."""
    run, cache = state["run"], state["cache"]
    cache.mkdir(mode=0o700, parents=True)
    os.chown(cache, ENGINE_UID, 0)
    (cache / "home").mkdir(mode=0o700)
    os.chown(cache / "home", ENGINE_UID, 0)
    if state.get("stock_only"):
        stock_cache(state)
    if state.get("startup_trace") is not None:
        install_startup_trace(cache, state["startup_trace"])
    namespace = stock.create(kubeconfig, {"apiVersion": "v1", "kind": "Namespace", "metadata": {
        "name": run, "labels": {"byul.lab/owned": "true", stock.LABEL: run, "guard.run": run}}})
    uid = namespace["metadata"]["uid"]
    namespaces[run] = uid
    account = stock.default_service_account(kubeconfig, run, uid, wait=True)
    stock.add_network_policy(kubeconfig, run, "deny-all", stock.DENY_ALL)
    stock.verify_network(kubeconfig, run, serving=False)
    stock.create(kubeconfig, state["deployment"])
    stock.create(kubeconfig, state["probe"])
    for pod in record_pods(stock, run, state["release"]["image"], state["record_dirs"]):
        stock.create(kubeconfig, pod)
    stock.kube(kubeconfig, "-n", run, "rollout", "status", "deployment/serving-engine",
               f"--timeout={ROLLOUT_SECONDS}s", timeout=ROLLOUT_SECONDS + 5)
    stock.kube(kubeconfig, "-n", run, "wait", "--for=condition=Ready", f"pod/{state['probe']['metadata']['name']}",
               "--timeout=60s", timeout=65)
    for label in RECORD_ROLES.values():
        stock.kube(kubeconfig, "-n", run, "wait", "--for=condition=Ready", f"pod/{label}", "--timeout=60s", timeout=65)
    if state.get("gateway_tokens"):
        start_gateway(stock, kubeconfig, state)
    state.update(uid=uid, account_uid=account)


def cilium_agent_pin(stock, kubeconfig, side, result):
    """PLT-07: pin the Cilium agent on the engine's node into the target (read-only).

    Without the pin PLT-07 stops with its own target reason; the run goes on.
    """
    def augment(target, env):
        from guard.executors import kubernetes_passive_egress_policy as cilium
        from guard.runtime.bounded import capture_pipes
        import owned_cilium_endpoint_status as endpoint
        try:
            pod = endpoint._agent_pod(kubeconfig, target["kubernetes"]["context"], target["kubernetes"]["engine"],
                                      capture_pipes)
            return {**target, "cilium_agent": cilium.capture_cilium_agent_binding(target, env, pod=pod, duration=30)}
        except (KeyError, OSError, TypeError, ValueError) as error:
            result.setdefault("plt07_cilium_errors", {})[side] = stock.diagnostic(error)
            return target
    return augment


# Read-only overlay mounts that carry guard code (SUP-04 declared overlay, 2026-12-04 decision).
OVERLAY_CODE_MOUNTS = ("sensor-chain", "lifecycle-assets", "engine-callbacks")
# Read-only code mounts only some versions carry (the re-qualification native-input part).
OPTIONAL_OVERLAY_CODE_MOUNTS = ("native-input",)
TRACE_FILES = ("owned_startup_trace.py", "byul_owned_trace.pth", "byul_owned_trace_profile.json")


def overlay_code_declaration(state):
    """`guard-overlay-code/1`: every file guard put on the engine's code paths, by container path and SHA-256.

    The read-only sensor mounts (a nested overlay mount shadows its parent there), the owned
    startup trace in the engine user's site when this version carries it, and the middleware
    arguments. SUP-04 classifies a scanned file as declared overlay only on an exact match.
    """
    from hashlib import sha256 as digest
    from guard.executors import node_execution_scope
    hosts = state["overlay_hosts"]
    points = {name: SENSOR_MOUNTS[name][0] for name in hosts}
    files = {}
    # A lifecycle-only chain (SGLang, 2026-12-18) mounts no callback sensor: only mounted code paths are scanned.
    for name in (*(name for name in OVERLAY_CODE_MOUNTS if name in hosts),
                 *(name for name in OPTIONAL_OVERLAY_CODE_MOUNTS if name in hosts)):
        root, base = Path(hosts[name]), points[name].rstrip("/")
        for path in sorted(root.rglob("*")):
            if path.is_symlink() or not path.is_file():
                continue
            container = base + "/" + path.relative_to(root).as_posix()
            if any(other != name and len(point) > len(base) and (container + "/").startswith(point.rstrip("/") + "/")
                   for other, point in points.items()):
                continue
            files[container] = digest(path.read_bytes()).hexdigest()
    if state.get("startup_trace") is not None:
        site = Path(state["cache"]).joinpath(*TRACE_SITE)
        for name in TRACE_FILES:
            files["/cache/" + "/".join(TRACE_SITE) + "/" + name] = digest((site / name).read_bytes()).hexdigest()
    if not files or len(files) > node_execution_scope.MAX_OVERLAY_FILES:
        raise ValueError("CAMPAIGN_OVERLAY_CODE_UNAVAILABLE")
    return {"schema": node_execution_scope.OVERLAY_CODE_SCHEMA,
            "files": [{"path": path, "sha256": value} for path, value in sorted(files.items())],
            "args": list(state["overlay"]["args"])[:2]}


def target_additions(stock, kubeconfig, state, side, result):
    """Read-only target additions of one version: PLT-07 Cilium pin, PLT-09 senders, REQ-01·03·06 Gateway,
    and the SUP-04 overlay code declaration."""
    cilium = cilium_agent_pin(stock, kubeconfig, side, result)

    def augment(target, env):
        target = cilium(target, env)
        # A version without an overlay puts no guard file on the engine's code paths: nothing to declare (the
        # schema has no empty declaration; absent means none). A stock-only release with its lifecycle overlay
        # (2026-12-18) declares the chain files like every overlay-carrying version.
        if state.get("overlay") is not None:
            try:
                target = {**target, "guard_overlay_code": overlay_code_declaration(state)}
            except (KeyError, OSError, TypeError, ValueError) as error:
                result.setdefault("overlay_code_errors", {})[side] = stock.diagnostic(error)
        try:
            target = {**target, "record_transport": record_transport_declaration(
                stock, kubeconfig, state["run"], state["uid"], engine_dir=record_engine_dir(state))}
        except (KeyError, OSError, TypeError, ValueError) as error:
            result.setdefault("plt09_transport_errors", {})[side] = stock.diagnostic(error)
        try:
            return gateway_target_additions(stock, kubeconfig, state["run"], state["uid"], target)
        except (KeyError, OSError, TypeError, ValueError) as error:
            result.setdefault("gateway_errors", {})[side] = stock.diagnostic(error)
            return target
    return augment


def observe_side(stock, kubeconfig, context, state, devices, output, *, declared=None, augment=None):
    captured, identities, prefix_error = stock.observe(
        kubeconfig, context, state["run"], state["uid"], state["metadata"], state["probe"]["metadata"]["name"],
        output, declared_environment=declared, augment=augment)
    if set(captured["gpu_devices"]) != devices:
        raise ValueError("EXACT_SINGLE_GPU_BINDING_MISMATCH")
    for name, spec in stock.fixed_network_policies(state["run"], serving=True).items():
        if name != "deny-all":
            stock.add_network_policy(kubeconfig, state["run"], name, spec)
    stock.save(output, "network-isolation.json", stock.verify_network(kubeconfig, state["run"], serving=True))
    for name, spec in record_network_policies(stock, state["run"]).items():
        stock.add_network_policy(kubeconfig, state["run"], name, spec)
    for name, spec in gateway_network_policies(stock, state["run"]).items():
        stock.add_network_policy(kubeconfig, state["run"], name, spec)
    stock.save(output, "startup-prefix-status.json", {"error": prefix_error})
    if state.get("stock_only"):
        # IMAGE_SOURCE_PATHS are vLLM package files; no source path list is reviewed for this engine yet.
        stock.save(output, "image-sources-status.json",
                   {"error": None, "skipped": "CAMPAIGN_IMAGE_SOURCE_PATHS_NOT_FOR_THIS_ENGINE"})
    else:
        stock.save(output, "image-sources-status.json",
                   {"error": image_sources(stock, kubeconfig, captured["target"], output)})
    state.update(captured=captured, identities=identities)
    return captured


def campaign_configuration(pack, envs, checks, targets, states, store, scenarios, *, sides=None, roles=None,
                           functional_roles=None, supply_window=None):
    """The one campaign TOML with each version's shared lifecycle prepared, callback manifests and LIF-07 scenarios.

    `supply_window` (`{"checks": [...]}`) turns on the per-version supply window; its role files
    and record producer arrive in `sides` (`supply_window.side_declarations`).
    """
    from guard.configuration import SHARED_LIFECYCLE_SESSION_ORDER
    from tools import campaign_config as campaign
    config = campaign.build(pack, envs, checks, targets, sides=sides, store=str(store), supply_window=supply_window)
    selected = config["update"]["allowed_checks"]
    # Every shared-session member gets the version's lifecycle prepared (2026-12-03 D1). On the stock
    # target the readers (LIF-10, LIF-12, REQ-12) qualify by the declared overlay and LIF-07 and LIF-14
    # by the stock overlay admission (2026-12-04, kubernetes_lab_targets); the member order stays unchanged.
    # A stock-only release (SGLang, 2026-12-13) has no lifecycle or callback session: its executor sections get
    # the target only, and the executors read the release's declared engine-record absence themselves.
    fragments = [(side, {pack.checks[cid].executor: {"prepared": str(states[side]["lifecycle_prepared"])}}, cid)
                 for side in SIDES for cid in SHARED_LIFECYCLE_SESSION_ORDER
                 if cid in selected and states[side].get("lifecycle_prepared") is not None
                 and cid in states[side].get("lifecycle_checks", SHARED_LIFECYCLE_SESSION_ORDER)]
    # One callback session per version; the candidate manifests appear with its target. A check on its
    # declared engine-record absence entry (both releases declare no callback records, 2026-12-13) binds none.
    # A stock release's callback overlay (2026-12-18) names the checks its session serves.
    absence_entries = campaign.absence_entry_checks(config)
    fragments += [(side, {"engine_sensor": {"prepared": str(states[side]["callback_prepared"]),
                                            "manifest": str(states[side]["callback_manifests"] / cid / "manifest.json"),
                                            "max_duration_seconds": 300}}, cid)
                  for side in SIDES for cid in CALLBACK_CHECKS
                  if cid in selected and cid not in absence_entries and states[side].get("callback_prepared") is not None
                  and cid in states[side].get("callback_checks", CALLBACK_CHECKS)]
    merged = campaign.merge_fragments(config, pack, fragments)
    # REQ-07 runs its fixed-template challenge on the approved-template launch (2026-12-01).
    req07 = config.get("check_config", {}).get("REQ-07")
    if type(req07) is dict:
        req07.pop("req07_normal_only", None)
        if not req07:
            del config["check_config"]["REQ-07"]
    # The boundary search for an enterprise input budget (VE-NURI 1792, 2026-12-03) adds up
    # tokenize counts past the default 16384; one shared ceiling keeps both versions alike. Written only when
    # its executor is selected (an entry without its executor would reject the whole configuration).
    if "REQ-07" in selected and pack.checks["REQ-07"].executor in config["executors"]:
        config.setdefault("check_config", {}).setdefault("REQ-07", {})["max_total_probe_tokens"] = REQ07_PROBE_TOKEN_BUDGET
    # REQ-13 Gateway leg (2026-12-02): each version's target already carries the lab Gateway
    # route declaration, so it is also the route target; the caller is the general principal.
    if "REQ-13" in selected:
        for side in SIDES:
            section = config.get("sides", {}).get(side, {}).get("response_content")
            if type(section) is dict and "target" in section:
                section.update(route_target=section["target"], allowed_key_env=ROLE_KEY_ENV["general"])
    for executor, value in (roles or {}).items():
        if executor in config["executors"]:
            config.setdefault(executor, {})["roles"] = dict(value)
    for executor, value in (functional_roles or {}).items():
        if executor in config["executors"]:
            config.setdefault(executor, {})["functional_roles"] = dict(value)
    declared = campaign.declare_scenarios(config, pack, envs, scenarios)
    return config, {"fragments": merged, "declared_scenarios": declared,
                    "operator_declarations": campaign.operator_declarations(pack, config)}


def collect_obs11(stock, kubeconfig, captured, folder, values, session, result):
    """Exercise the scoped collector on this version's probe; a failure stays OBS-11's own gap."""
    import obs11_capture
    try:
        obs11_capture.capture(kubeconfig, captured, folder, values, session=session)
    except (KeyError, TypeError, ValueError, RuntimeError, OSError) as error:
        result.setdefault("obs11_errors", []).append(stock.diagnostic(error))


def exception_record(error):
    """Where a front step stopped: the exception type and its frames (file name, line, function).

    `stock.diagnostic` keeps only an upper-case code, so a non-coded exception (for example the
    re-qualification run's `ModuleNotFoundError` for pytest, 2026-12-06) became a bare
    `MAIN_CAPTURE_UNAVAILABLE`. The message is never kept (paths or values could appear there);
    a missing module's name is kept when it is a plain dotted identifier.
    """
    import traceback
    record = {"error_type": type(error).__name__,
              "exception_frames": [{"file": Path(frame.filename).name, "line": frame.lineno, "function": frame.name}
                                   for frame in traceback.extract_tb(error.__traceback__)]}
    name = getattr(error, "name", None) if isinstance(error, ModuleNotFoundError) else None
    if isinstance(name, str) and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,63}(\.[A-Za-z_][A-Za-z0-9_]{0,63}){0,7}", name):
        record["missing_module"] = name
    return record


def failure_code(error):
    """A front-step diagnostic for one executor exception: its type and a code-shaped message only.

    guard keeps `EXECUTOR_FAILURE` without exception text in the evidence (paths, request
    content or credentials could appear there). This diagnostic is not evidence and
    keeps only an upper-case code such as `KUBERNETES_BINDING_INVALID`, never free text.
    """
    import re
    message = str(error)
    code = message if re.fullmatch(r"[A-Z][A-Z0-9_]{2,119}", message) else None
    return {"type": type(error).__name__, "code": code}


def watch_executor(executor, failures):
    """Record which executor call raised (check, engine version, type, code) and re-raise."""
    for name in ("validate_policy", "run"):
        original = getattr(executor, name, None)
        if original is None:
            continue

        def wrapped(check, env, *args, _original=original, _name=name, **kwargs):
            try:
                return _original(check, env, *args, **kwargs)
            except Exception as error:
                failures.append({"check_id": getattr(check, "id", None), "call": _name,
                                 "engine_version": getattr(getattr(env, "engine", None), "version", None),
                                 **failure_code(error)})
                raise
        try:
            object.__setattr__(executor, name, wrapped)
        except (AttributeError, TypeError):
            pass
    return executor


class GuardRun:
    """`guard update` of the campaign in a thread; the front step watches its run folder."""

    def __init__(self, store, pack, envs, policy, config, run_dir):
        import threading
        self.failures = []
        self.args = (store, pack, envs, policy, config, run_dir)
        self.report = None
        self.failed = None
        self.error = None
        self.thread = threading.Thread(target=self._run, name="guard-update", daemon=True)

    def _run(self):
        from guard.application import execute_update
        from guard.executors import registry
        from guard.models import utcnow
        build = registry.build_executor
        registry.build_executor = lambda *args, **kwargs: watch_executor(build(*args, **kwargs), self.failures)
        try:
            self.report, self.failed = execute_update(*self.args, utcnow())
        except Exception as error:  # noqa: BLE001 - recorded in the front-step result
            self.error = error
        finally:
            registry.build_executor = build

    def start(self):
        self.thread.start()

    def alive(self):
        return self.thread.is_alive()


def execute(args):
    import secrets
    import signal
    from datetime import datetime
    import stock_capture as stock
    from guard.models import canonical_json, load_pack
    from guard.store import Store
    from guard.update_validation import _plain_path
    from tools import campaign_config as campaign

    root = _plain_path(args.root).resolve(strict=True)
    if root.parent != stock.RUN_ROOT.resolve(strict=True) or os.geteuid() != 0:
        raise ValueError("EXACT_OWNED_NODE_ROOT_REQUIRED")
    signal.signal(signal.SIGTERM, stock.interrupted)
    os.environ["KUBECONFIG"] = str(args.kubeconfig)
    kubeconfig = args.kubeconfig
    export = _owned_directory(root / "export", 0o700)
    captures = _owned_directory(export / "capture", 0o700)
    published = _owned_directory(root / "published", 0o755)
    deadline = datetime.fromisoformat(os.environ["BYUL_SESSION_DEADLINE"].replace("Z", "+00:00"))
    result = {"schema": RESULT_SCHEMA, **stock.source_provenance(), "phase": "preflight", "namespace_cleanup": {},
              "stale_namespaces_removed": []}
    namespaces = {}
    guard = None
    try:
        pack = load_pack(stock.UPDATE / "packs/PACK-BASELINE")
        checks = campaign.single_gpu_checks(pack)
        engine = getattr(args, "engine", None)
        policy = campaign_policy(pack, checks, deadline, engine=engine)
        stock.save(export, "policy.json", policy.model_dump(mode="json"))
        pair = getattr(args, "pair", None)
        if engine is None:
            # Without a pair the call is exactly the MVP one (the existing stand-ins take only the reference).
            approved, releases = (stock.preflight(args.reference) if pair is None
                                  else stock.preflight(args.reference, pair=pair))
        else:
            # An engine-named pair (SGLang 0.5.22,0.5.23, 2026-12-13): that engine provider's release rows.
            approved, releases = stock.preflight(args.reference, pair=pair, engine=engine)
        # A non-MVP pair (2026-12-06 user decision) is recorded as such; the MVP table stays the official pair.
        result["pair"] = {"baseline": releases["baseline"]["version"], "candidate": releases["candidate"]["version"],
                          "mvp_pair": pair is None}
        # A stock-only release pair (SGLang): no guard sensor, startup trace or callback session; its supply
        # window runs only the checks its release rows name (2026-12-15), every vLLM pair keeps the full window.
        admissions = stock_release_pair(stock, releases) if engine is not None else {}
        stock_only = bool(admissions)
        window_plan = campaign_window_checks(admissions, releases["baseline"]["engine"])
        if engine is not None:
            result["engine"] = engine
        if stock_only:
            result["stock_admission"] = {side: {"executors": list(row["executors"]),
                                                "engine_record_absence": {name: item.get("cause") for name, item
                                                                          in row["engine_records"].items()},
                                                "supply_window": list(row.get("supply_window", [])),
                                                "lifecycle_overlay": row.get("lifecycle_overlay"),
                                                "callback_overlay": row.get("callback_overlay")}
                                         for side, row in admissions.items()}
        stock.save(export, "model-inventory.json", stock.require_model(root, args.model_root, approved))
        result["phase"] = "stale-namespaces"
        remove_stale_namespaces(stock, kubeconfig, result["stale_namespaces_removed"])
        result["phase"] = "host"
        # A removed stale engine may still hold the GPU for a moment: the same bounded wait as a teardown.
        context, devices = release_gpu(stock, kubeconfig, releases)
        if stock_only:
            result["phase"] = "prepare-stock"
            states = {side: prepare_stock_side(stock, root, side, releases[side], args.model_root,
                                               collection_probe="OBS-11" in checks) for side in SIDES}
        else:
            result["phase"] = "prepare-sensors"
            states = {side: prepare_side(stock, root, side, releases[side], args.model_root,
                                         collection_probe="OBS-11" in checks) for side in SIDES}
        result["sensor_overlay_conditions"] = sensor_overlay_conditions(states)
        # Every sensor-carrying version, a stock-only one with its lifecycle overlay included (2026-12-18).
        if any(states[side].get("chain") is not None for side in SIDES):
            stock.save(export, "sensor-chains.json", {side: states[side]["chain"] for side in SIDES})
        if not stock_only and set(STARTUP_TRACE_CHECKS) & set(checks):
            # One trace session per version, bound to the confirmed policy (SUP-05·09·11 approval).
            for side, state in states.items():
                try:
                    state["startup_trace"] = startup_trace_profile(state["release"], policy.source_document_sha256,
                                                                   trace_session())
                except (KeyError, TypeError, ValueError) as error:
                    result.setdefault("startup_trace_errors", {})[side] = stock.diagnostic(error)
                else:
                    result.setdefault("startup_trace_sessions", {})[side] = state["startup_trace"]["session"]
        # REQ-01·03·06 principal tokens: this process only (the Gateway keeps their SHA-256).
        tokens = {name: secrets.token_urlsafe(24) for name in GATEWAY_PRINCIPALS}
        os.environ.update({ROLE_KEY_ENV[name]: token for name, token in tokens.items()})
        for state in states.values():
            state["gateway_tokens"] = tokens
        # The REQ-17·18 cases go to every version that carries a callback session (every vLLM version; a stock-only
        # release only with its callback overlay, 2026-12-18).
        cases = (callback_cases(root / "callback-cases")
                 if any(states[side].get("callback") is not None for side in SIDES) else None)
        # SUP-03 role copies of the non-weight model files are made before any main engine boots, so no
        # copy read happens while an engine supply record is open (2026-12-04 decision, before-main phase).
        # A stock-only release names no before-main check (`campaign_window_checks`): its other checks keep
        # their main-pass entries.
        before_checks = [cid for cid in supply_window.BEFORE_MAIN_CHECKS if cid in window_plan and cid in checks]
        copies = supply_window.prepare_copies(root, args.model_root, before_checks) if before_checks else {}
        baseline, candidate = states["baseline"], states["candidate"]
        result["phase"] = "start-" + baseline["release"]["version"]
        print(result["phase"], flush=True)
        boot(stock, kubeconfig, baseline, namespaces)
        baseline_dir = _owned_directory(captures / "baseline", 0o700)
        observed = observe_side(stock, kubeconfig, context, baseline, devices, baseline_dir,
                                augment=target_additions(stock, kubeconfig, baseline, "baseline", result))
        declared = declared_environment(stock, candidate["metadata"], observed["environment"])
        candidate_dir = _owned_directory(captures / "candidate", 0o700)
        declared_path = stock.save(candidate_dir, "declared-environment.json", declared.model_dump(mode="json"))
        envs = [observed["environment"], declared]
        if baseline.get("callback") is not None:
            callback_manifests(baseline["callback"], observed["environment"], observed["target"], cases,
                               baseline["callback_manifests"], checks=baseline.get("callback_checks", CALLBACK_CHECKS))
        # OBS-11: one collection session per version, declared now and exercised on that version's probe.
        obs11 = {side: secrets.token_hex(16) for side in SIDES} if "OBS-11" in checks else {}
        if obs11:
            collect_obs11(stock, kubeconfig, observed, baseline_dir, policy.values.get("OBS-11", {}), obs11["baseline"], result)
        candidate_target = published / "candidate-target.json"
        result["phase"] = "campaign-config"
        # Supply window (2026-12-04 decision): the role producer exists before guard starts so the
        # recipe binds it; the role files are only named here and published inside the window.
        window_checks = [cid for cid in window_plan if cid in checks]
        window = (supply_window.prepare(published, root / "supply-window-producer", args.reference, window_checks,
                                        policy_values=policy.values, engine=releases["baseline"]["engine"])
                  if window_checks else None)
        sides = supply_window.merge_sides(
            {side: {"run_binding": {"OBS-11": {"record_session": session}}} for side, session in obs11.items()},
            supply_window.side_declarations(published, window["producers"], window_checks,
                                            extras=supply_window.before_extras(states, window_checks),
                                            engine=window.get("engine"))
            if window else None)
        config, assembly = campaign_configuration(
            pack, envs, checks, {"baseline": observed["target_path"], "candidate": candidate_target},
            states, root / "store", root / "scenarios",
            sides=sides,
            roles=role_settings(policy.values),
            functional_roles=functional_role_settings(policy.values),
            supply_window={"checks": window_checks, "wait_seconds": supply_window.guard_wait_seconds(window_checks)}
            if window else None)
        if window:
            # Diagnostic estimate per side (not evidence); measured seconds and cost follow per side.
            result["supply_window"] = {"checks": window_checks, "producer_sha256": window["digest"],
                                       "estimate_per_side": supply_window.estimate(window_checks)}
        campaign.write(config, export / "campaign.toml")
        stock.save(export, "campaign-assembly.json", assembly)
        result.update(selected=checks, environments={"baseline": str(observed["environment_path"]),
                                                     "candidate": str(declared_path)})
        run_dir = root / "update"
        guard = GuardRun(Store(root / "store"), pack, envs, policy, config, run_dir)
        result["phase"] = "guard-update"
        print(result["phase"], flush=True)
        guard.start()

        def remove_main(state):
            # guard's transition waits for the baseline engine Pod to end inside a namespace that
            # stays (an owned namespace being deleted is UNVERIFIED). The namespace goes at the end.
            # A supply window already removed this version's workloads before its role Pods.
            if not state.get("main_removed"):
                remove_workloads(stock, kubeconfig, state)
                state["main_removed"] = True
            release_gpu(stock, kubeconfig, releases)

        def remove_baseline():
            remove_main(baseline)

        remaining_seconds = lambda: max(0.0, (deadline - datetime.now(deadline.tzinfo)).total_seconds())

        def run_window(side, state, env):
            def open_window(attempt_id):
                result["phase"] = f"supply-window-{side}"
                print(result["phase"], flush=True)
                try:
                    remove_main(state)
                except Exception as error:  # noqa: BLE001 - guard aborts the window checks with this notice
                    code = stock.diagnostic(error)
                    supply_window.write_announcement(run_dir, side, supply_window.unavailable(side, attempt_id, code),
                                                     publish)
                    return {"unavailable": code, "roles": {}}
                return supply_window.open_side(stock, kubeconfig, context, root, side, env, state["release"], window,
                                               run_dir, attempt_id, model_root=args.model_root,
                                               reference=args.reference, namespaces=namespaces, publish=publish,
                                               devices=devices)

            report = supply_window.window_step(
                run_dir, side, guard_alive=guard.alive, open_window=open_window,
                close_window=lambda opened: supply_window.close_side(stock, kubeconfig, opened, namespaces),
                deadline=time.monotonic() + remaining_seconds())
            result["supply_window"][side] = report
            stock.save(export, f"supply-window-{side}.json", report)

        def run_before(side, state, env):
            def open_before(attempt_id):
                result["phase"] = f"supply-window-before-{side}"
                print(result["phase"], flush=True)
                return supply_window.open_before_side(stock, kubeconfig, context, root, side, env, state["release"],
                                                      window, run_dir, attempt_id, copies=copies,
                                                      namespaces=namespaces, publish=publish)

            report = supply_window.before_step(
                run_dir, side, guard_alive=guard.alive, open_window=open_before,
                close_window=lambda opened: supply_window.close_before_side(stock, kubeconfig, opened, namespaces),
                deadline=time.monotonic() + remaining_seconds())
            result["supply_window"]["before-" + side] = report
            stock.save(export, f"supply-window-before-{side}.json", report)

        def start_candidate():
            result["phase"] = "start-" + candidate["release"]["version"]
            print(result["phase"], flush=True)
            boot(stock, kubeconfig, candidate, namespaces)
            captured = observe_side(stock, kubeconfig, context, candidate, devices, candidate_dir, declared=declared,
                                    augment=target_additions(stock, kubeconfig, candidate, "candidate", result))
            if obs11:
                collect_obs11(stock, kubeconfig, captured, candidate_dir, policy.values.get("OBS-11", {}), obs11["candidate"], result)
            return {"target": captured["target_path"].read_bytes()}

        def publish_candidate(captured):
            # Callback manifests name the published target, so they go first; the target last.
            if candidate.get("callback") is not None:
                callback_manifests(candidate["callback"], declared, json.loads(captured["target"]), cases,
                                   candidate["callback_manifests"], write=publish,
                                   checks=candidate.get("callback_checks", CALLBACK_CHECKS))
            publish(candidate_target, captured["target"])

        after_checks = [cid for cid in window_checks if cid not in supply_window.BEFORE_MAIN_CHECKS]
        if before_checks and window:
            # Before-main role Pods: up after the engine is ready, gone before the main dispatch.
            run_before("baseline", baseline, observed["environment"])
        if window and after_checks:
            # The baseline window ends with guard's `baseline-dispatched.txt`, which the handoff waits for.
            run_window("baseline", baseline, observed["environment"])
        report = handoff(run_dir, guard_alive=guard.alive, remove_baseline=remove_baseline,
                         start_candidate=start_candidate,
                         publish_candidate=publish_candidate,
                         deadline=time.monotonic() + remaining_seconds())
        stock.save(export, "handoff.json", report)
        if window and report.get("candidate_published"):
            if before_checks:
                run_before("candidate", candidate, declared)
            if after_checks:
                run_window("candidate", candidate, declared)
        result["phase"] = "guard-update-finish"
        guard.thread.join(max(0.0, (deadline - datetime.now(deadline.tzinfo)).total_seconds()))
        stock.save(export, "executor-failures.json", {"schema": "byul-campaign-executor-failures/1",
                                                      "evidence": False, "failures": list(guard.failures)})
        if guard.alive():
            raise ValueError("CAMPAIGN_GUARD_UPDATE_DEADLINE")
        if guard.error is not None:
            raise guard.error
        result.update(phase="report", report_id=guard.report.id, official=guard.report.official, failed=guard.failed,
                      run_dir=str(run_dir))
        (export / "report.json").write_bytes(canonical_json(guard.report.to_dict()))
    except Exception as error:  # noqa: BLE001 - the result records where it stopped
        result.update(exception_record(error), diagnostic=stock.diagnostic(error))
        print(json.dumps({"phase": result["phase"], "diagnostic": result["diagnostic"]}), flush=True)
    finally:
        if namespaces:
            result["namespace_cleanup"].update(stock.cleanup_namespaces(kubeconfig, namespaces))
        if guard is not None and guard.alive():
            result["guard_update_still_running"] = True
        stock.save(export, "result.json", result)
    return "report_id" in result and set(result["namespace_cleanup"].values()) <= {"owned_namespace_removed"}


# ---------------------------------------------------------------------------
# GPU pre-boot before a campaign (stock-overlay-observation-target.md section 6 step 4).
# Per version, the same render and sensor overlay as `execute`: boot until Ready, read the
# lifecycle sensor's own journal header and checkpoint, qualify the live Pod with the product
# functions the readers use (sensor_overlay_target, LIF-01 overlay launch check, SUP-04 exclusion),
# then tear the version down. A readiness check only: no `guard update`, no check runs, no
# evidence store, nothing is MEASURED and it is never counted as a campaign run.

PREBOOT_SCHEMA = "byul-campaign-preboot/1"
PREBOOT_LOAD_SECONDS = 60
PREBOOT_NOTE = "readiness check, not a measurement: no guard update, no checks, no evidence store, not a run"
PREBOOT_LABELS = {"kind": "readiness_check", "evidence": False, "measurement": False, "stored_as_evidence": False,
                  "counts_as_run": False}
# The overlay the one-boot campaign attaches: lifecycle settings (2026-12-03 D4) and the lifecycle
# ASGI middleware alone (2026-12-04 user decision), no profiler config (D4).
PREBOOT_OVERLAY_ENV = frozenset({"PYTHONPATH", "GUARD_LIFECYCLE_CONFIG"})
PREBOOT_OVERLAY_ARGS = list(LIFECYCLE_MIDDLEWARE_ARGS)


def lifecycle_loaded(state, version, *, deadline_seconds=PREBOOT_LOAD_SECONDS, sleep=time.sleep,
                     clock=time.monotonic):
    """The lifecycle sensor's own load marker, read from its hostPath journal directory.

    The sensor writes nothing when its install fails, so an empty session directory means
    it did not load. Each `pid-*.jsonl` journal is validated with the product parser
    against the prepared manifest (START header: schema, profile, commit, session,
    settings and sensor hashes; hash chain). A journal closed by its own process exit or a
    segment rollover is normal (the readers keep its past identity only); any other close
    reason fails. One live CHECKPOINT marker must be present in a journal still open. Retries until `deadline_seconds`, then reports the codes.
    """
    from guard.adapters.vllm_termination_sensor import MAX_BYTES
    from guard.collectors import lifecycle
    from guard.executors import lifecycle_checkpoint
    from guard.executors.lifecycle_capture import parse_recording
    expected = campaign_profile(version)
    report = {"expected_profile": expected, "files": 0, "start_profiles": [], "checkpoint_seen": False,
              "callback_files": None, "codes": []}
    try:
        prepared = lifecycle.load_prepared(state["lifecycle_prepared"])
    except (KeyError, OSError, TypeError, ValueError):
        report["codes"] = ["LIFECYCLE_PREPARED_UNAVAILABLE"]
        return report
    if prepared.get("profile") != expected:
        report["codes"] = ["LIFECYCLE_PROFILE_MISMATCH"]
        return report
    data = Path(state["folder"]) / "lifecycle-data"
    journal = data / state["session"]
    end = clock() + deadline_seconds
    while True:
        codes, profiles, seen, exited = [], [], False, 0
        files = sorted(journal.glob("pid-*.jsonl"))
        for path in files:
            try:
                with path.open("rb") as stream:
                    raw = stream.read(MAX_BYTES + 1)
            except OSError:
                codes.append("LIFECYCLE_JOURNAL_UNREADABLE")
                continue
            try:
                rows, summary = parse_recording(raw, prepared)
            except (IndexError, KeyError, TypeError, ValueError) as error:
                codes.append("LIFECYCLE_RECORDING_INVALID")
                code = failure_code(error)["code"]
                if code is not None:
                    codes.append(code)
                continue
            first = rows[0] if rows and type(rows[0]) is dict else {}
            payload = first.get("payload") if type(first.get("payload")) is dict else {}
            profiles.append(payload.get("profile"))
            if first.get("event") != "START" or payload.get("profile") != expected:
                codes.append("LIFECYCLE_PROFILE_MISMATCH")
            end_reason = summary.get("recording_end")
            if end_reason in NORMAL_RECORDING_ENDS:
                # An exited process (or a rolled segment) keeps its past rows only, as the readers treat it.
                exited += 1
                continue
            if end_reason is not None:
                codes.append("LIFECYCLE_RECORDING_CLOSED")
                continue
            seen = seen or any(type(row) is dict and lifecycle_checkpoint.marker(row, prepared["session"])
                               for row in rows)
        if not files:
            codes.append("LIFECYCLE_SENSOR_NOT_LOADED")
        elif not seen:
            codes.append("LIFECYCLE_CHECKPOINT_UNSEEN")
        if not codes or clock() >= end:
            break
        sleep(1.0)
    report.update(files=len(files), closed_normally=exited, start_profiles=profiles, checkpoint_seen=seen,
                  codes=sorted(set(codes)))
    callback = state.get("callback") or {}
    if type(callback.get("session")) is str:
        # Information only: the callback sensor's journals in its own session directory.
        report["callback_files"] = len(list((data / callback["session"]).glob("*.jsonl")))
    return report


def overlay_readiness(stock, kubeconfig, state, captured, container_name="engine"):
    """Qualify the live engine Pod the way the readers will, with the product functions only.

    (2) `sensor_overlay_target.qualify` on the raw API Pod and the captured stock target,
    bound to the target's engine Pod UID. (3a) the LIF-01 overlay: the declaration has exactly
    the lifecycle middleware arguments (no profiler config) and exactly the lifecycle env, and the running container passes the
    LIF-01 launch check against the release's startup source profile. (3b) SUP-04 excludes
    exactly the declared overlay: no reason, no diagnostic, no code env, nothing on the code
    path, every declared mount observed, and the candidates are exactly the stock mounts.
    """
    from guard.adapters.engine_provider import get_provider
    from guard.executors import sensor_overlay_target
    from guard.executors.kubernetes_normal_startup_load import _validate_source_profile, _verify_launch, sensor_overlay
    target = captured["target"]
    report = {"overlay_qualification": {"qualified": False, "codes": [], "excluded_mounts": []},
              "lif01_overlay": {"qualified": False, "codes": []}, "sup04": None, "reason_codes": []}
    try:
        pods = stock.read(kubeconfig, "-n", state["run"], "get", "pods", "-l",
                          "app=" + stock.ROLE_LABELS["engine"])["items"]
    except (KeyError, OSError, TypeError, ValueError):
        pods = []
    if len(pods) != 1 or type(pods[0]) is not dict:
        report["reason_codes"] = ["PREBOOT_ENGINE_POD_UNAVAILABLE"]
        return report
    pod = pods[0]
    containers = [row for row in (pod.get("spec") or {}).get("containers") or []
                  if type(row) is dict and row.get("name") == container_name]
    codes = []
    try:
        value = sensor_overlay_target.qualify(target, pod, container_name)
        bound = ((target.get("kubernetes") or {}).get("engine") or {}).get("pod_uid")
        if bound is not None and value["pod_uid"] != bound:
            raise sensor_overlay_target.SensorOverlayTargetError(["SENSOR_OVERLAY_TARGET_POD_CHANGED"])
    except sensor_overlay_target.SensorOverlayTargetError as error:
        codes = error.codes
    except (AttributeError, KeyError, TypeError, ValueError):
        codes = ["SENSOR_OVERLAY_TARGET_POD_UNAVAILABLE"]
    else:
        report["overlay_qualification"].update(qualified=True, excluded_mounts=value["excluded_mounts"])
    report["overlay_qualification"]["codes"] = codes
    if codes:
        report["reason_codes"] += ["PREBOOT_OVERLAY_UNQUALIFIED", *codes]

    lif01 = []
    try:
        env, args = sensor_overlay(target)
    except ValueError:
        lif01.append("LIF01_SENSOR_OVERLAY_INVALID")
    else:
        if "--profiler-config" in args:
            lif01.append("PREBOOT_PROFILER_ARGUMENTS_PRESENT")
        elif args != PREBOOT_OVERLAY_ARGS:
            lif01.append("PREBOOT_OVERLAY_ARGUMENTS_CHANGED")
        if set(env) != PREBOOT_OVERLAY_ENV:
            lif01.append("PREBOOT_OVERLAY_ENV_CHANGED")
        try:
            if len(containers) != 1:
                raise ValueError("LIF01_BOOT_LAUNCH_UNQUALIFIED")
            environment = captured["environment"]
            source = _validate_source_profile(
                get_provider(environment.engine.name).evidence_contract("startup_load_source", environment))
            _verify_launch(target, containers[0], source)
        except (AttributeError, KeyError, TypeError, ValueError) as error:
            lif01.append(failure_code(error)["code"] or "LIF01_BOOT_LAUNCH_UNQUALIFIED")
    report["lif01_overlay"] = {"qualified": not lif01, "codes": sorted(set(lif01))}
    report["reason_codes"] += sorted(set(lif01))

    scope = execution_scope.analyze(target, pod, container_name)
    overlay = scope.get("guard_sensor_overlay") or {}
    excluded = overlay.get("excluded") or {}
    candidates = scope.get("candidates") or {}

    def names(rows):
        return sorted(row.get("name") for row in rows or [] if type(row) is dict)

    sup04 = {"collected": scope.get("collected") is True, "reasons": scope.get("reasons", []),
             "diagnostic_codes": scope.get("diagnostic_codes", []),
             "excluded_mounts": names(excluded.get("mounts")), "excluded_env": names(excluded.get("env")),
             "excluded_args": excluded.get("args"), "candidate_mounts": names(candidates.get("mounts")),
             "code_env": names(candidates.get("code_env")),
             "mounts_on_code_path": candidates.get("mounts_on_code_path"),
             "declared_not_observed": overlay.get("declared_not_observed")}
    try:
        declared_mounts = names(target["guard_sensor_mounts"]["mounts"])
        stock_mounts = names(target["guard_stock_container"]["mounts"])
    except (KeyError, TypeError):
        declared_mounts = stock_mounts = None
    unchanged = (sup04["collected"] and sup04["reasons"] == [] and sup04["diagnostic_codes"] == []
                 and sup04["declared_not_observed"] == [] and declared_mounts is not None
                 and sup04["excluded_mounts"] == declared_mounts and sup04["excluded_env"] == sorted(PREBOOT_OVERLAY_ENV)
                 and sup04["excluded_args"] == PREBOOT_OVERLAY_ARGS and sup04["code_env"] == [] and sup04["mounts_on_code_path"] == []
                 and sup04["candidate_mounts"] == stock_mounts)
    report["sup04"] = sup04
    if not unchanged:
        report["reason_codes"] += ["SUP04_EXCLUSION_CHANGED", *sup04["reasons"], *sup04["diagnostic_codes"]]
    return report


SENSOR_LOG_PATTERN = re.compile(r"guard|sitecustomize|lifecycle|sensor|Traceback|Error|denied", re.IGNORECASE)


def lifecycle_diagnostics(stock, kubeconfig, state, *, limit=80):
    """Why the sensor wrote nothing: boot-time engine log lines and the host modes of its paths.

    The pre-boot sends no inference request, so the engine log holds startup lines only.
    Only lines matching the sensor pattern are kept (at most `limit`, each cut to 300 chars).
    Host paths are reported as mode/owner/kind relative to the side folder, never their content.
    """
    out = {"engine_log": None, "log_error": None, "paths": []}
    try:
        raw = stock.kube(kubeconfig, "-n", state["run"], "logs", "deployment/serving-engine", "-c", "engine",
                         "--tail=2000", limit=4 * 1024 * 1024, timeout=40)
        lines = [line[:300] for line in raw.decode("utf-8", "replace").splitlines() if SENSOR_LOG_PATTERN.search(line)]
        out["engine_log"] = lines[-limit:]
    except Exception as error:  # noqa: BLE001 - diagnostics never change the verdict
        out["log_error"] = stock.diagnostic(error)
    folder = Path(state["folder"])
    candidates = [folder.parent, folder, *(folder / name for name in ("lifecycle-assets", "lifecycle-data", "profiler-traces",
                                                         "sensor-chain"))]
    if state.get("session"):
        candidates.append(folder / "lifecycle-data" / state["session"])
    for child in ("lifecycle-assets", "sensor-chain"):
        base = folder / child
        if base.is_dir():
            candidates += sorted(base.rglob("*"))[:40]
    for path in candidates:
        name = str(path.relative_to(folder.parent))
        try:
            info = path.lstat()
        except OSError:
            out["paths"].append({"path": name, "kind": "absent"})
            continue
        kind = "link" if path.is_symlink() else "dir" if path.is_dir() else "file"
        out["paths"].append({"path": name, "kind": kind, "mode": oct(info.st_mode & 0o7777),
                             "uid": info.st_uid, "gid": info.st_gid})
    return out


def preboot_version(stock, kubeconfig, context, devices, releases, state, namespaces, output):
    """Boot one version with the campaign render and overlay, check readiness, tear it down."""
    version = state["release"]["version"]
    report = {"schema": PREBOOT_SCHEMA, **PREBOOT_LABELS, "note": PREBOOT_NOTE, "version": version,
              "side": state["side"], "run": state["run"], "phase": "boot", "boot_ready": False,
              "lifecycle": None, "overlay_qualification": None, "lif01_overlay": None, "sup04": None,
              "startup_log_prefix_error": None,
              "teardown": {"workloads_removed": False, "namespace_cleanup": None, "gpu_idle": False},
              "reason_codes": [], "verdict": "FAILED"}
    codes = report["reason_codes"]
    try:
        print("preboot-start-" + version, flush=True)
        boot(stock, kubeconfig, state, namespaces)
        report["boot_ready"] = True
        report["phase"] = "observe"
        captured, _, prefix_error = stock.observe(kubeconfig, context, state["run"], state["uid"], state["metadata"],
                                                  state["probe"]["metadata"]["name"], output)
        report["startup_log_prefix_error"] = prefix_error
        if set(captured["gpu_devices"]) != devices:
            # The campaign (observe_side) stops here, so the pre-boot must not say READY.
            codes.append("PREBOOT_GPU_BINDING_MISMATCH")
        # Installed engine source bytes for later reviews (observer pins, code-selection surface, release
        # contract rows): read-only probe of the same image, recorded as files, never a verdict input.
        # A failure is recorded and does not change readiness (2026-12-05).
        stock.save(output, "image-sources-status.json",
                   {"error": image_sources(stock, kubeconfig, captured["target"], output)})
        report["phase"] = "lifecycle"
        report["lifecycle"] = lifecycle_loaded(state, version)
        codes += report["lifecycle"]["codes"]
        if report["lifecycle"]["codes"]:
            report["lifecycle_diagnostics"] = lifecycle_diagnostics(stock, kubeconfig, state)
        report["phase"] = "overlay"
        overlay = overlay_readiness(stock, kubeconfig, state, captured)
        report.update({key: overlay[key] for key in ("overlay_qualification", "lif01_overlay", "sup04")})
        codes += overlay["reason_codes"]
    except Exception as error:  # noqa: BLE001 - the report records where it stopped
        codes += ["PREBOOT_BOOT_NOT_READY" if not report["boot_ready"] else "PREBOOT_CAPTURE_FAILED",
                  stock.diagnostic(error)]
    teardown = report["teardown"]
    run = state["run"]
    if run in namespaces:
        state.setdefault("uid", namespaces[run])
        try:
            remove_workloads(stock, kubeconfig, state)
            teardown["workloads_removed"] = True
        except Exception as error:  # noqa: BLE001
            codes += ["PREBOOT_WORKLOADS_NOT_REMOVED", stock.diagnostic(error)]
        teardown["namespace_cleanup"] = stock.cleanup_namespaces(kubeconfig, {run: namespaces.pop(run)})[run]
        if teardown["namespace_cleanup"] != "owned_namespace_removed":
            codes.append("PREBOOT_NAMESPACE_CLEANUP_UNVERIFIED")
    try:
        release_gpu(stock, kubeconfig, releases)
        teardown["gpu_idle"] = True
    except Exception as error:  # noqa: BLE001
        codes += ["PREBOOT_GPU_NOT_RELEASED", stock.diagnostic(error)]
    report["phase"] = "done"
    report["reason_codes"] = list(dict.fromkeys(codes))
    report["verdict"] = "READY" if not report["reason_codes"] else "FAILED"
    stock.save(output.parent, f"preboot-{version}.json", report)
    return report


def preboot(args):
    """Pre-boot both versions in order on the campaign node; stop at the first failed version."""
    import signal
    from datetime import datetime
    import stock_capture as stock
    from guard.models import load_pack
    from guard.update_validation import _plain_path
    from tools import campaign_config as campaign

    root = _plain_path(args.root).resolve(strict=True)
    if root.parent != stock.RUN_ROOT.resolve(strict=True) or os.geteuid() != 0:
        raise ValueError("EXACT_OWNED_NODE_ROOT_REQUIRED")
    signal.signal(signal.SIGTERM, stock.interrupted)
    os.environ["KUBECONFIG"] = str(args.kubeconfig)
    kubeconfig = args.kubeconfig
    export = _owned_directory(root / "preboot", 0o700)
    result = {"schema": PREBOOT_SCHEMA, **PREBOOT_LABELS, "note": PREBOOT_NOTE, **stock.source_provenance(),
              "phase": "preflight", "verdict": "PREBOOT_FAILED", "reason_codes": [], "versions": {},
              "namespace_cleanup": {}, "stale_namespaces_removed": []}
    namespaces = {}
    try:
        deadline = datetime.fromisoformat(os.environ["BYUL_SESSION_DEADLINE"].replace("Z", "+00:00"))
        pack = load_pack(stock.UPDATE / "packs/PACK-BASELINE")
        checks = campaign.single_gpu_checks(pack)
        approved, releases = stock.preflight(args.reference)
        stock.require_model(root, args.model_root, approved)
        result["phase"] = "stale-namespaces"
        try:
            remove_stale_namespaces(stock, kubeconfig, result["stale_namespaces_removed"])
        except ValueError as error:
            if str(error) == "STALE_OWNED_NAMESPACE_CLEANUP_UNVERIFIED":
                result["reason_codes"].append(str(error))
            raise
        result["phase"] = "host"
        context, devices = release_gpu(stock, kubeconfig, releases)
        result["phase"] = "prepare-sensors"
        states = {side: prepare_side(stock, root, side, releases[side], args.model_root,
                                     collection_probe="OBS-11" in checks) for side in SIDES}
        result["sensor_overlay_conditions"] = sensor_overlay_conditions(states)
        if set(STARTUP_TRACE_CHECKS) & set(checks):
            # The same owned startup trace as the campaign goes into each version's cache (the Pod spec is unchanged).
            policy = campaign_policy(pack, checks, deadline, engine=getattr(args, "engine", None))
            for side, state in states.items():
                try:
                    state["startup_trace"] = startup_trace_profile(state["release"], policy.source_document_sha256,
                                                                   trace_session())
                except (KeyError, TypeError, ValueError) as error:
                    result.setdefault("startup_trace_errors", {})[side] = stock.diagnostic(error)
                else:
                    result.setdefault("startup_trace_sessions", {})[side] = state["startup_trace"]["session"]
        failed = False
        for side in SIDES:
            state = states[side]
            version = state["release"]["version"]
            if failed:
                result["versions"][version] = {"side": side, "verdict": "NOT_ATTEMPTED",
                                               "reason_codes": ["PREBOOT_NOT_ATTEMPTED"]}
                continue
            result["phase"] = "version-" + side
            report = preboot_version(stock, kubeconfig, context, devices, releases, state, namespaces,
                                     _owned_directory(export / side, 0o700))
            result["versions"][version] = {"side": side, "verdict": report["verdict"],
                                           "reason_codes": report["reason_codes"],
                                           "report": f"preboot-{version}.json"}
            result["namespace_cleanup"][state["run"]] = report["teardown"]["namespace_cleanup"]
            failed = report["verdict"] != "READY"
        result["phase"] = "done"
    except Exception as error:  # noqa: BLE001 - the result records where it stopped
        result["reason_codes"].append("PREBOOT_" + result["phase"].upper().replace("-", "_") + "_FAILED")
        result["diagnostic"] = stock.diagnostic(error)
        result.update(exception_record(error))
    except KeyboardInterrupt:
        # SIGTERM (timeout or operator): the finally block still removes listed namespaces and writes the report.
        result["reason_codes"].append("PREBOOT_INTERRUPTED")
        result["diagnostic"] = "interrupted during " + result["phase"]
        raise
    finally:
        if namespaces:
            result["namespace_cleanup"].update(stock.cleanup_namespaces(kubeconfig, namespaces))
        for version, row in result["versions"].items():
            result["reason_codes"] += [f"{version}:{code}" for code in row["reason_codes"]]
        ready = (result["phase"] == "done" and len(result["versions"]) == len(SIDES)
                 and all(row["verdict"] == "READY" for row in result["versions"].values())
                 and set(result["namespace_cleanup"].values()) == {"owned_namespace_removed"})
        if not ready and not result["reason_codes"]:
            result["reason_codes"].append(
                "PREBOOT_CLEANUP_UNVERIFIED" if result["phase"] == "done" else "PREBOOT_INCOMPLETE")
        result["verdict"] = "PREBOOT_READY" if ready else "PREBOOT_FAILED"
        stock.save(export, "preboot.json", result)
        print(json.dumps({"verdict": result["verdict"], "reason_codes": result["reason_codes"],
                          **{key: result[key] for key in ("error_type", "missing_module") if key in result}}), flush=True)
    return result["verdict"] == "PREBOOT_READY"


# ---------------------------------------------------------------------------------------------------
# Producer re-qualification (2026-12-04 user decision, REQ-08·09·10·19·20): per version the pre-boot
# path with the re-qualification overlay, then fixed cases, record copies and host-side controls. It
# is not a measurement and never a campaign run: no guard update, no RES/EVD/RPT, no evidence store.

REQUALIFY_LOG_LIMIT = 16 * 1024 * 1024 - 1


def requalify_ownership(states):
    """The chain ownership of every prepared version against the approved table (host, before any boot)."""
    rows = {state["release"]["version"]: requal_run.ownership_check(state["release"]["version"], state["chain"])
            for state in states.values()}
    return rows, [f"{version}:{code}" for version, row in rows.items() for code in row["codes"]]


def engine_log_text(stock, kubeconfig, state):
    """The engine container log (startup config line and chain codes are read from it; the log itself is not
    saved: the projection boot keeps its SHA-256 and its matched `max_seq_len=` startup lines, `engine_window`)."""
    raw = stock.kube(kubeconfig, "-n", state["run"], "logs", "deployment/serving-engine", "-c", "engine",
                     limit=REQUALIFY_LOG_LIMIT, timeout=60)
    return raw.decode("utf-8", "replace")


def copy_records(state, destination):
    """Copy this version's journals from the hostPath after the engine is gone. Links are refused."""
    import shutil
    folder = Path(state["folder"])
    sources = {"lifecycle": folder / "lifecycle-data" / state["session"],
               "callbacks": folder / "lifecycle-data" / state["callback"]["session"]}
    native = state.get("native_input")
    if native is not None:
        sources["native-input"] = Path(native["data"]) / native["session"]
    copies = {}
    for name, source in sources.items():
        target = destination / name
        shutil.copytree(source, target, symlinks=True)
        if any(path.is_symlink() for path in target.rglob("*")):
            raise ValueError("REQUALIFY_RECORD_LINK")
        copies[name] = target
    return copies


def projection_products(stock, state, captured, projection):
    """REQ-08·09 product executors on the booted projection target (2026-12-08 user decisions):
    (inputs, products, codes). A failure is recorded under `projection:` and never raises."""
    if projection is None or state.get("native_input") is None:
        return None, None, []
    try:
        inputs = requal_projection.projection_inputs(projection["pack"], projection["model_root"],
                                                     target_path=captured["target_path"], native=state["native_input"],
                                                     uid=ENGINE_UID)
    except Exception as error:  # noqa: BLE001 - recorded, the boot is still torn down
        return None, None, ["projection:REQUALIFY_PROJECTION_INPUTS_UNAVAILABLE", "projection:" + stock.diagnostic(error)]
    try:
        products = requal_projection.run_products(inputs, captured["environment"], Path(state["folder"]) / "projection-work")
    except Exception as error:  # noqa: BLE001
        return inputs, None, ["projection:REQUALIFY_PROJECTION_PRODUCT_FAILED", "projection:" + stock.diagnostic(error)]
    return inputs, products, [f"projection:{kind}:{code}" for kind, row in products.items() for code in row["codes"]]


# The REQ-08·09 projection boot (2026-12-08 decision (A)): a second boot of each version in the requalify run
# only, same image, model, render and overlay, engine window = REQ-09 policy input limit + 1 output token.
PROJECTION_SIDE_SUFFIX = "-projection"
PROJECTION_BOOT_SCHEMA = "byul-requalify-projection-boot/1"
PROJECTION_BOOT_NOTE = ("REQ-08·09 projection re-qualification boot, not a measurement: product executors and "
                        "projection controls only, engine window from the REQ-09 policy (2026-12-08 decision (A))")
# Startup lines kept when the projection boot does not become ready. No request has been sent before
# readiness, so the engine log holds startup lines only.
PROJECTION_DIAGNOSTIC_LOG = re.compile(
    r"Error|Exception|Traceback|max_model_len|max_seq_len|too (?:short|long)|exceed|multi-?modal|encoder|profil"
    r"|CUDA|memory|guard|sensor", re.IGNORECASE)


def projection_boot_diagnostics(stock, kubeconfig, state, *, limit=60):
    """Why the projection boot did not become ready: startup engine log lines (current and previous
    container, matching PROJECTION_DIAGNOSTIC_LOG, at most `limit`, each cut to 400 chars) and the engine Pod
    container states (phase, reason, exit code, restarts), never a spec or environment value."""
    out = {"engine_log": None, "previous_engine_log": None, "log_errors": [], "containers": None, "pods_error": None}
    for key, extra in (("engine_log", ()), ("previous_engine_log", ("--previous",))):
        try:
            raw = stock.kube(kubeconfig, "-n", state["run"], "logs", "deployment/serving-engine", "-c", "engine",
                             "--tail=2000", *extra, limit=4 * 1024 * 1024, timeout=40)
            lines = [line[:400] for line in raw.decode("utf-8", "replace").splitlines()
                     if PROJECTION_DIAGNOSTIC_LOG.search(line)]
            out[key] = lines[-limit:]
        except Exception as error:  # noqa: BLE001 - diagnostics never change the codes
            out["log_errors"].append(key + ":" + stock.diagnostic(error))

    def state_of(value):
        value = value if type(value) is dict else {}
        kind = next(iter(value), None)
        body = value.get(kind) if type(value.get(kind)) is dict else {}
        return {"state": kind, "reason": body.get("reason"), "exit_code": body.get("exitCode")}

    try:
        pods = stock.read(kubeconfig, "-n", state["run"], "get", "pods", "-l", "app=serving-engine")
        out["containers"] = [
            {"pod_phase": (pod.get("status") or {}).get("phase"), "container": row.get("name"),
             "restarts": row.get("restartCount"), "current": state_of(row.get("state")),
             "last": state_of(row.get("lastState"))}
            for pod in pods.get("items") or [] for row in (pod.get("status") or {}).get("containerStatuses") or []
            if type(row) is dict]
    except Exception as error:  # noqa: BLE001
        out["pods_error"] = stock.diagnostic(error)
    return out


def projection_version(stock, kubeconfig, context, devices, releases, state, namespaces, output, projection, *,
                       bundles):
    """The REQ-08·09 projection boot of one version, after the main requalify boot is torn down.

    Boot (same network policy, readiness and overlay checks as the main boot), the two product executors
    against the live target, the engine log, teardown and GPU release; then on the node: this boot's own
    records, its chain checks (its selection rows count the product requests only: no fixed case is sent
    here) and one projection bundle per kind under `bundles` (`requal_projection.qualify_projections`, with
    the boot's window facts). Returns the boot report; every code in it is `projection:`-prefixed, so a
    failure here never withholds the producer bundles of the main boot.
    """
    version = state["release"]["version"]
    window = projection["window"]
    report = {"schema": PROJECTION_BOOT_SCHEMA, **requal_run.LABELS, "note": PROJECTION_BOOT_NOTE, "version": version,
              "side": state["side"], "run": state["run"], "engine_window_requested": window,
              "render_window": deepcopy(state["metadata"].get("projection_window")), "phase": "boot",
              "boot_ready": False, "readiness_diagnostics": None, "lifecycle": None, "overlay_qualification": None,
              "lif01_overlay": None, "sup04": None, "products_run": False, "served_requests": 0, "engine_window": None,
              "records": None, "chain_checks": None, "projections": {},
              "teardown": {"workloads_removed": False, "namespace_cleanup": None, "gpu_idle": False},
              "gpu_seconds": None, "reason_codes": []}
    codes = []
    captured, log, inputs, products = None, None, None, None
    started = time.monotonic()
    try:
        print("requalify-projection-start-" + version, flush=True)
        boot(stock, kubeconfig, state, namespaces)
        report["boot_ready"] = True
        report["phase"] = "observe"
        captured, _, _ = stock.observe(kubeconfig, context, state["run"], state["uid"], state["metadata"],
                                       state["probe"]["metadata"]["name"], output)
        if set(captured["gpu_devices"]) != devices:
            codes.append("REQUALIFY_PROJECTION_GPU_BINDING_MISMATCH")
        # A render consistency check only (the launch comes from the render metadata): the window evidence is
        # the engine's own startup line below (`ENGINE_WINDOW_MISMATCH`, `engine_window`).
        if captured["target"]["comparison_config"]["launch"].get("max_model_len") != window:
            codes.append("REQUALIFY_PROJECTION_WINDOW_NOT_DECLARED")
        report["phase"] = "lifecycle"
        report["lifecycle"] = lifecycle_loaded(state, version)
        codes += report["lifecycle"]["codes"]
        report["phase"] = "overlay"
        overlay = overlay_readiness(stock, kubeconfig, state, captured)
        report.update({key: overlay[key] for key in ("overlay_qualification", "lif01_overlay", "sup04")})
        codes += overlay["reason_codes"]
        if codes:
            raise ValueError("REQUALIFY_PROJECTION_NOT_READY")
        report["phase"] = "products"
        # The same probe-to-engine allowance as the main boot (port 8000 only).
        for name, spec in stock.fixed_network_policies(state["run"], serving=True).items():
            if name != "deny-all":
                stock.add_network_policy(kubeconfig, state["run"], name, spec)
        stock.save(output, "network-isolation.json", stock.verify_network(kubeconfig, state["run"], serving=True))
        inputs, products, product_codes = projection_products(stock, state, captured, projection)
        codes += [code.removeprefix("projection:") for code in product_codes]
        report["products_run"] = products is not None
        report["served_requests"] = requal_projection.served(products)
        report["phase"] = "engine-log"
        log = engine_log_text(stock, kubeconfig, state)
        report["engine_window"] = requal_projection.engine_window(captured["target"]["comparison_config"]["launch"], log,
                                                                  run=state["run"])
        if report["engine_window"]["engine_max_model_len"] != window:
            codes.append("REQUALIFY_PROJECTION_ENGINE_WINDOW_MISMATCH")
    except Exception as error:  # noqa: BLE001 - the report records where it stopped
        if str(error) == "REQUALIFY_PROJECTION_NOT_READY" or not report["boot_ready"]:
            if not report["boot_ready"]:
                codes.append("REQUALIFY_PROJECTION_BOOT_FAILED:" + stock.diagnostic(error))
            # Before teardown: the readiness facts the GPU run reports (e.g. a window the engine refuses).
            report["readiness_diagnostics"] = projection_boot_diagnostics(stock, kubeconfig, state)
        else:
            codes += ["REQUALIFY_PROJECTION_CAPTURE_FAILED", stock.diagnostic(error)]
    teardown = report["teardown"]
    run = state["run"]
    if run in namespaces:
        state.setdefault("uid", namespaces[run])
        try:
            remove_workloads(stock, kubeconfig, state)
            teardown["workloads_removed"] = True
        except Exception as error:  # noqa: BLE001
            codes += ["REQUALIFY_PROJECTION_WORKLOADS_NOT_REMOVED", stock.diagnostic(error)]
        teardown["namespace_cleanup"] = stock.cleanup_namespaces(kubeconfig, {run: namespaces.pop(run)})[run]
        if teardown["namespace_cleanup"] != "owned_namespace_removed":
            codes.append("REQUALIFY_PROJECTION_NAMESPACE_CLEANUP_UNVERIFIED")
    try:
        release_gpu(stock, kubeconfig, releases)
        teardown["gpu_idle"] = True
    except Exception as error:  # noqa: BLE001
        codes += ["REQUALIFY_PROJECTION_GPU_NOT_RELEASED", stock.diagnostic(error)]
    report["gpu_seconds"] = round(time.monotonic() - started, 1)
    if log is not None and products is not None:
        # Host only from here (the GPU is released): this boot's records, its chain checks, the bundles.
        report["phase"] = "qualify"
        try:
            from guard.collectors import lifecycle
            copies = copy_records(state, output / "records")
            files = [path for folder in copies.values() for path in folder.rglob("*") if path.is_file()]
            report["records"] = {Path(path).relative_to(output).as_posix(): digest
                                 for path, digest in requal_run.records_manifest(files).items()}
            prepared = lifecycle.load_prepared(state["lifecycle_prepared"])
            rows, row_codes = requal_run.lifecycle_rows(copies["lifecycle"], prepared)
            events = requal_run.callback_events(copies["callbacks"])
            ownership = state["chain"].get("import_ownership") or {"composed": [], "stacked": {}, "callback_owned": []}
            # No fixed case on this boot: every selection row belongs to a product request the engine served.
            checks = requal_run.chain_checks(version, ownership, rows, events, log, {},
                                             claimed=sensor_chain.lifecycle_modules(campaign_profile(version)),
                                             extra_served=report["served_requests"])
            checks["codes"] = row_codes + checks["codes"]
            checks["passed"] = not checks["codes"]
            report["chain_checks"] = checks
            stock.save(output, f"chain-checks-{version}.json", checks)
            codes += checks["codes"]
            environment = captured["environment"]
            image = environment.engine.image_digest
            if state["native_input"]["manifest"]["image"] != image:
                codes.append("REQUALIFY_PROJECTION_NATIVE_INPUT_IMAGE_MISMATCH")
            report["projections"] = requal_projection.qualify_projections(
                bundles, products, inputs, engine=environment.engine.name, version=version, image=image,
                runtime=projection["runtime"], chain_ok=checks["passed"], review=requal_projection.review_codes,
                engine_window=report["engine_window"])
            for kind, row in report["projections"].items():
                codes += [f"{kind}:{code}" for code in row.get("review_codes", row.get("codes", []))]
        except Exception as error:  # noqa: BLE001
            codes += ["REQUALIFY_PROJECTION_QUALIFY_FAILED", stock.diagnostic(error)]
    report["phase"] = "done"
    report["reason_codes"] = list(dict.fromkeys("projection:" + code for code in codes))
    stock.save(output, f"projection-boot-{version}.json", report)
    return report


def requalify_version(stock, kubeconfig, context, devices, releases, state, namespaces, output, tag, *, projection=None):
    """Boot one version with the re-qualification overlay, send the fixed cases, tear down, then qualify.

    `projection` ({"pack", "model_root", "runtime", "state", "window", "error"}, 2026-12-08 decision (A)): after
    this boot is torn down and its producer bundles are written, the REQ-08·09 projection boot of the same
    version (`projection_version`, `state` rendered with `window`) runs the product executors; its bundles go
    to `output/projections/<kind>/`. Every projection code is `projection:`-prefixed.
    """
    version = state["release"]["version"]
    report = {"schema": requal_run.VERSION_SCHEMA, **requal_run.LABELS, "note": requal_run.NOTE, "version": version,
              "side": state["side"], "run": state["run"], "phase": "boot", "boot_ready": False, "lifecycle": None,
              "overlay_qualification": None, "lif01_overlay": None, "sup04": None, "overlay_code": None,
              "cases_sent": False, "records": None, "chain_checks": None, "cudagraph_mode": None, "producers": {},
              "projections": {}, "projection_served_requests": 0, "projection_boot": None,
              "teardown": {"workloads_removed": False, "namespace_cleanup": None, "gpu_idle": False},
              "reason_codes": [], "verdict": "FAILED"}
    codes = report["reason_codes"]
    fixed = requal_run.cases()
    captured, outcomes, log = None, None, None
    started = time.monotonic()
    try:
        print("requalify-start-" + version, flush=True)
        boot(stock, kubeconfig, state, namespaces)
        report["boot_ready"] = True
        report["phase"] = "observe"
        captured, _, _ = stock.observe(kubeconfig, context, state["run"], state["uid"], state["metadata"],
                                       state["probe"]["metadata"]["name"], output)
        if set(captured["gpu_devices"]) != devices:
            codes.append("REQUALIFY_GPU_BINDING_MISMATCH")
        report["phase"] = "lifecycle"
        report["lifecycle"] = lifecycle_loaded(state, version)
        codes += report["lifecycle"]["codes"]
        report["phase"] = "overlay"
        overlay = overlay_readiness(stock, kubeconfig, state, captured)
        report.update({key: overlay[key] for key in ("overlay_qualification", "lif01_overlay", "sup04")})
        codes += overlay["reason_codes"]
        try:
            report["overlay_code"] = overlay_code_declaration(state)
        except (KeyError, OSError, ValueError) as error:
            codes += ["REQUALIFY_OVERLAY_CODE_UNAVAILABLE", stock.diagnostic(error)]
        stock.save(output, "image-sources-status.json",
                   {"error": image_sources(stock, kubeconfig, captured["target"], output)})
        if codes:
            raise ValueError("REQUALIFY_NOT_READY_FOR_CASES")
        report["phase"] = "cases"
        # The same probe-to-engine allowance as the campaign's ordinary checks (port 8000 only).
        for name, spec in stock.fixed_network_policies(state["run"], serving=True).items():
            if name != "deny-all":
                stock.add_network_policy(kubeconfig, state["run"], name, spec)
        stock.save(output, "network-isolation.json", stock.verify_network(kubeconfig, state["run"], serving=True))
        target = captured["target"]
        # The native-input matrix (REQ-08·09 producer cases) sizes its length challenges from the engine's
        # own input window, read from the captured launch; a target without it stops before any send.
        # The REQ-08·09 product executors do not run on this boot (2026-12-08 decision (A)): they run on the
        # projection boot below, so the selection rows here are the fixed cases only.
        fixed = requal_run.cases(max_model_len=target["comparison_config"]["launch"]["max_model_len"])
        plan = requal_run.send_plan(fixed, target["model_mapping"]["served_model_name"], tag)
        outcomes = requal_run.send(stock, kubeconfig, target, plan)
        report["cases_sent"] = True
        stock.save(output, "outcomes.json", outcomes)
        report["phase"] = "engine-log"
        log = engine_log_text(stock, kubeconfig, state)
    except Exception as error:  # noqa: BLE001 - the report records where it stopped
        if str(error) != "REQUALIFY_NOT_READY_FOR_CASES":
            codes += ["REQUALIFY_BOOT_NOT_READY" if not report["boot_ready"] else "REQUALIFY_CAPTURE_FAILED",
                      stock.diagnostic(error)]
    teardown = report["teardown"]
    run = state["run"]
    if run in namespaces:
        state.setdefault("uid", namespaces[run])
        try:
            remove_workloads(stock, kubeconfig, state)
            teardown["workloads_removed"] = True
        except Exception as error:  # noqa: BLE001
            codes += ["REQUALIFY_WORKLOADS_NOT_REMOVED", stock.diagnostic(error)]
        teardown["namespace_cleanup"] = stock.cleanup_namespaces(kubeconfig, {run: namespaces.pop(run)})[run]
        if teardown["namespace_cleanup"] != "owned_namespace_removed":
            codes.append("REQUALIFY_NAMESPACE_CLEANUP_UNVERIFIED")
    try:
        release_gpu(stock, kubeconfig, releases)
        teardown["gpu_idle"] = True
    except Exception as error:  # noqa: BLE001
        codes += ["REQUALIFY_GPU_NOT_RELEASED", stock.diagnostic(error)]
    report["gpu_seconds"] = round(time.monotonic() - started, 1)
    if report["cases_sent"]:
        # Host only from here (the GPU is released): records, chain checks, positive cases, controls, bundles.
        report["phase"] = "qualify"
        try:
            from guard.collectors import engine_callbacks, lifecycle
            copies = copy_records(state, output / "records")
            files = [path for folder in copies.values() for path in folder.rglob("*") if path.is_file()]
            report["records"] = {Path(path).relative_to(output).as_posix(): digest
                                 for path, digest in requal_run.records_manifest(files).items()}
            prepared = lifecycle.load_prepared(state["lifecycle_prepared"])
            rows, row_codes = requal_run.lifecycle_rows(copies["lifecycle"], prepared)
            events = requal_run.callback_events(copies["callbacks"])
            ownership = state["chain"].get("import_ownership") or {"composed": [], "stacked": {}, "callback_owned": []}
            # The modules this version's own lifecycle composite claims (/37 has no termination member),
            # never the version-agnostic default tables. The fixed cases are the only requests of this boot.
            checks = requal_run.chain_checks(version, ownership, rows, events, log, outcomes,
                                             claimed=sensor_chain.lifecycle_modules(campaign_profile(version)))
            checks["codes"] = row_codes + checks["codes"]
            checks["passed"] = not checks["codes"]
            report["chain_checks"] = checks
            stock.save(output, f"chain-checks-{version}.json", checks)
            codes += checks["codes"]
            mode, mode_codes = requal_run.cudagraph_mode(log, events)
            report["cudagraph_mode"] = {"declared": mode, "codes": mode_codes}
            codes += mode_codes
            native = state.get("native_input")
            native_input = None if native is None else {
                "prepared": native["assets"], "capture": copies["native-input"], "uid": ENGINE_UID}
            sources_path = output / "image-sources.json"
            sources = json.loads(sources_path.read_bytes()) if sources_path.is_file() else None
            environment = captured["environment"]
            image = environment.engine.image_digest
            if native is not None and native["manifest"]["image"] != image:
                codes.append("REQUALIFY_NATIVE_INPUT_IMAGE_MISMATCH")
            report["producers"] = requal_run.qualify_side(
                output / "producers", engine=environment.engine.name, version=version, image=image, fixed=fixed,
                outcomes=outcomes, events=events, secret=engine_callbacks.load_secret(state["callback_prepared"]),
                mode=mode, mode_codes=mode_codes, chain_ok=checks["passed"],
                callback_prepared=Path(state["callback_prepared"]).parent, tag=tag, records=report["records"],
                native=native_input, image_sources=sources, review=requal_run.review_codes)
            for key, row in report["producers"].items():
                codes += [f"{key}:{code}" for code in row.get("review_codes", row.get("codes", []))]
        except Exception as error:  # noqa: BLE001
            codes += ["REQUALIFY_QUALIFY_FAILED", stock.diagnostic(error)]
    if projection is not None:
        # The REQ-08·09 projection boot (2026-12-08 decision (A)) only after this boot was torn down with the
        # GPU idle; its own guard keeps every exception under `projection:`, so the producer bundles above
        # stay offered whatever happens there.
        report["phase"] = "projection"
        try:
            if projection.get("error") is not None or projection.get("state") is None:
                codes.append("projection:" + (projection.get("error") or "REQUALIFY_PROJECTION_WINDOW_UNAVAILABLE"))
            elif not report["cases_sent"] or not teardown["gpu_idle"]:
                codes.append("projection:REQUALIFY_PROJECTION_BOOT_SKIPPED_MAIN_INCOMPLETE")
            else:
                boot_report = projection_version(
                    stock, kubeconfig, context, devices, releases, projection["state"], namespaces,
                    _owned_directory(output / "projection-boot", 0o700), projection, bundles=output / "projections")
                report["projection_boot"] = boot_report
                report["projections"] = boot_report["projections"]
                report["projection_served_requests"] = boot_report["served_requests"]
                codes += boot_report["reason_codes"]
        except Exception as error:  # noqa: BLE001 - recorded, the producer bundles stay offered
            codes += ["projection:REQUALIFY_PROJECTION_FAILED", "projection:" + stock.diagnostic(error)]
    report["phase"] = "done"
    report["reason_codes"] = list(dict.fromkeys(codes))
    report["verdict"] = "READY" if not report["reason_codes"] else "FAILED"
    stock.save(output, f"requalify-{version}.json", report)
    return report


def requalify(args):
    """Re-qualify the producers on both versions in order; stop at the first version that did not boot."""
    import signal
    from datetime import datetime
    import stock_capture as stock
    from guard.models import load_pack
    from guard.update_validation import _plain_path
    from tools import campaign_config as campaign

    root = _plain_path(args.root).resolve(strict=True)
    if root.parent != stock.RUN_ROOT.resolve(strict=True) or os.geteuid() != 0:
        raise ValueError("EXACT_OWNED_NODE_ROOT_REQUIRED")
    signal.signal(signal.SIGTERM, stock.interrupted)
    os.environ["KUBECONFIG"] = str(args.kubeconfig)
    kubeconfig = args.kubeconfig
    export = _owned_directory(root / "requalify", 0o700)
    result = {"schema": requal_run.SCHEMA, **requal_run.LABELS, "note": requal_run.NOTE, **stock.source_provenance(),
              "phase": "preflight", "verdict": "FAILED", "reason_codes": [], "versions": {},
              "namespace_cleanup": {}, "stale_namespaces_removed": [], "producer_keys": list(requal_run.PRODUCER_KEYS),
              "reviewable": {}, "estimated_node_hourly_usd": supply_window.NODE_HOURLY_USD}
    namespaces = {}
    started = time.monotonic()
    try:
        deadline = datetime.fromisoformat(os.environ["BYUL_SESSION_DEADLINE"].replace("Z", "+00:00"))
        pack = load_pack(stock.UPDATE / "packs/PACK-BASELINE")
        checks = campaign.single_gpu_checks(pack)
        approved, releases = stock.preflight(args.reference)
        stock.require_model(root, args.model_root, approved)
        # The product raise-site lookup selects its row with the node interpreter: it must be the engine image
        # interpreter the native-input part uses, checked before any cluster change or GPU cost.
        result["phase"] = "host-runtime"
        result["host_runtime"] = requal_projection.host_runtime()
        if result["host_runtime"] != requal_run.NATIVE_RUNTIME:
            result["reason_codes"].append("REQUALIFY_HOST_RUNTIME_MISMATCH")
            raise ValueError("REQUALIFY_HOST_RUNTIME_MISMATCH")
        result["phase"] = "stale-namespaces"
        remove_stale_namespaces(stock, kubeconfig, result["stale_namespaces_removed"])
        result["phase"] = "host"
        context, devices = release_gpu(stock, kubeconfig, releases)
        result["phase"] = "prepare-sensors"
        states = {side: prepare_side(stock, root, side, releases[side], args.model_root,
                                     collection_probe="OBS-11" in checks, requalify=True) for side in SIDES}
        result["sensor_overlay_conditions"] = sensor_overlay_conditions(states)
        # The REQ-08·09 projection boot of each version (2026-12-08 decision (A)): the window comes from the
        # REQ-09 policy chain (input limit + 1 output token); without it the main boots still run and each
        # version records `projection:REQUALIFY_PROJECTION_WINDOW_UNAVAILABLE`. Host only, before any boot.
        result["phase"] = "prepare-projection"
        projection_states, projection_error = {}, None
        try:
            window, window_source = requal_projection.projection_window(pack)
            result["projection_window"] = {"max_model_len": window, "policy_source_sha256": window_source,
                                           "approved_max_model_len": stock.APPROVED_MAX_MODEL_LEN}
        except (KeyError, OSError, TypeError, ValueError) as error:
            window, projection_error = None, "REQUALIFY_PROJECTION_WINDOW_UNAVAILABLE"
            result["projection_window"] = {"error": stock.diagnostic(error)}
        if window is not None:
            try:
                projection_states = {side: prepare_side(stock, root, side + PROJECTION_SIDE_SUFFIX, releases[side],
                                                        args.model_root, collection_probe="OBS-11" in checks,
                                                        requalify=True, projection_window=window)
                                     for side in SIDES}
            except Exception as error:  # noqa: BLE001 - recorded; the main boots and producer bundles still run
                projection_states, projection_error = {}, "REQUALIFY_PROJECTION_PREPARE_FAILED"
                result["projection_window"]["prepare_error"] = stock.diagnostic(error)
                result["projection_window"].update(exception_record(error))
        result["phase"] = "chain-ownership"
        ownership, refused = requalify_ownership(states)
        # The projection boot carries the same chain: its table is checked against the same approved table.
        projection_ownership, projection_refused = requalify_ownership(projection_states)
        refused += [code.replace(":", ":projection:", 1) for code in projection_refused]
        stock.save(export, "chain-ownership.json", {"schema": requal_run.CHAIN_OWNERSHIP_SCHEMA, "versions": ownership,
                                                    "projection_versions": projection_ownership})
        if refused:
            # Design 0.2: a table the user has not approved (or a changed one) never boots.
            result["reason_codes"] += refused
            raise ValueError("REQUALIFY_CHAIN_OWNERSHIP_REFUSED")
        if set(STARTUP_TRACE_CHECKS) & set(checks):
            # The same owned startup trace as the campaign (the Pod spec is unchanged by it).
            policy = campaign_policy(pack, checks, deadline, engine=getattr(args, "engine", None))
            for side, state in states.items():
                try:
                    state["startup_trace"] = startup_trace_profile(state["release"], policy.source_document_sha256,
                                                                   trace_session())
                except (KeyError, TypeError, ValueError) as error:
                    result.setdefault("startup_trace_errors", {})[side] = stock.diagnostic(error)
        failed = False
        for side in SIDES:
            state = states[side]
            version = state["release"]["version"]
            if failed:
                result["versions"][version] = {"side": side, "verdict": "NOT_ATTEMPTED",
                                               "reason_codes": ["REQUALIFY_NOT_ATTEMPTED"]}
                continue
            result["phase"] = "version-" + side
            report = requalify_version(stock, kubeconfig, context, devices, releases, state, namespaces,
                                       _owned_directory(export / side, 0o700), root.name + "-" + side,
                                       projection={"pack": pack, "model_root": args.model_root,
                                                   "runtime": result["host_runtime"], "window": window,
                                                   "state": projection_states.get(side), "error": projection_error})
            result["versions"][version] = {"side": side, "verdict": report["verdict"],
                                           "reason_codes": report["reason_codes"], "report": f"{side}/requalify-{version}.json",
                                           "gpu_seconds": report["gpu_seconds"]}
            result["namespace_cleanup"][state["run"]] = report["teardown"]["namespace_cleanup"]
            boot_report = report.get("projection_boot")
            if boot_report is not None:
                result["namespace_cleanup"][boot_report["run"]] = boot_report["teardown"]["namespace_cleanup"]
                result["versions"][version]["projection_gpu_seconds"] = boot_report["gpu_seconds"]
            # A bundle is offered only when the version itself has no failure outside the producer rows
            # (engine log, cudagraph mode, records, teardown, image): another key's refusal does not block it.
            version_codes = [code for code in report["reason_codes"]
                             if not code.startswith((*(key + ":" for key in requal_run.PRODUCER_KEYS), "projection:"))]
            result["reviewable"][version] = sorted(key for key, row in report["producers"].items()
                                                   if not version_codes and row.get("bundle")
                                                   and row.get("review_codes") == [])
            # A projection bundle is offered on the same rule, named `projection:<kind>`, and only when its own
            # boot has no failure outside the projection kinds (window, readiness, chain, teardown, image).
            boot_codes = [code for code in (boot_report or {}).get("reason_codes", ['projection:REQUALIFY_PROJECTION_NOT_RUN'])
                          if not code.startswith(tuple(f"projection:{kind}:" for kind in requal_projection.KINDS))]
            result["reviewable"][version] += sorted("projection:" + kind for kind, row in report["projections"].items()
                                                    if not version_codes and not boot_codes and row.get("bundle")
                                                    and row.get("review_codes") == [])
            failed = not report["boot_ready"] or not report["cases_sent"]
        result["phase"] = "done"
    except Exception as error:  # noqa: BLE001 - the result records where it stopped
        result["reason_codes"].append("REQUALIFY_" + result["phase"].upper().replace("-", "_") + "_FAILED")
        result["diagnostic"] = stock.diagnostic(error)
        result.update(exception_record(error))
    except KeyboardInterrupt:
        result["reason_codes"].append("REQUALIFY_INTERRUPTED")
        result["diagnostic"] = "interrupted during " + result["phase"]
        raise
    finally:
        if namespaces:
            result["namespace_cleanup"].update(stock.cleanup_namespaces(kubeconfig, namespaces))
        for version, row in result["versions"].items():
            result["reason_codes"] += [f"{version}:{code}" for code in row["reason_codes"]]
        leaked = requal_run.owned_files(export)
        if leaked:
            result["reason_codes"].append("REQUALIFY_RESULT_OBJECTS_PRESENT")
        ready = (result["phase"] == "done" and len(result["versions"]) == len(SIDES)
                 and all(row["verdict"] == "READY" for row in result["versions"].values())
                 and set(result["namespace_cleanup"].values()) == {"owned_namespace_removed"} and not leaked)
        if not ready and not result["reason_codes"]:
            result["reason_codes"].append(
                "REQUALIFY_CLEANUP_UNVERIFIED" if result["phase"] == "done" else "REQUALIFY_INCOMPLETE")
        result["elapsed_seconds"] = round(time.monotonic() - started, 1)
        result["estimated_workload_usd"] = round(result["elapsed_seconds"] / 3600 * supply_window.NODE_HOURLY_USD, 2)
        result["verdict"] = "READY" if ready else "FAILED"
        stock.save(export, "requalify.json", result)
        print(json.dumps({"verdict": result["verdict"], "reason_codes": result["reason_codes"],
                          **{key: result[key] for key in ("error_type", "missing_module") if key in result}}), flush=True)
    return result["verdict"] == "READY"


if __name__ == "__main__":
    import argparse
    import sys
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--root", required=True, type=Path)
    parser.add_argument("--kubeconfig", required=True, type=Path)
    parser.add_argument("--reference", required=True, type=Path)
    parser.add_argument("--model-root", required=True, type=Path)
    # Readiness check only (section 6 step 4): boot each version, check, tear down; no guard update.
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--preboot", action="store_true")
    # Producer re-qualification run (2026-12-04 decision): separate from measurement, no RES.
    mode.add_argument("--requalify", action="store_true")
    # Campaign only: a non-MVP comparison pair of catalog releases, "BASELINE,CANDIDATE" (2026-12-06).
    parser.add_argument("--pair", type=lambda value: tuple(value.split(",")))
    # Campaign pair only: the engine whose provider release rows name the pair (2026-12-13, e.g. sglang).
    # Omitted, the pair is read from the vLLM rows exactly as before.
    parser.add_argument("--engine")
    arguments = parser.parse_args()
    if arguments.pair is not None and (arguments.preboot or arguments.requalify):
        parser.error("--pair is for the campaign only")
    if arguments.engine is not None and (arguments.pair is None
                                         or not re.fullmatch(r"[a-z][a-z0-9_.-]{0,63}", arguments.engine)):
        parser.error("--engine names the engine of a campaign --pair")
    step = preboot if arguments.preboot else requalify if arguments.requalify else execute
    sys.exit(0 if step(arguments) else 1)
