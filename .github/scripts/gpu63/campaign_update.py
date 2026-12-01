"""One-button campaign front step on the owned L4 (2026-11-30 user decision A).

Per version one engine Pod carries every guard sensor through the sensor chain, and
one `guard update` (all selected checks, `after_baseline` candidate binding) runs
both versions. guard never deploys: this front step does, outside the product.

Parts that need no cluster:
- `attach_sensors`: mounts, environment and the LIF-14 profiler arguments added to
  the stock engine Pod, returned as the `guard_sensor_overlay` declaration that
  LIF-01 accepts (only closed values; anything else still disqualifies it).
- `handoff`: after guard marks the baseline as dispatched, remove the baseline
  workload, start the candidate, verify it and only then publish the candidate
  inputs, inside guard's read-only transition wait.
"""
from __future__ import annotations

from copy import deepcopy
import json
import os
from pathlib import Path
import time

from guard.adapters.vllm_campaign_lifecycle_sensor import CAMPAIGN_030_PROFILE, CAMPAIGN_031_PROFILE
from guard.collectors import sensor_chain
from guard.executors.kubernetes_normal_startup_load import SENSOR_OVERLAY_SCHEMA
from guard.runtime.kubernetes_transition import MAX_TRANSITION_SECONDS

# The composite lifecycle profile of each release in the MVP pair (operator data).
CAMPAIGN_PROFILES = {"0.30.0": CAMPAIGN_030_PROFILE, "0.31.0": CAMPAIGN_031_PROFILE}
PROFILER_MIDDLEWARE = "guard_lifecycle_sensor.Middleware"
LIFECYCLE_SETTINGS = "/guard-lifecycle/settings.json"
PROFILER_TRACES = "/guard-profiler-traces"
# guard waits at most this long for the candidate; the campaign config sets this bound.
TRANSITION_WAIT_SECONDS = MAX_TRANSITION_SECONDS
# In-container mount points a campaign engine Pod may add, and whether each is writable.
SENSOR_MOUNTS = {
    "sensor-chain": (sensor_chain.CHAIN_ROOT, True),
    "lifecycle-assets": (sensor_chain.ROOTS["lifecycle"], True),
    "lifecycle-data": (sensor_chain.ROOTS["lifecycle"] + "/data", False),
    "engine-callbacks": (sensor_chain.ROOTS["engine_callbacks"], True),
    "native-input": (sensor_chain.ROOTS["native_input"], True),
    "native-input-data": (sensor_chain.ROOTS["native_input"] + "/data", False),
    "profiler-traces": (PROFILER_TRACES, False),
}
REQUIRED_MOUNTS = {"sensor-chain", "lifecycle-assets", "lifecycle-data", "profiler-traces"}
PART_MOUNTS = {"lifecycle": {"lifecycle-assets"}, "engine_callbacks": {"engine-callbacks"},
               "native_input": {"native-input", "native-input-data"}}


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


def attach_sensors(deployment, metadata, hosts, parts, session):
    """Add the sensors to a rendered stock engine Deployment in place.

    `hosts`: {mount name: host directory}; `parts`: the chain parts {sensor: sha256}.
    The original argv in `metadata["launch"]` stays unchanged: LIF-01 compares the
    running argv with it plus the declared overlay. Returns that overlay.
    """
    if (type(hosts) is not dict or set(hosts) - set(SENSOR_MOUNTS) or not REQUIRED_MOUNTS <= set(hosts)
            or any(type(v) is not str or not v.startswith("/") for v in hosts.values())
            or type(parts) is not dict or "lifecycle" not in parts
            or set().union(*(PART_MOUNTS[name] for name in parts if name in PART_MOUNTS)) - set(hosts)
            or set(parts) - set(PART_MOUNTS)):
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
    overlay_env = {"PYTHONPATH": sensor_chain.pythonpath(parts), "GUARD_LIFECYCLE_CONFIG": LIFECYCLE_SETTINGS}
    env_rows = [{"name": name, "value": value} for name, value in overlay_env.items()]
    volumes, mounts = [], []
    for name in SENSOR_MOUNTS:  # Fixed order: a parent mount precedes its nested mounts.
        if name in hosts:
            path, read_only = SENSOR_MOUNTS[name]
            volumes.append({"name": name, "hostPath": {"path": hosts[name], "type": "Directory"}})
            mounts.append({"name": name, "mountPath": path, "readOnly": read_only})
    overlay_args = profiler_args(session)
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


def campaign_policy(pack, checks, deadline):
    """The confirmed enterprise decision chain over the single-L4 campaign scope."""
    from datetime import timedelta
    from guard.models import DataOrigin, Policy, PolicyStatus, new_id, utcnow
    from tools import campaign_config as campaign
    values, source = campaign.enterprise_policy_values(pack, checks)
    return Policy(id=new_id("POL"), data_origin=DataOrigin.DECLARED, status=PolicyStatus.DRAFT,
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


def prepare_side(stock, root, side, release, model_root):
    """Lifecycle assets, the sensor chain and the sensor-carrying engine Pod of one version."""
    import shutil
    from guard.collectors import lifecycle
    folder = _owned_directory(root / side, 0o755)
    assets = folder / "lifecycle-prepared"
    prepared = lifecycle.prepare_assets(assets, stock.UPDATE.parent, profile=campaign_profile(release["version"]))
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
    journal = _owned_directory(folder / "lifecycle-data", 0o755)
    _owned_directory(journal / prepared["session"], 0o700, engine=True)
    traces = _owned_directory(folder / "profiler-traces", 0o755)
    _owned_directory(traces / prepared["session"], 0o700, engine=True)
    chain = sensor_chain.prepare(folder / "sensor-chain", {"lifecycle": pod_assets})
    parts = {row["name"]: row["sitecustomize_sha256"] for row in chain["parts"]}
    run = root.name + "-" + side
    metadata, deployment, probe, cache = stock.render_side(root, run, release, model_root)
    hosts = {"sensor-chain": str(folder / "sensor-chain"), "lifecycle-assets": str(pod_assets),
             "lifecycle-data": str(journal), "profiler-traces": str(traces)}
    overlay = attach_sensors(deployment, metadata, hosts, parts, prepared["session"])
    return {"side": side, "run": run, "release": release, "metadata": metadata, "deployment": deployment,
            "probe": probe, "cache": cache, "folder": folder, "overlay": overlay,
            "lifecycle_prepared": assets / "manifest.json", "session": prepared["session"], "chain": chain}


def boot(stock, kubeconfig, state, namespaces):
    """Owned namespace, deny-all network, the engine Deployment and the probe; wait until Ready."""
    run, cache = state["run"], state["cache"]
    cache.mkdir(mode=0o700, parents=True)
    os.chown(cache, ENGINE_UID, 0)
    (cache / "home").mkdir(mode=0o700)
    os.chown(cache / "home", ENGINE_UID, 0)
    namespace = stock.create(kubeconfig, {"apiVersion": "v1", "kind": "Namespace", "metadata": {
        "name": run, "labels": {"byul.lab/owned": "true", stock.LABEL: run, "guard.run": run}}})
    uid = namespace["metadata"]["uid"]
    namespaces[run] = uid
    account = stock.default_service_account(kubeconfig, run, uid, wait=True)
    stock.add_network_policy(kubeconfig, run, "deny-all", stock.DENY_ALL)
    stock.verify_network(kubeconfig, run, serving=False)
    stock.create(kubeconfig, state["deployment"])
    stock.create(kubeconfig, state["probe"])
    stock.kube(kubeconfig, "-n", run, "rollout", "status", "deployment/serving-engine",
               f"--timeout={ROLLOUT_SECONDS}s", timeout=ROLLOUT_SECONDS + 5)
    stock.kube(kubeconfig, "-n", run, "wait", "--for=condition=Ready", f"pod/{state['probe']['metadata']['name']}",
               "--timeout=60s", timeout=65)
    state.update(uid=uid, account_uid=account)


def observe_side(stock, kubeconfig, context, state, devices, output, *, declared=None):
    captured, identities, prefix_error = stock.observe(
        kubeconfig, context, state["run"], state["uid"], state["metadata"], state["probe"]["metadata"]["name"],
        output, declared_environment=declared)
    if set(captured["gpu_devices"]) != devices:
        raise ValueError("EXACT_SINGLE_GPU_BINDING_MISMATCH")
    for name, spec in stock.fixed_network_policies(state["run"], serving=True).items():
        if name != "deny-all":
            stock.add_network_policy(kubeconfig, state["run"], name, spec)
    stock.save(output, "network-isolation.json", stock.verify_network(kubeconfig, state["run"], serving=True))
    stock.save(output, "startup-prefix-status.json", {"error": prefix_error})
    state.update(captured=captured, identities=identities)
    return captured


def campaign_configuration(pack, envs, checks, targets, states, store, scenarios):
    """The one campaign TOML, with each version's shared lifecycle prepared and LIF-07 scenarios."""
    from guard.configuration import SHARED_LIFECYCLE_SESSION_ORDER
    from tools import campaign_config as campaign
    config = campaign.build(pack, envs, checks, targets, store=str(store))
    fragments = [(side, {pack.checks[cid].executor: {"prepared": str(states[side]["lifecycle_prepared"])}}, cid)
                 for side in SIDES for cid in SHARED_LIFECYCLE_SESSION_ORDER
                 if cid in config["update"]["allowed_checks"]]
    merged = campaign.merge_fragments(config, pack, fragments)
    declared = campaign.declare_scenarios(config, pack, envs, scenarios)
    return config, {"fragments": merged, "declared_scenarios": declared,
                    "operator_declarations": campaign.operator_declarations(pack, config)}


class GuardRun:
    """`guard update` of the campaign in a thread; the front step watches its run folder."""

    def __init__(self, store, pack, envs, policy, config, run_dir):
        import threading
        self.args = (store, pack, envs, policy, config, run_dir)
        self.report = None
        self.failed = None
        self.error = None
        self.thread = threading.Thread(target=self._run, name="guard-update", daemon=True)

    def _run(self):
        from guard.application import execute_update
        from guard.models import utcnow
        try:
            self.report, self.failed = execute_update(*self.args, utcnow())
        except Exception as error:  # noqa: BLE001 - recorded in the front-step result
            self.error = error

    def start(self):
        self.thread.start()

    def alive(self):
        return self.thread.is_alive()


def execute(args):
    import signal
    import traceback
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
    result = {"schema": RESULT_SCHEMA, **stock.source_provenance(), "phase": "preflight", "namespace_cleanup": {}}
    namespaces = {}
    guard = None
    try:
        pack = load_pack(stock.UPDATE / "packs/PACK-BASELINE")
        checks = campaign.single_gpu_checks(pack)
        policy = campaign_policy(pack, checks, deadline)
        stock.save(export, "policy.json", policy.model_dump(mode="json"))
        approved, releases = stock.preflight(args.reference)
        stock.save(export, "model-inventory.json", stock.require_model(root, args.model_root, approved))
        context, devices = stock.verify_host(kubeconfig, releases)
        result["phase"] = "prepare-sensors"
        states = {side: prepare_side(stock, root, side, releases[side], args.model_root) for side in SIDES}
        stock.save(export, "sensor-chains.json", {side: states[side]["chain"] for side in SIDES})
        baseline, candidate = states["baseline"], states["candidate"]
        result["phase"] = "start-" + baseline["release"]["version"]
        print(result["phase"], flush=True)
        boot(stock, kubeconfig, baseline, namespaces)
        baseline_dir = _owned_directory(captures / "baseline", 0o700)
        observed = observe_side(stock, kubeconfig, context, baseline, devices, baseline_dir)
        declared = declared_environment(stock, candidate["metadata"], observed["environment"])
        candidate_dir = _owned_directory(captures / "candidate", 0o700)
        declared_path = stock.save(candidate_dir, "declared-environment.json", declared.model_dump(mode="json"))
        envs = [observed["environment"], declared]
        candidate_target = published / "candidate-target.json"
        result["phase"] = "campaign-config"
        config, assembly = campaign_configuration(
            pack, envs, checks, {"baseline": observed["target_path"], "candidate": candidate_target},
            states, root / "store", root / "scenarios")
        campaign.write(config, export / "campaign.toml")
        stock.save(export, "campaign-assembly.json", assembly)
        result.update(selected=checks, environments={"baseline": str(observed["environment_path"]),
                                                     "candidate": str(declared_path)})
        run_dir = root / "update"
        guard = GuardRun(Store(root / "store"), pack, envs, policy, config, run_dir)
        result["phase"] = "guard-update"
        print(result["phase"], flush=True)
        guard.start()

        def remove_baseline():
            cleanup = stock.cleanup_namespaces(kubeconfig, {baseline["run"]: baseline["uid"]})
            result["namespace_cleanup"].update(cleanup)
            if set(cleanup.values()) != {"owned_namespace_removed"}:
                raise ValueError("CAMPAIGN_BASELINE_RELEASE_UNVERIFIED")
            namespaces.pop(baseline["run"])
            # The candidate starts only on an idle, released GPU.
            stock.verify_host(kubeconfig, releases)

        def start_candidate():
            result["phase"] = "start-" + candidate["release"]["version"]
            print(result["phase"], flush=True)
            boot(stock, kubeconfig, candidate, namespaces)
            captured = observe_side(stock, kubeconfig, context, candidate, devices, candidate_dir, declared=declared)
            return {"target": captured["target_path"].read_bytes()}

        remaining = (deadline - datetime.now(deadline.tzinfo)).total_seconds()
        report = handoff(run_dir, guard_alive=guard.alive, remove_baseline=remove_baseline,
                         start_candidate=start_candidate,
                         publish_candidate=lambda captured: publish(candidate_target, captured["target"]),
                         deadline=time.monotonic() + max(0.0, remaining))
        stock.save(export, "handoff.json", report)
        result["phase"] = "guard-update-finish"
        guard.thread.join(max(0.0, (deadline - datetime.now(deadline.tzinfo)).total_seconds()))
        if guard.alive():
            raise ValueError("CAMPAIGN_GUARD_UPDATE_DEADLINE")
        if guard.error is not None:
            raise guard.error
        result.update(phase="report", report_id=guard.report.id, official=guard.report.official, failed=guard.failed,
                      run_dir=str(run_dir))
        (export / "report.json").write_bytes(canonical_json(guard.report.to_dict()))
    except Exception as error:  # noqa: BLE001 - the result records where it stopped
        result.update(error_type=type(error).__name__, diagnostic=stock.diagnostic(error),
                      exception_frames=[{"file": Path(frame.filename).name, "line": frame.lineno, "function": frame.name}
                                        for frame in traceback.extract_tb(error.__traceback__)])
        print(json.dumps({"phase": result["phase"], "diagnostic": result["diagnostic"]}), flush=True)
    finally:
        if namespaces:
            result["namespace_cleanup"].update(stock.cleanup_namespaces(kubeconfig, namespaces))
        if guard is not None and guard.alive():
            result["guard_update_still_running"] = True
        stock.save(export, "result.json", result)
    return "report_id" in result and set(result["namespace_cleanup"].values()) <= {"owned_namespace_removed"}


if __name__ == "__main__":
    import argparse
    import sys
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--root", required=True, type=Path)
    parser.add_argument("--kubeconfig", required=True, type=Path)
    parser.add_argument("--reference", required=True, type=Path)
    parser.add_argument("--model-root", required=True, type=Path)
    sys.exit(0 if execute(parser.parse_args()) else 1)
