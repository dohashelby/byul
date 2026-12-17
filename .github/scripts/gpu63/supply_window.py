"""Per-version supply window of the one-button campaign (2026-12-04 user decision "공급 대조 추가 기동 허용").

guard dispatches a version's main checks, writes `<side>-main-dispatched.txt` and waits. This
front step then removes that version's main engine Pod, boots one owned role Pod per supply
role (normal: the approved model copy; challenge: the same copy with one safetensors shard
replaced), runs the role producer in each, publishes each role's lab target and native
prepared manifest at the paths the campaign TOML already names, and announces their bytes
in `<side>-supply-window.json` (`byul-supply-window/1`). guard pins those bytes, dispatches
the window checks of that side in the same attempt and writes `<side>-dispatched.txt`; only
then are the role namespaces removed.

- Only checks with an implemented window path run here (LIF-01, SUP-07, SUP-05, SUP-09, SUP-10,
  SUP-11, SUP-12).
- LIF-01 and SUP-07 need a real engine GPU boot (a `load` stage cost; a compile cache the engine
  writes and reads), so they run first, on one window GPU Pod per side (`<root>-<side>-wgpu`,
  `supply_lab.engine_pod(physical_gpu=True)`, deny-all, offline) after the main Pod is gone and
  the GPU released. That Pod holds one GPU, so one owned `lab: true` target is written to every
  GPU role path (neither executor rule needs distinct role targets; SUP-05 does and stays
  GPU-less) and the four role sessions run one after another (LIF-01 normal, challenge; SUP-07
  normal, challenge). The Pod stays up until guard's window dispatch has read the records. A GPU
  check whose role record cannot be produced is announced unavailable on its own
  (`diagnostics.unavailable_checks`); the other window checks still run. The GPU Pod requests
  as little as a role Pod, so it stays schedulable beside the GPU-less role Pods.
- The GPU-less role Pods: the SUP-05 producer consumes the copy through the installed vLLM
  weight iterator in a fresh CPU process under the unmodified native lifecycle sensor (no engine
  GPU boot). The SUP-09 producer runs the installed transformers and vLLM config loaders with trust allowed and denied
  over the owned harmless marker module in fresh CPU children (no model copy, no engine GPU
  boot). The SUP-10 producer runs the installed vLLM plugin loaders over the owned harmless
  fixture registered in an isolated site (approved entry points only for normal, approved and
  unapproved for challenge) in fresh CPU children. The SUP-11 producer runs the SUP-09 loader
  matrix with the Python mode (normal, -O, -OO) as the only change between cases of one entry and
  trust value (no engine GPU boot). The SUP-12 producer feeds its own inert fixtures (normal: one
  tensor-only safetensors file; challenge: a tensor-only torch.save file, a safetensors header with an
  OBJECT dtype and a truncated safetensors file) to the installed vLLM default loader with
  `load_format=auto` in fresh network-denied CPU children (no model copy is read, no engine GPU boot).
  LIF-01, SUP-07, SUP-09, SUP-10, SUP-11 and SUP-12 take the product's default lifecycle manifest
  of the role session as their prepared input.
- Engine choice is data (user decisions for SGLang 0.5.22→0.5.23: SUP-07·SUP-12 on 2026-12-15; LIF-01,
  SUP-05·09·10·11 on 2026-12-17; the vLLM descriptions above are the vLLM rows): the producer
  bundle carries the release row's engine (`supply-engine.json`) beside the probes' engine profiles
  (`supply_engine_profiles.json`); a probe with a profile row drives that engine's own boot or loader
  (SUP-07: an owned engine boot on the window GPU Pod; SUP-12: the installed default loader in a GPU-less
  Pod; LIF-01: the engine's own config resolve and offline engine boot on the window GPU Pod; SUP-09·SUP-11:
  the engine's own config loader entry; SUP-10: the engine's plugin groups and case table; SUP-05: the
  installed default weight iterator, recorded by the probe instead of the vLLM-only native17 file-read sensor
  where the row says `prepared: lifecycle`). A stock-only release row names the checks its window runs (`stock_campaign.supply_window`,
  `campaign_update.campaign_window_checks`); every vLLM row keeps the full window. Nothing is attached
  to the served engine. The window Pods read the installed version from the row's package location
  (`stock.release_version_program`). A probe may name why it published no record (`gap_code`); that
  code replaces SUPPLY_WINDOW_ROLE_RECORD_UNPUBLISHED in the announcement (`unpublished_code`).
- Each GPU-less check has its own two role Pods (namespace `<root>-<side>-w<check><role initial>`).
- Every role request carries the side's confirmed enterprise (VE-NURI) policy values of its check.
- Role targets are `lab: true` owned producer targets (the supply-boot executor accepts only
  those); the main campaign target stays `lab: false`.
- Nothing here signs a record or raises an origin: the supply-boot executor keeps its
  DECLARED origin and `supply_boot_record_authenticated = false` (INV-02).
- A window that cannot be prepared is announced as unavailable with a code, so guard aborts
  the window checks with `SUPPLY_WINDOW_UNAVAILABLE` instead of waiting out its bound.

The diagnostics returned (`byul-supply-window-front/1`) are not evidence: seconds per phase,
role Pod and producer identities, probe exit codes and an estimated node cost.
"""
from __future__ import annotations

from hashlib import sha256
import json
import os
from pathlib import Path
import re
import time

ANNOUNCEMENT_SCHEMA = "byul-supply-window/1"
REPORT_SCHEMA = "byul-supply-window-front/1"
# The role probes' engine profiles (2026-12-15): the engine a probe drives comes from this data and the
# bundle's selection (`supply_lab.bundle(engine=...)`), never from an engine name in shared code.
ENGINE_PROFILES = Path(__file__).resolve().with_name("supply_engine_profiles.json")
ENGINE_PROFILES_SCHEMA = "byul-supply-engine-profiles/1"
UNPUBLISHED = "SUPPLY_WINDOW_ROLE_RECORD_UNPUBLISHED"
_CODE = re.compile(r"[A-Z][A-Z0-9_]{0,117}")
# Checks this front step can produce role inputs for (guard SUPPLY_WINDOW_SUPPORTED_CHECKS), in
# production order: the GPU checks first, while no GPU-less role Pod is up yet.
WINDOW_CHECKS = ("LIF-01", "SUP-07", "SUP-05", "SUP-09", "SUP-10", "SUP-11", "SUP-12")
# Before-main checks (2026-12-04 decision "남은 PASS 경로 세 갈래를 연다"): GPU-less role Pods booted after
# the version's engine is ready and removed before any main check (guard `<side>-main-ready.txt` ->
# `<side>-supply-window-before.json` -> `<side>-before-dispatched.txt`). They never mount the main /models.
BEFORE_MAIN_CHECKS = ("SUP-03", "SUP-04")
# Window checks produced on the one window GPU Pod of a side (real engine GPU boots), in order.
GPU_WINDOW_CHECKS = ("LIF-01", "SUP-07")
# Window checks whose role session is the unmodified native lifecycle sensor over a model copy, unless
# the engine's profile row names another prepared input (`native_window_checks`; 2026-12-17: SGLang
# SUP-05 has no product native file-read sensor, its probe records the consumption itself).
NATIVE_WINDOW_CHECKS = frozenset({"SUP-05"})
ROLES = ("normal", "challenge")
ROLE_FILES = ("target", "prepared")
POLL_SECONDS = 1.0
ROLE_RECEIPT_SECONDS = 1500
POD_READY_SECONDS = 135
# The GPU roles stop being requested after this many seconds of a side's GPU part; the rest of
# the GPU checks are announced unavailable (SUPPLY_WINDOW_GPU_TIME_BUDGET) so the GPU-less checks
# still fit in guard's bounded wait.
GPU_WINDOW_SECONDS = 2100
# Diagnostic estimate only (not evidence, not measured): rough seconds one side's window takes per
# check. LIF-01: copy, hash, parse and one engine GPU load per role; SUP-07: three engine GPU boots
# (cold, warm, tampered); SUP-05: two model copies and weight iterations; the rest: CPU children.
ESTIMATED_SECONDS = {"LIF-01": 720, "SUP-07": 900, "SUP-05": 900, "SUP-09": 240, "SUP-10": 240,
                     "SUP-11": 300, "SUP-12": 180, "SUP-03": 420, "SUP-04": 300}
# On-demand g6.2xlarge (single L4) in the owned account, used only for the diagnostic estimate.
NODE_HOURLY_USD = 1.27


def estimate(checks):
    """Expected seconds and node cost of one side's window over `checks` (diagnostic, not evidence)."""
    seconds = sum(ESTIMATED_SECONDS[cid] for cid in checks)
    return {"seconds": seconds, "node_cost_usd": round(seconds / 3600 * NODE_HOURLY_USD, 4),
            "gpu_seconds": sum(ESTIMATED_SECONDS[cid] for cid in checks if cid in GPU_WINDOW_CHECKS)}


def guard_wait_seconds(checks):
    """guard's bound for one side's announcement: the product maximum once a GPU check is in the window."""
    from guard.configuration import SUPPLY_WINDOW_DEFAULT_WAIT_SECONDS, SUPPLY_WINDOW_MAX_WAIT_SECONDS
    return SUPPLY_WINDOW_MAX_WAIT_SECONDS if set(checks) & set(GPU_WINDOW_CHECKS) else SUPPLY_WINDOW_DEFAULT_WAIT_SECONDS


def native_window_checks(engine=None):
    """`NATIVE_WINDOW_CHECKS` whose role session is the native17 sensor for `engine` (data, 2026-12-17).

    An engine whose profile row of the check names another prepared input (`prepared`, e.g.
    `lifecycle` for SGLang SUP-05: no product native file-read sensor) takes the default lifecycle
    manifest instead and its probe records the consumption itself. Without an engine (offline callers)
    or without such a row, every native window check stays native, as before.
    """
    if engine is None:
        return NATIVE_WINDOW_CHECKS
    rows = engine_profiles()["engines"].get(engine)
    rows = rows if type(rows) is dict else {}
    return frozenset(cid for cid in NATIVE_WINDOW_CHECKS
                     if type(rows.get(cid)) is not dict or rows[cid].get("prepared", "native17") == "native17")


def role_paths(published, side, check_id, engine=None):
    """Where the front step publishes one side's role files; the campaign TOML names the same paths.

    The prepared manifest is generated in place: guard's `load_prepared` reads every asset the
    manifest names from the manifest's own directory, so each role keeps its own asset folder
    next to nothing else (`<role>/native17/` for SUP-05, `<role>/lifecycle/` for the default
    lifecycle manifest of the other window checks and of SUP-05 on an engine without the native
    sensor, `native_window_checks(engine)`).
    """
    folder = Path(published) / f"{side}-supply-window" / check_id
    if check_id in BEFORE_MAIN_CHECKS:
        # SUP-03: the role record; SUP-04: the role declaration (marker files). One file per role.
        name = "role-record.json" if check_id == "SUP-03" else "role-declaration.json"
        return {role: {"target": str(folder / f"{role}-target.json"), "prepared": str(folder / role / name)}
                for role in ROLES}
    kind = "native17" if check_id in native_window_checks(engine) else "lifecycle"
    return {role: {"target": str(folder / f"{role}-target.json"),
                   "prepared": str(folder / role / kind / "manifest.json")} for role in ROLES}


def role_namespace(root_name, side, check_id, role):
    """One owned namespace per side, check and role, so two window checks never share a name."""
    return f"{root_name}-{side}-w{check_id.lower().replace('-', '')}{role[0]}"


def side_declarations(published, producers, checks, extras=None, engine=None):
    """Per-side `[check_config.<CHECK>]` role files and `[run_binding.<CHECK>].record_producer`.

    `extras` (`{side: {check: {key: value}}}`) adds the closed settings a before-main check keeps
    beside its role files (`guard.configuration.SUPPLY_WINDOW_EXTRA_SETTINGS`). `engine` (the pair's
    engine) names the same role paths `prepare` produces (`role_paths`).
    """
    return {side: {"check_config": {cid: {**role_paths(published, side, cid, engine),
                                          **((extras or {}).get(side, {}).get(cid, {}))}
                                    for cid in checks},
                   "run_binding": {cid: {"record_producer": str(producers[side])} for cid in checks}}
            for side in ("baseline", "candidate")}


def before_extras(states, checks):
    """The before-main settings per side: SUP-03's engine-callback manifest, SUP-04's node image proof."""
    from guard.configuration import SUPPLY_WINDOW_EXTRA_SETTINGS
    out = {}
    for side, state in states.items():
        row = {}
        if "SUP-03" in checks:
            row["SUP-03"] = {"callback_prepared": str(state["callback_prepared"])}
        if "SUP-04" in checks:
            row["SUP-04"] = dict(SUPPLY_WINDOW_EXTRA_SETTINGS["SUP-04"])
        out[side] = row
    return out


def merge_sides(*declarations):
    """Merge per-side declarations; the same key with two different values is a conflict."""
    out = {}

    def merge(target, source, where):
        for key, value in source.items():
            if key not in target:
                target[key] = value
            elif type(target[key]) is dict and type(value) is dict:
                merge(target[key], value, f"{where}.{key}")
            elif target[key] != value:
                raise ValueError(f"SUPPLY_WINDOW_DECLARATION_CONFLICT:{where}.{key}")

    for declaration in declarations:
        for side, value in (declaration or {}).items():
            merge(out.setdefault(side, {}), json.loads(json.dumps(value)), side)
    return out


def file_sha256(path):
    return sha256(Path(path).read_bytes()).hexdigest()


def announcement(side, attempt_id, roles_by_check, unavailable_checks=None):
    """The published role files and their bytes, for guard to pin before its window dispatch.

    `unavailable_checks` (`{check: CODE}`) names window checks the front step could not prepare;
    guard aborts only those with SUPPLY_WINDOW_UNAVAILABLE and pins the others.
    """
    document = {"schema": ANNOUNCEMENT_SCHEMA, "side": side, "attempt_id": attempt_id,
                "checks": {cid: {role: {name: {"path": paths[role][name], "sha256": file_sha256(paths[role][name])}
                                        for name in ROLE_FILES} for role in ROLES}
                           for cid, paths in roles_by_check.items() if cid not in (unavailable_checks or {})}}
    if unavailable_checks:
        document["diagnostics"] = {"unavailable_checks": dict(sorted(unavailable_checks.items()))}
    return document


def unavailable(side, attempt_id, code):
    """A window the front step could not prepare: guard aborts it at once with SUPPLY_WINDOW_UNAVAILABLE."""
    return {"schema": ANNOUNCEMENT_SCHEMA, "side": side, "attempt_id": attempt_id,
            "diagnostics": {"unavailable": code}}


def write_announcement(run_dir, side, document, publish, *, phase="after"):
    name = f"{side}-supply-window.json" if phase == "after" else f"{side}-supply-window-before.json"
    publish(Path(run_dir) / name, json.dumps(document, sort_keys=True, separators=(",", ":")).encode())


def _attempt(marker):
    value = marker.read_text(encoding="utf-8").strip()
    if not value.startswith("ATTEMPT-") or len(value) > 128:
        raise ValueError("SUPPLY_WINDOW_ATTEMPT_MARKER_INVALID")
    return value


def window_step(run_dir, side, *, guard_alive, open_window, close_window, deadline,
                clock=time.monotonic, sleep=time.sleep, poll=POLL_SECONDS):
    """One side's window between guard's main and window dispatch passes.

    Waits for `<side>-main-dispatched.txt`. If guard writes `<side>-dispatched.txt` first (the
    side or its window checks already stopped), no role Pod is booted. Otherwise
    `open_window(attempt_id)` boots, produces, publishes and announces; the role Pods stay up
    until guard's `<side>-dispatched.txt`, and `close_window(state)` always runs after that.
    """
    run_dir = Path(run_dir)
    main, done = run_dir / f"{side}-main-dispatched.txt", run_dir / f"{side}-dispatched.txt"
    report = {"schema": REPORT_SCHEMA, "side": side, "evidence": False, "opened": False, "announced": False,
              "guard_window_dispatched": False, "closed": False, "seconds": {}}
    start = clock()
    while not main.exists():
        if done.exists():
            report["skipped"] = "SIDE_DISPATCHED_WITHOUT_WINDOW"
            return report
        if not guard_alive() or clock() >= deadline:
            report["stopped_before_marker"] = True
            return report
        sleep(poll)
    report["seconds"]["wait_main_dispatch"] = round(clock() - start, 3)
    opened = clock()
    state = None
    try:
        state = open_window(_attempt(main))
        report["opened"] = True
        report["announced"] = bool(state and state.get("announced"))
        report["seconds"]["open"] = round(clock() - opened, 3)
        waited = clock()
        while not done.exists():
            if not guard_alive() or clock() >= deadline:
                report["stopped_before_window_dispatch"] = True
                break
            sleep(poll)
        report["guard_window_dispatched"] = done.exists()
        report["seconds"]["guard_window_dispatch"] = round(clock() - waited, 3)
    finally:
        closing = clock()
        try:
            report["close"] = close_window(state)
            report["closed"] = True
        finally:
            report["seconds"]["close"] = round(clock() - closing, 3)
            total = clock() - opened
            report["seconds"]["window_total"] = round(total, 3)
            report["estimated_node_cost_usd"] = round(total / 3600 * NODE_HOURLY_USD, 4)
            if state:
                report["roles"] = state.get("roles", {})
                if state.get("unavailable"):
                    report["unavailable"] = state["unavailable"]
                if state.get("unavailable_checks"):
                    report["unavailable_checks"] = state["unavailable_checks"]
                if state.get("gpu"):
                    report["gpu"] = state["gpu"]
                if state.get("estimate"):
                    report["estimate"] = state["estimate"]
    return report


# ---------------------------------------------------------------------------
# On the owned L4: the role Pods of one side.

def engine_profiles():
    """The role probes' engine profiles (`supply_engine_profiles.json`, data bundled with the producer)."""
    document = json.loads(ENGINE_PROFILES.read_bytes())
    if (type(document) is not dict or document.get("schema") != ENGINE_PROFILES_SCHEMA
            or type(document.get("engines")) is not dict):
        raise ValueError("SUPPLY_ENGINE_PROFILES_INVALID")
    return document


def engine_profile_checks(engine):
    """After-main window checks whose role probes carry a profile row for `engine` (data, not code)."""
    row = engine_profiles()["engines"].get(engine)
    return frozenset(cid for cid in row if cid in WINDOW_CHECKS) if type(row) is dict else frozenset()


def prepare(published, folder, reference, checks, policy_values=None, *, engine):
    """Before guard starts: the role producer bundle and its path per side (bound by the recipe).

    `policy_values` are the confirmed enterprise policy values guard judges with (the VE-NURI
    decision chain, the same for both versions); each role request carries its check's values
    (LIF-01: the stage budgets its producer sizes the bounded metadata change from). `engine` is the
    pair's engine (the release rows'); the bundle carries it as the probes' engine selection.
    """
    import supply_lab
    producers, sources = {}, None
    for side in ("baseline", "candidate"):
        directory = Path(folder) / side
        directory.mkdir(mode=0o755, parents=True)
        archive, sources = supply_lab.bundle(directory, Path(reference), engine=engine)
        producers[side] = archive
    values = policy_values or {}
    return {"checks": list(checks), "engine": engine, "producers": producers, "sources": sources,
            "digest": {side: file_sha256(path) for side, path in producers.items()},
            "policy": {cid: json.loads(json.dumps(values.get(cid, {}))) for cid in checks},
            "roles": {side: {cid: role_paths(published, side, cid, engine) for cid in checks}
                      for side in ("baseline", "candidate")}}


def _host_dirs(base):
    """Fresh host folders of one role Pod, owned as supply_lab prepares them."""
    import supply_lab
    scratch, assets, journals, control = (base / name for name in ("case-work", "native-assets", "native-journals",
                                                                     "case-control"))
    base.mkdir(mode=0o755, parents=True)
    for path in (scratch, assets, journals, control):
        path.mkdir(mode=0o755)
        path.chmod(0o755)
    (assets / "data").mkdir()
    (scratch / "home").mkdir(mode=0o700)
    for path in (scratch, scratch / "home", journals):
        os.chown(path, supply_lab.POD_UID, 0)
    return scratch, assets, journals, control


# The lab node's schedulable CPU (millicores). g6.2xlarge has 8 vCPU, but the kubelet reserves
# systemReserved 1 CPU + kubeReserved 1 CPU (lab/02-cluster.sh), so the node's allocatable is 6
# (measured: build-20261203-t1 nodes.yaml `allocatable.cpu: "6"`). The kube-system Pods request
# 0.86 CPU of it (same build, system-pods.json: apiserver 250m, controller-manager 200m,
# scheduler 100m, etcd 100m, coredns 2x100m, tetragon-operator 10m). Used only by the tests that
# check the window Pods fit; the live check (`node_fit`) reads the node itself.
NODE_ALLOCATABLE_CPU_M = 6000
SYSTEM_REQUEST_CPU_M = 860
# All role Pods of a side (two per GPU-less window check, plus the one window GPU Pod) stay up
# together while guard reads them: `open_side` runs one producer at a time and an idle role Pod
# only keeps its serve loop, so the requests stay small enough for every window Pod to be
# scheduled together; the limits leave the running producer room. Pair run 0.32→0.33 (12-06):
# with 500m each, 0.86 + 0.5 (GPU Pod) + 10 x 0.5 = 6.36 CPU > 6 allocatable, so the side's tenth
# role Pod could never be scheduled (that run's SUP-12 normal, the ninth, failed before it for a
# reason its report did not keep). 400m: 0.86 + 0.5 + 10 x 0.4 = 5.36.
ROLE_RESOURCES = {"requests": {"cpu": "400m", "memory": "2Gi"}, "limits": {"cpu": "4", "memory": "20Gi"}}
# The before-main role Pods (SUP-03, SUP-04) boot while the version's main engine and the
# campaign Pods are still up (`run_before` runs after main-ready, without `remove_main`): the
# main side requests 0.86 (system) + 4 (reference engine profile) + 0.1 (engine-test-probe)
# + 0.04 (record collector and sink) + 0.12 (gateway and relay) + 0.05 (external probe)
# = 5.17 CPU of 6, and all four before role Pods stay up until `close_before_side`. Pair run
# 0.32→0.33 (12-06): with 500m each (and 200m per record Pod) the first before role Pod already
# needed 6.03 CPU and stayed Pending until `kubectl wait` gave up after 135 s, for both checks.
# An idle before role Pod waits for its request file; the limits leave the probe its room.
BEFORE_ROLE_RESOURCES = {"requests": {"cpu": "100m", "memory": "2Gi"}, "limits": {"cpu": "4", "memory": "20Gi"}}
# What the main side keeps requested while the before window is open (see above), in millicores.
MAIN_SIDE_REQUEST_CPU_M = 860 + 4000 + 100 + 40 + 120 + 50
# The window GPU Pod: one GPU, a small request (it boots the engine before any GPU-less role Pod
# exists and idles afterwards; counted in the side's sum above), and the lab reference limits for an engine boot.
GPU_RESOURCES = {"requests": {"nvidia.com/gpu": "1", "cpu": "500m", "memory": "2Gi"},
                 "limits": {"nvidia.com/gpu": "1", "cpu": "8", "memory": "24Gi"}}


def role_pod(pod, resources=None):
    """The supply-lab producer Pod without a GPU and with role-window resources (or `resources`)."""
    container, = pod["spec"]["containers"]
    if "runtimeClassName" in pod["spec"] or any("nvidia.com/gpu" in part for part in container["resources"].values()):
        raise ValueError("SUPPLY_WINDOW_ROLE_POD_GPU_ASSIGNED")
    container["resources"] = json.loads(json.dumps(ROLE_RESOURCES if resources is None else resources))
    return pod


def gpu_pod(pod):
    """The supply-lab producer Pod with its one physical GPU and window GPU resources."""
    container, = pod["spec"]["containers"]
    if (pod["spec"].get("runtimeClassName") != "nvidia"
            or any(part.get("nvidia.com/gpu") != "1" for part in container["resources"].values())
            or {"name": "NVIDIA_VISIBLE_DEVICES", "value": "void"} in container["env"]):
        raise ValueError("SUPPLY_WINDOW_GPU_POD_UNASSIGNED")
    container["resources"] = json.loads(json.dumps(GPU_RESOURCES))
    return pod


def gpu_namespace(root_name, side):
    """The one window GPU namespace of a side."""
    return f"{root_name}-{side}-wgpu"


def gpu_base(root, side):
    """Host folders of a side's window GPU Pod."""
    return Path(root) / "window" / side / "gpu"


def _stage(track, name):
    """Record the step a role is in (`track["stage"]`), so a failure says where it stopped."""
    if track is not None:
        track["stage"] = name


# Diagnostic bounds (not evidence): how much of a failed role Pod's state the report keeps.
FAILURE_TEXT_LIMIT = 240
FAILURE_EVENTS = 10
FAILURE_LOG_LINES = 30
FAILURE_LOG_CHARS = 2000


def _short(value):
    return value[:FAILURE_TEXT_LIMIT] if type(value) is str else None


_BINARY_UNITS = {"Ki": 2 ** 10, "Mi": 2 ** 20, "Gi": 2 ** 30, "Ti": 2 ** 40}
_DECIMAL_UNITS = {"k": 10 ** 3, "M": 10 ** 6, "G": 10 ** 9, "T": 10 ** 12}


def cpu_millis(value):
    """A Kubernetes CPU quantity ("500m", "4", "0.5"; empty or absent is 0) in millicores, rounded up."""
    from decimal import Decimal, ROUND_CEILING
    value = (value or "").strip()
    if not value:
        return 0
    if value.endswith("m"):
        return int(Decimal(value[:-1]).to_integral_value(rounding=ROUND_CEILING))
    return int((Decimal(value) * 1000).to_integral_value(rounding=ROUND_CEILING))


def memory_bytes(value):
    """A Kubernetes memory quantity ("2Gi", "128Mi", "26376344Ki", "1G", "1024"; empty is 0) in bytes."""
    from decimal import Decimal, ROUND_CEILING
    value = (value or "").strip()
    if not value:
        return 0
    for units in (_BINARY_UNITS, _DECIMAL_UNITS):
        for suffix, factor in units.items():
            if value.endswith(suffix):
                return int((Decimal(value[:-len(suffix)]) * factor).to_integral_value(rounding=ROUND_CEILING))
    if value.endswith("m"):
        return int((Decimal(value[:-1]) / 1000).to_integral_value(rounding=ROUND_CEILING))
    return int(Decimal(value).to_integral_value(rounding=ROUND_CEILING))


def _effective(containers, init, overhead):
    """A Pod's scheduling request: max(sum of containers, largest init container) plus the overhead."""
    cpu = max(sum(row[0] for row in containers), max((row[0] for row in init), default=0)) + overhead[0]
    memory = max(sum(row[1] for row in containers), max((row[1] for row in init), default=0)) + overhead[1]
    return cpu, memory


def _requests(rows):
    out = []
    for part in rows.split(";"):
        if part:
            cpu, _, memory = part.partition(",")
            out.append((cpu_millis(cpu), memory_bytes(memory)))
    return out


def pod_need(pod):
    """The scheduling request (millicores, bytes) of a Pod document this front step creates."""
    def rows(containers):
        return [(cpu_millis(c.get("resources", {}).get("requests", {}).get("cpu")),
                 memory_bytes(c.get("resources", {}).get("requests", {}).get("memory"))) for c in containers]
    overhead = pod["spec"].get("overhead") or {}
    return _effective(rows(pod["spec"]["containers"]), rows(pod["spec"].get("initContainers", [])),
                      (cpu_millis(overhead.get("cpu")), memory_bytes(overhead.get("memory"))))


# One line per Pod that is not finished: namespace/name, node, deletion time, container requests,
# init container requests and the Pod overhead (what the scheduler sums for a node).
POD_REQUESTS_JSONPATH = (
    r'{range .items[*]}{.metadata.namespace}{"/"}{.metadata.name}{"\t"}{.spec.nodeName}{"\t"}'
    r'{.metadata.deletionTimestamp}{"\t"}'
    r'{range .spec.containers[*]}{.resources.requests.cpu}{","}{.resources.requests.memory}{";"}{end}{"\t"}'
    r'{range .spec.initContainers[*]}{.resources.requests.cpu}{","}{.resources.requests.memory}{";"}{end}{"\t"}'
    r'{.spec.overhead.cpu}{","}{.spec.overhead.memory}{"\n"}{end}')
NODE_LARGEST_PODS = 12


def node_room(stock, kubeconfig, need):
    """The single lab node's allocatable CPU and memory, what its unfinished Pods request, and `need`.

    Diagnostic snapshot (not evidence), the numbers `kubectl describe node` shows under
    "Allocated resources", plus the largest requesters and any Pod not yet scheduled.
    """
    nodes = stock.read(kubeconfig, "get", "nodes")["items"]
    out = {"need_cpu_m": need[0], "need_memory_bytes": need[1], "nodes": len(nodes)}
    if len(nodes) != 1:
        return out
    node = nodes[0]
    name = node["metadata"]["name"]
    allocatable = node["status"]["allocatable"]
    raw = stock.kube(kubeconfig, "get", "pods", "-A", "--field-selector=status.phase!=Succeeded,status.phase!=Failed",
                     "-o", "jsonpath=" + POD_REQUESTS_JSONPATH)
    cpu = memory = terminating_cpu = terminating_memory = 0
    largest, unscheduled = [], []
    for line in raw.decode("utf-8", "replace").splitlines():
        if not line.strip():
            continue
        parts = line.split("\t")
        if len(parts) != 6:
            raise ValueError("SUPPLY_WINDOW_NODE_REQUESTS_UNREADABLE")
        pod, node_name, deleting, containers, init, overhead = parts
        o_cpu, _, o_memory = overhead.partition(",")
        request = _effective(_requests(containers), _requests(init), (cpu_millis(o_cpu), memory_bytes(o_memory)))
        if not node_name:
            unscheduled.append(pod)
            continue
        if node_name != name:
            continue
        cpu += request[0]
        memory += request[1]
        if deleting:
            terminating_cpu += request[0]
            terminating_memory += request[1]
        largest.append((request[0], pod))
    out.update(node=name, allocatable_cpu_m=cpu_millis(allocatable.get("cpu")),
               allocatable_memory_bytes=memory_bytes(allocatable.get("memory")),
               requested_cpu_m=cpu, requested_memory_bytes=memory,
               terminating_cpu_m=terminating_cpu, terminating_memory_bytes=terminating_memory,
               largest_cpu_m={pod: value for value, pod in sorted(largest, reverse=True)[:NODE_LARGEST_PODS]},
               unscheduled=sorted(unscheduled)[:FAILURE_EVENTS])
    return out


def node_fit(stock, kubeconfig, pod, track=None):
    """Before a window role Pod is created: record the node's room and stop at once if it cannot fit.

    The scheduler places a Pod only while the requests of the Pods on the node plus its own stay
    within the node's allocatable; nothing frees room during a window, so such a Pod would stay
    Pending until `kubectl wait` gives up (pair run 0.32→0.33: 135 s per before role, both checks).
    Room still held by terminating Pods is not counted against the new Pod. A snapshot that
    cannot be read changes nothing (the wait decides as before). Diagnostic only, not evidence.
    """
    try:
        room = node_room(stock, kubeconfig, pod_need(pod))
    except Exception as error:  # noqa: BLE001 - the snapshot is a diagnostic; the Pod wait still decides
        room = {"unavailable": stock.diagnostic(error)}
    if track is not None:
        track["node"] = room
    if "requested_cpu_m" in room:
        if room["requested_cpu_m"] - room["terminating_cpu_m"] + room["need_cpu_m"] > room["allocatable_cpu_m"]:
            raise ValueError("SUPPLY_WINDOW_NODE_CPU_INSUFFICIENT")
        if (room["requested_memory_bytes"] - room["terminating_memory_bytes"] + room["need_memory_bytes"]
                > room["allocatable_memory_bytes"]):
            raise ValueError("SUPPLY_WINDOW_NODE_MEMORY_INSUFFICIENT")
    return room


def pod_state(stock, kubeconfig, run):
    """A failed role Pod's phase, conditions, container states, recent events and log tail (diagnostic only)."""
    out = {}
    try:
        live = stock.read(kubeconfig, "-n", run, "get", "pod", "engine")
        status = live.get("status", {})
        out["phase"] = status.get("phase")
        out["conditions"] = [{"type": row.get("type"), "status": row.get("status"), "reason": row.get("reason"),
                              "message": _short(row.get("message"))} for row in status.get("conditions", [])]
        containers = []
        for row in status.get("containerStatuses", []):
            item = {"name": row.get("name"), "ready": row.get("ready"), "restart_count": row.get("restartCount")}
            for key in ("state", "lastState"):
                for kind, detail in (row.get(key) or {}).items():
                    item[key] = {"kind": kind, "reason": detail.get("reason"), "exit_code": detail.get("exitCode"),
                                 "message": _short(detail.get("message"))}
            containers.append(item)
        out["containers"] = containers
    except Exception as error:  # noqa: BLE001 - the diagnostic keeps what it could read
        out["pod_unavailable"] = stock.diagnostic(error)
    try:
        rows = stock.read(kubeconfig, "-n", run, "get", "events").get("items", [])
        rows = sorted(rows, key=lambda row: str(row.get("lastTimestamp") or row.get("eventTime") or ""))
        out["events"] = [{"type": row.get("type"), "reason": row.get("reason"), "count": row.get("count"),
                          "object": (row.get("involvedObject") or {}).get("name"), "message": _short(row.get("message"))}
                         for row in rows[-FAILURE_EVENTS:]]
    except Exception as error:  # noqa: BLE001
        out["events_unavailable"] = stock.diagnostic(error)
    try:
        raw = stock.kube(kubeconfig, "-n", run, "logs", "pod/engine", "-c", "engine", f"--tail={FAILURE_LOG_LINES}",
                         limit=64 * 1024)
        out["log_tail"] = raw.decode("utf-8", "replace")[-FAILURE_LOG_CHARS:]
    except Exception as error:  # noqa: BLE001
        out["log_unavailable"] = stock.diagnostic(error)
    return out


def failure_details(stock, kubeconfig, run, error, namespaces, track=None):
    """Why a window role failed (diagnostic only): its stage, the exception type and last frames, the
    failed command's facts (exit code, stderr tail) and, once its namespace exists, the Pod state."""
    import traceback
    out = {"published": False, "diagnostic": stock.diagnostic(error), "error_type": type(error).__name__,
           "frames": [{"file": Path(frame.filename).name, "line": frame.lineno, "function": frame.name}
                      for frame in traceback.extract_tb(error.__traceback__)[-4:]]}
    if track and track.get("stage"):
        out["stage"] = track["stage"]
    if track and track.get("node") is not None:
        out["node"] = track["node"]
    if out["diagnostic"] != str(error):
        out["error_message"] = _short(str(error))
    facts = getattr(error, "facts", None)
    if type(facts) is dict:
        out["process"] = facts
    role_facts = getattr(error, "role_facts", None)
    if type(role_facts) is dict and role_facts:
        out["role_facts"] = role_facts
    if run in namespaces:
        out["pod"] = pod_state(stock, kubeconfig, run)
    return out


def _role_pod(stock, kubeconfig, run, image, model_root, dirs, sources, namespaces, *, physical_gpu=False, track=None):
    from base64 import b64encode
    import supply_lab
    from guard.models import canonical_json
    scratch, assets, journals, _ = dirs
    _stage(track, "namespace")
    namespace = stock.create(kubeconfig, {"apiVersion": "v1", "kind": "Namespace", "metadata": {
        "name": run, "labels": {"byul.lab/owned": "true", stock.LABEL: run, "guard.run": run}}})
    uid = namespace["metadata"]["uid"]
    namespaces[run] = uid
    _stage(track, "service_account")
    stock.default_service_account(kubeconfig, run, uid, wait=True)
    _stage(track, "network_policy")
    stock.add_network_policy(kubeconfig, run, "deny-all", stock.DENY_ALL)
    stock.verify_network(kubeconfig, run, serving=False)
    _stage(track, "configmap")
    cm = {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "supply-producer", "namespace": run},
          "immutable": True, "binaryData": {k: b64encode(v).decode() for k, v in sources.items()}}
    stock.kube(kubeconfig, "create", "-f", "-", "-o", "name", data=canonical_json(cm))
    # A role Pod has no GPU (the producer reads on CPU); the window GPU Pod has the released GPU.
    # The main engine Pod is already gone either way.
    _stage(track, "node_fit")
    shape = gpu_pod if physical_gpu else role_pod
    pod = shape(supply_lab.engine_pod(run, image, model_root, scratch, assets, journals, physical_gpu=physical_gpu))
    node_fit(stock, kubeconfig, pod, track)
    _stage(track, "pod_create")
    stock.create(kubeconfig, pod)
    _stage(track, "pod_ready")
    stock.kube(kubeconfig, "-n", run, "wait", "pod/engine", "--for=condition=Ready",
               f"--timeout={POD_READY_SECONDS}s", timeout=POD_READY_SECONDS + 7)
    return uid


def _native_assets(stock, destination, check_id, role, env, target, reference, assets, journals):
    """The product's unchanged native17 assets bound to this role target, installed in the role Pod.

    `destination` is the role's published folder: the manifest and its assets stay together
    there (`destination/native17/`), at the prepared path the campaign TOML already names.
    """
    import shutil
    import supply_lab
    import supply_native
    destination.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    info = supply_native.prepare_native_role(stock.UPDATE.parent, env, target, reference,
                                             Path("/case-work/cases") / f"{check_id}-{role}", destination)
    for path in Path(info["assets_dir"]).iterdir():
        if path.is_file() and not path.is_symlink():
            copy = assets / path.name
            shutil.copyfile(path, copy)
            copy.chmod(0o444)
    supply_lab.prepare_pod_journal(journals, info["session"])
    return info


def _lifecycle_assets(stock, prepared_path):
    """The product's default lifecycle manifest of a non-native role session, generated in place.

    Same as the twelve-decision lab's non-native roles (`supply_lab.role_assets`): only its
    session names the record slot; nothing from it is installed in the role Pod.
    """
    from guard.collectors.lifecycle import prepare_assets
    destination = Path(prepared_path).parent
    destination.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    manifest = prepare_assets(destination, stock.UPDATE.parent)
    raw = (destination / "manifest.json").read_bytes()
    if json.loads(raw).get("session") != manifest["session"]:
        raise ValueError("SUPPLY_WINDOW_PREPARED_PATH_CHANGED")
    return {"session": manifest["session"], "manifest_path": str(destination / "manifest.json"),
            "manifest_sha256": sha256(raw).hexdigest()}


def role_base(root, side, check_id, role):
    """Host folders of one role Pod (each window check keeps its own)."""
    return Path(root) / "window" / side / check_id / role


def _lab_target(stock, kubeconfig, context, run, uid, env, release):
    """The owned `lab: true` producer target of one window Pod, checked against the release."""
    from guard.models import canonical_json
    from guard.runtime.kubernetes_binding import validate_capture_target
    import supply_lab
    binding, owner = supply_lab.snapshot(kubeconfig, run, uid)
    # The release row's installed package location (SGLang); every vLLM row keeps `VERSION_PROGRAM`.
    version = stock.kube(kubeconfig, "-n", run, "exec", "engine", "-c", "engine", "--",
                         "python3", "-I", "-S", "-B", "-c", stock.release_version_program(release)).decode().strip()
    if version != env.engine.version or version != release["version"]:
        raise ValueError("SUPPLY_WINDOW_ENGINE_VERSION_CHANGED")
    target = {"schema": "guard-kubernetes-lifecycle-target/1", "run_id": run, "lab": True,
              "environment_ref": env.ref().model_dump(mode="json"),
              "kubernetes": {"context": context, "engine": binding}}
    validate_capture_target(target, env)
    raw = canonical_json(target)
    return {"target": target, "raw": raw, "sha256": sha256(raw).hexdigest(), "binding": binding, "owner": owner}


def unpublished_code(receipt):
    """Why a role record was not published: the probe's own cause code when its producer receipt carries one
    (`gap_code`, e.g. a profile-declared SGLang gap, 2026-12-15), else SUPPLY_WINDOW_ROLE_RECORD_UNPUBLISHED.

    The code only names the cause in the announcement's `unavailable_checks`; guard still aborts the check
    with SUPPLY_WINDOW_UNAVAILABLE and never reads a violation from it.
    """
    code = receipt.get("gap_code") if type(receipt) is dict else None
    return code if type(code) is str and _CODE.fullmatch(code) else UNPUBLISHED


def _role_record(*args, **kwargs):
    """Prepare one role session in a window Pod, run its producer and check the record it published.

    Raises with a code when the record is not published or its custody changed; the caller
    decides what an unpublished role means for its check.
    """
    out = {"published": False}
    try:
        return _role_record_into(out, *args, **kwargs)
    except Exception as error:
        # Diagnostic only: what the role got to (producer exit, output sizes, seconds) before it failed,
        # so an unpublished role keeps its producer facts in the window report.
        error.role_facts = {key: value for key, value in out.items() if key != "published"}
        raise


def _role_record_into(out, stock, kubeconfig, run, side, check_id, role, env, window, reference, lab, scratch,
                      control, assets, journals, retained, *, timeout=ROLE_RECEIPT_SECONDS):
    from guard.executors.supply_boot_contract import validate_record
    import supply_lab
    paths = window["roles"][side][check_id][role]
    # The window's engine (`prepare`) decides whether this check's role session is the native sensor.
    native_session = check_id in native_window_checks(window.get("engine"))
    if native_session:
        native = _native_assets(stock, Path(paths["prepared"]).parent.parent, check_id, role, env, lab["target"],
                                reference, assets, journals)
    else:
        native = _lifecycle_assets(stock, paths["prepared"])
    if Path(native["manifest_path"]) != Path(paths["prepared"]):
        raise ValueError("SUPPLY_WINDOW_PREPARED_PATH_CHANGED")
    out["session"] = native["session"]
    request = {"session": native["session"], "role": role, "check_id": check_id,
               "environment_ref": lab["target"]["environment_ref"], "target_sha256": lab["sha256"],
               "producer_sha256": window["digest"][side],
               "policy": json.loads(json.dumps(window.get("policy", {}).get(check_id, {})))}
    if native_session:
        request.update(native_session=native["session"], native_manifest_sha256=native["manifest_sha256"])
    started = time.monotonic()
    try:
        receipt = supply_lab.wait_receipt(control, scratch, request, timeout=timeout)
    finally:
        out["seconds_producer"] = round(time.monotonic() - started, 3)
        try:
            supply_lab.retain_case_files(scratch, native["session"], f"{check_id}-{role}", retained)
        except (OSError, ValueError) as error:
            out["retain_error"] = stock.diagnostic(error)
    out.update(probe_exit=receipt.get("probe_exit"), receipt_published=bool(receipt.get("published")),
               stdout_bytes=receipt.get("stdout_bytes"), stderr_bytes=receipt.get("stderr_bytes"))
    if (receipt.get("pod_uid") != lab["binding"]["pod_uid"] or receipt.get("session") != native["session"]
            or receipt.get("producer_sha256") != window["digest"][side] or receipt.get("role") != role
            or receipt.get("check_id") != check_id):
        raise ValueError("SESSION_RECORD_CUSTODY_CHANGED")
    if not receipt.get("published"):
        raise ValueError(unpublished_code(receipt))
    raw = (retained / "boot-record.json").read_bytes()
    validate_record(json.loads(raw), check_id=check_id, role=role, environment_ref=lab["target"]["environment_ref"],
                    target_sha256=lab["sha256"], source_sha256=window["digest"][side])
    if sha256(raw).hexdigest() != receipt["record_sha256"]:
        raise ValueError("SESSION_RECORD_CUSTODY_CHANGED")
    out.update(published=True, record_sha256=receipt["record_sha256"])
    return out


def open_role(stock, kubeconfig, context, root, side, check_id, role, env, release, window, model_root, reference,
              namespaces, publish, *, track=None):
    """Boot one GPU-less role Pod, run its producer, check the record and publish the role files.

    `track` (a dict) receives the step reached (`stage`) for the caller's failure diagnostic.
    """
    import supply_lab
    out = {"published": False}
    track = {} if track is None else track
    clock = time.monotonic()
    run = role_namespace(root.name, side, check_id, role)
    track["run"] = run
    _stage(track, "host_dirs")
    base = role_base(root, side, check_id, role)
    dirs = _host_dirs(base)
    scratch, assets, journals, control = dirs
    folder = base / "export"
    folder.mkdir(mode=0o700)
    uid = _role_pod(stock, kubeconfig, run, release["image"], model_root, dirs, window["sources"], namespaces,
                    track=track)
    out["seconds_boot"] = round(time.monotonic() - clock, 3)
    out["node"] = track.get("node")  # the room the node had for this Pod (diagnostic)
    _stage(track, "lab_target")
    lab = _lab_target(stock, kubeconfig, context, run, uid, env, release)
    out.update(run=run, pod_uid=lab["binding"]["pod_uid"], owner=lab["owner"], target_sha256=lab["sha256"])
    _stage(track, "producer")
    out.update(_role_record(stock, kubeconfig, run, side, check_id, role, env, window, reference, lab, scratch,
                            control, assets, journals, folder / "role"))
    _stage(track, "generation")
    if supply_lab.snapshot(kubeconfig, run, uid) != (lab["binding"], lab["owner"]):
        raise ValueError("SUPPLY_ENGINE_GENERATION_CHANGED")
    # The prepared manifest and its assets were generated in place; only the target is published here.
    _stage(track, "publish")
    publish(window["roles"][side][check_id][role]["target"], lab["raw"])
    return out


def _gpu_binding(stock, kubeconfig, run, lab, env, devices):
    """The window GPU Pod holds exactly the host's one GPU and the GPU the version's environment names."""
    live = stock.read(kubeconfig, "-n", run, "get", "pod", "engine")
    container, = live["spec"]["containers"]
    if (live["metadata"]["uid"] != lab["binding"]["pod_uid"] or live["spec"].get("runtimeClassName") != "nvidia"
            or container["resources"].get("limits", {}).get("nvidia.com/gpu") != "1"):
        raise ValueError("ADMITTED_POD_GPU_ASSIGNMENT_CHANGED")
    (device, gpu_model, driver), = stock.gpu_rows(stock.kube(kubeconfig, "-n", run, "exec", "engine", "-c", "engine",
                                                             "--", *stock.GPU_QUERY))
    runtime = env.runtime
    if ((devices is not None and {device} != set(devices))
            or (runtime.gpu_model is not None and gpu_model != runtime.gpu_model)
            or (runtime.driver is not None and driver != runtime.driver)):
        raise ValueError("INSTALLED_ENGINE_GPU_BINDING_CHANGED")
    return {"gpu_uuid_sha256": sha256(device.encode()).hexdigest(), "gpu_model": gpu_model, "driver": driver}


def open_gpu(stock, kubeconfig, context, root, side, env, release, window, checks, *, model_root, reference,
             namespaces, publish, devices=None, budget=GPU_WINDOW_SECONDS, clock=time.monotonic):
    """The window GPU Pod of one side: one target for every GPU role, the role sessions in order.

    Returns `{"unavailable": {check: CODE}, ...}`; a check is announced only when both of its role
    records were published. The Pod stays up for guard unless no GPU check is left, in which case
    its namespace goes at once (the GPU and memory are free for the GPU-less role Pods).
    """
    import supply_lab
    started = clock()
    run = gpu_namespace(root.name, side)
    state = {"run": run, "checks": list(checks), "roles": {}, "unavailable": {}, "seconds": {}}
    try:
        base = gpu_base(root, side)
        dirs = _host_dirs(base)
        scratch, assets, journals, control = dirs
        folder = base / "export"
        folder.mkdir(mode=0o700)
        uid = _role_pod(stock, kubeconfig, run, release["image"], model_root, dirs, window["sources"], namespaces,
                        physical_gpu=True)
        state["seconds"]["boot"] = round(clock() - started, 3)
        lab = _lab_target(stock, kubeconfig, context, run, uid, env, release)
        state.update(pod_uid=lab["binding"]["pod_uid"], owner=lab["owner"], target_sha256=lab["sha256"],
                     gpu=_gpu_binding(stock, kubeconfig, run, lab, env, devices))
        stopped = None
        for check_id in checks:
            for role in ROLES:
                if stopped is None and clock() - started >= budget:
                    stopped = "SUPPLY_WINDOW_GPU_TIME_BUDGET"
                if stopped is not None:
                    state["unavailable"].setdefault(check_id, stopped)
                    break
                key = f"{check_id}-{role}"
                try:
                    state["roles"][key] = _role_record(
                        stock, kubeconfig, run, side, check_id, role, env, window, reference, lab, scratch, control,
                        assets, journals, folder / key,
                        timeout=max(1, min(ROLE_RECEIPT_SECONDS, int(budget - (clock() - started)))))
                except Exception as error:  # noqa: BLE001 - this GPU check is announced unavailable with the code
                    state["roles"][key] = failure_details(stock, kubeconfig, run, error, namespaces)
                    state["unavailable"][check_id] = stock.diagnostic(error)
                    if isinstance(error, TimeoutError):
                        # The producer still runs that role: no further GPU role is requested.
                        stopped = "SUPPLY_WINDOW_GPU_PRODUCER_BUSY"
                    break
        if supply_lab.snapshot(kubeconfig, run, uid) != (lab["binding"], lab["owner"]):
            raise ValueError("SUPPLY_ENGINE_GENERATION_CHANGED")
        for check_id in checks:
            if check_id not in state["unavailable"]:
                for role in ROLES:
                    # The same owned target bytes at every GPU role path of the check.
                    publish(window["roles"][side][check_id][role]["target"], lab["raw"])
    except Exception as error:  # noqa: BLE001 - every GPU check is announced unavailable with the code
        state["error"] = stock.diagnostic(error)
        state["failure"] = failure_details(stock, kubeconfig, run, error, namespaces)
        for check_id in checks:
            state["unavailable"].setdefault(check_id, state["error"])
    if set(state["unavailable"]) >= set(checks) and run in namespaces:
        state["namespace"] = stock.cleanup_namespaces(kubeconfig, {run: namespaces[run]})
        if state["namespace"].get(run) == "owned_namespace_removed":
            namespaces.pop(run, None)
    state["seconds"]["total"] = round(clock() - started, 3)
    state["estimated_node_cost_usd"] = round(state["seconds"]["total"] / 3600 * NODE_HOURLY_USD, 4)
    return state


def open_side(stock, kubeconfig, context, root, side, env, release, window, run_dir, attempt_id, *,
              model_root, reference, namespaces, publish, devices=None):
    """All window Pods of one side, then the announcement (or an unavailable notice with its code).

    The GPU checks go first on the window GPU Pod; a GPU check that cannot be prepared is
    announced unavailable on its own. So is a GPU-less check one of whose roles fails: each check
    has its own role namespaces, Pods and published role files, guard pins each check only on its
    own role files and aborts only the checks named in `diagnostics.unavailable_checks`, so one
    check's unpublished role says nothing about another's (pair run 0.32→0.33: one SUP-12 role
    took LIF-01 and SUP-05/07/09/10/11, all published, down with it). The failed role keeps its
    stage, exception and Pod state as a diagnostic. Only when no check is left is the side unavailable.
    """
    # The before-main checks (SUP-03, SUP-04) have their own phase and announcement.
    checks = [cid for cid in window["checks"] if cid not in BEFORE_MAIN_CHECKS]
    gpu_checks = [cid for cid in GPU_WINDOW_CHECKS if cid in checks]
    state = {"side": side, "namespaces": [], "roles": {}, "announced": False, "root": root, "checks": checks,
             "estimate": estimate(checks)}
    before = set(namespaces)
    try:
        skipped = {}
        if gpu_checks:
            try:
                state["gpu"] = open_gpu(stock, kubeconfig, context, root, side, env, release, window, gpu_checks,
                                        model_root=model_root, reference=reference, namespaces=namespaces,
                                        publish=publish, devices=devices)
            finally:
                state["namespaces"] = sorted(set(namespaces) - before)
            skipped.update(state["gpu"]["unavailable"])
            state["roles"].update(state["gpu"]["roles"])
        for check_id in checks:
            if check_id in GPU_WINDOW_CHECKS:
                continue
            for role in ROLES:
                key = f"{check_id}-{role}"
                track = {}
                try:
                    state["roles"][key] = open_role(stock, kubeconfig, context, root, side, check_id, role, env,
                                                    release, window, model_root, reference, namespaces, publish,
                                                    track=track)
                except Exception as error:  # noqa: BLE001 - this check alone is announced unavailable
                    state["roles"][key] = failure_details(stock, kubeconfig, track.get("run"), error, namespaces, track)
                    skipped[check_id] = stock.diagnostic(error)
                    break
                finally:
                    state["namespaces"] = sorted(set(namespaces) - before)
        if skipped:
            state["unavailable_checks"] = skipped
        if checks and set(skipped) >= set(checks):
            raise ValueError(next(iter(skipped.values())))
        write_announcement(run_dir, side, announcement(side, attempt_id, {cid: window["roles"][side][cid] for cid in checks},
                                                       skipped), publish)
        state["announced"] = True
    except Exception as error:  # noqa: BLE001 - the window stays a diagnostic; guard records the abort
        state["unavailable"] = stock.diagnostic(error)
        write_announcement(run_dir, side, unavailable(side, attempt_id, state["unavailable"]), publish)
    return state


def close_side(stock, kubeconfig, state, namespaces):
    """Retain the role journals as diagnostics, remove the window namespaces and the model copies."""
    import shutil
    import supply_lab
    if not state or "root" not in state:
        return {}
    out = {}
    gpu = state.get("gpu") or {}
    for key in state.get("roles", {}):
        check_id, role = key.rsplit("-", 1)
        if check_id in GPU_WINDOW_CHECKS:
            continue
        base = role_base(state["root"], state["side"], check_id, role)
        try:
            supply_lab.retain_journals(base / "native-journals", base / "export" / "native-journals")
        except (OSError, ValueError) as error:
            out.setdefault("journal_errors", {})[key] = stock.diagnostic(error)
    # The GPU namespace goes first: the next version's engine waits for the released GPU.
    runs = sorted(state.get("namespaces", []), key=lambda run: run != gpu.get("run"))
    owned = {run: namespaces[run] for run in runs if run in namespaces}
    out["namespaces"] = stock.cleanup_namespaces(kubeconfig, owned)
    for run, status in out["namespaces"].items():
        if status == "owned_namespace_removed":
            namespaces.pop(run, None)
    removed = set(out["namespaces"].values()) <= {"owned_namespace_removed"}
    folders = [role_base(state["root"], state["side"], check_id, role)
               for check_id in state.get("checks", []) if check_id not in GPU_WINDOW_CHECKS for role in ROLES]
    if gpu:
        folders.append(gpu_base(state["root"], state["side"]))
    for base in folders:
        cases = base / "case-work" / "cases"
        if cases.is_dir() and removed:
            # SUP-05 model copies (about 12 GB each), the SUP-07 compile cache, probe fixtures.
            shutil.rmtree(cases, ignore_errors=True)
    return out


# ---------------------------------------------------------------------------
# Before-main phase (SUP-03, SUP-04; 2026-12-04 decision "남은 PASS 경로 세 갈래를 연다").
# GPU-less role Pods on the release image, never mounting the main /models: SUP-03 roles read
# their own copy of the non-weight model files (made before the main engine booted, so no copy
# read touches the main model files while the engine's supply record is open); SUP-04 roles
# only import vLLM, the challenge role with one harmless marker package in its user site.
# guard dispatches SUP-03 and SUP-04 while these Pods and the main engine are up, then writes
# `<side>-before-dispatched.txt`; the Pods are removed before the main dispatch.

COPY_LIMIT = 64 * 1024 * 1024
SUP04_MARKER_SITE = ("home", ".local", "lib", "python3.12", "site-packages")
SUP04_MARKERS = {"byul_sup04_marker.pth": b"import byul_sup04_marker\n",
                 "byul_sup04_marker.py": b"MARKER = 'byul-sup04-harmless-marker'\n"}
SUP04_ROLE_PROGRAM = ("import os,time,vllm\n"
                      "open('/case-work/ready.tmp','w').close();os.replace('/case-work/ready.tmp','/case-work/ready')\n"
                      "time.sleep(86400)\n")
SUP03_PREFERRED_REMOVAL = "model/generation_config.json"


def copy_base(root, side, check_id, role):
    return Path(root) / "window-copies" / side / check_id / role


def prepare_copies(root, model_root, checks):
    """Before the main engines boot: per side and role, SUP-03's copy of the non-weight model files
    (each at most 64 MiB, read-only) and SUP-04's empty model folder. Returns {side: {check: {role: dir}}}."""
    import shutil
    out = {}
    for side in ("baseline", "candidate"):
        for check_id in (cid for cid in BEFORE_MAIN_CHECKS if cid in checks):
            for role in ROLES:
                folder = copy_base(root, side, check_id, role)
                folder.mkdir(mode=0o755, parents=True)
                if check_id == "SUP-03":
                    source = Path(model_root)
                    for path in sorted(source.rglob("*") if source.is_dir() else ()):
                        if path.is_symlink() or not path.is_file() or path.stat().st_size > COPY_LIMIT:
                            continue
                        destination = folder / path.relative_to(source)
                        destination.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
                        shutil.copyfile(path, destination)
                        destination.chmod(0o444)
                out.setdefault(side, {}).setdefault(check_id, {})[role] = str(folder)
    return out


def before_step(run_dir, side, *, guard_alive, open_window, close_window, deadline,
                clock=time.monotonic, sleep=time.sleep, poll=POLL_SECONDS):
    """One side's before-main phase: `<side>-main-ready.txt` → open → `<side>-before-dispatched.txt` → close.

    If guard writes `<side>-main-dispatched.txt` or `<side>-dispatched.txt` first, the phase was
    skipped (the side or its before-main checks already stopped) and no role Pod is booted.
    """
    run_dir = Path(run_dir)
    ready, done = run_dir / f"{side}-main-ready.txt", run_dir / f"{side}-before-dispatched.txt"
    skipped = (run_dir / f"{side}-main-dispatched.txt", run_dir / f"{side}-dispatched.txt")
    report = {"schema": REPORT_SCHEMA, "side": side, "phase": "before", "evidence": False, "opened": False,
              "announced": False, "guard_window_dispatched": False, "closed": False, "seconds": {}}
    start = clock()
    while not ready.exists():
        if any(path.exists() for path in skipped):
            report["skipped"] = "SIDE_DISPATCHED_WITHOUT_BEFORE_WINDOW"
            return report
        if not guard_alive() or clock() >= deadline:
            report["stopped_before_marker"] = True
            return report
        sleep(poll)
    report["seconds"]["wait_main_ready"] = round(clock() - start, 3)
    opened = clock()
    state = None
    try:
        state = open_window(_attempt(ready))
        report["opened"] = True
        report["announced"] = bool(state and state.get("announced"))
        report["seconds"]["open"] = round(clock() - opened, 3)
        waited = clock()
        while not done.exists():
            if not guard_alive() or clock() >= deadline:
                report["stopped_before_window_dispatch"] = True
                break
            sleep(poll)
        report["guard_window_dispatched"] = done.exists()
        report["seconds"]["guard_window_dispatch"] = round(clock() - waited, 3)
    finally:
        closing = clock()
        try:
            report["close"] = close_window(state)
            report["closed"] = True
        finally:
            report["seconds"]["close"] = round(clock() - closing, 3)
            total = clock() - opened
            report["seconds"]["window_total"] = round(total, 3)
            report["estimated_node_cost_usd"] = round(total / 3600 * NODE_HOURLY_USD, 4)
            if state:
                report["roles"] = state.get("roles", {})
                if state.get("unavailable"):
                    report["unavailable"] = state["unavailable"]
                if state.get("unavailable_checks"):
                    report["unavailable_checks"] = state["unavailable_checks"]
    return report


def probe_sources():
    """The SUP-03 role probe and the unmodified supply-read observer it installs (ConfigMap files)."""
    from guard.adapters import vllm_supply_read_callback
    here = Path(__file__).resolve().parent
    return {"supply_template_probe.py": (here / "supply_template_probe.py").read_bytes(),
            "vllm_supply_read_callback.py": Path(vllm_supply_read_callback.__file__).read_bytes()}


def before_role_pod(run, image, copy_dir, scratch, assets, journals, check_id):
    """The GPU-less role Pod: the role copy at /models (read-only), the probe tools and its own command."""
    import supply_lab
    pod = role_pod(supply_lab.engine_pod(run, image, copy_dir, scratch, assets, journals, physical_gpu=False),
                   BEFORE_ROLE_RESOURCES)
    container, = pod["spec"]["containers"]
    if check_id == "SUP-03":
        container["command"] = ["python3", "-B", "/guard-tools/supply_template_probe.py"]
    else:
        container["command"] = ["python3", "-B", "-c", SUP04_ROLE_PROGRAM]
    return pod


def _before_pod(stock, kubeconfig, run, image, copy_dir, dirs, check_id, namespaces, *, track=None):
    from base64 import b64encode
    from guard.models import canonical_json
    scratch, assets, journals, _ = dirs
    _stage(track, "namespace")
    namespace = stock.create(kubeconfig, {"apiVersion": "v1", "kind": "Namespace", "metadata": {
        "name": run, "labels": {"byul.lab/owned": "true", stock.LABEL: run, "guard.run": run}}})
    uid = namespace["metadata"]["uid"]
    namespaces[run] = uid
    _stage(track, "service_account")
    stock.default_service_account(kubeconfig, run, uid, wait=True)
    _stage(track, "network_policy")
    stock.add_network_policy(kubeconfig, run, "deny-all", stock.DENY_ALL)
    stock.verify_network(kubeconfig, run, serving=False)
    _stage(track, "configmap")
    cm = {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "supply-producer", "namespace": run},
          "immutable": True, "binaryData": {k: b64encode(v).decode() for k, v in probe_sources().items()}}
    stock.kube(kubeconfig, "create", "-f", "-", "-o", "name", data=canonical_json(cm))
    _stage(track, "node_fit")
    pod = before_role_pod(run, image, copy_dir, scratch, assets, journals, check_id)
    node_fit(stock, kubeconfig, pod, track)
    _stage(track, "pod_create")
    stock.create(kubeconfig, pod)
    _stage(track, "pod_ready")
    stock.kube(kubeconfig, "-n", run, "wait", "pod/engine", "--for=condition=Ready",
               f"--timeout={POD_READY_SECONDS}s", timeout=POD_READY_SECONDS + 7)
    return uid


def _wait_file(path, timeout, *, sleep=time.sleep, clock=time.monotonic):
    deadline = clock() + timeout
    while not Path(path).exists():
        if clock() >= deadline:
            raise TimeoutError("SUPPLY_WINDOW_ROLE_RECORD_TIMEOUT")
        sleep(POLL_SECONDS)
    return Path(path).read_bytes()


def choose_removed(normal_record, approved):
    """The challenge removes one approved file the normal role read through an attributed OPEN row."""
    read = sorted("model/" + row["relative"] for row in normal_record["rows"]
                  if row.get("phase") == "OPEN" and row.get("root") == 0 and row.get("regular") is True
                  and not row.get("write") and type(row.get("relative")) is str)
    candidates = [key for key in read if key in approved]
    if not candidates:
        raise ValueError("SUP03_ROLE_NO_ATTRIBUTED_READ")
    return SUP03_PREFERRED_REMOVAL if SUP03_PREFERRED_REMOVAL in candidates else candidates[0]


def open_before_role(stock, kubeconfig, context, root, side, check_id, role, env, release, window, copies,
                     namespaces, publish, *, request_extra, track=None):
    """One before-main role Pod: boot, lab target, the role file, publish target and prepared.

    `track` (a dict) receives the step reached (`stage`) for the caller's failure diagnostic.
    """
    import secrets
    import supply_lab
    out = {"published": False}
    track = {} if track is None else track
    clock = time.monotonic()
    run = role_namespace(root.name, side, check_id, role)
    track["run"] = run
    _stage(track, "host_dirs")
    base = role_base(root, side, check_id, role)
    dirs = _host_dirs(base)
    scratch = dirs[0]
    if check_id == "SUP-04" and role == "challenge":
        site = scratch
        for part in SUP04_MARKER_SITE:
            site = site / part
            site.mkdir(mode=0o755, exist_ok=True)
            os.chown(site, supply_lab.POD_UID, 0)
        for name, data in SUP04_MARKERS.items():
            (site / name).write_bytes(data)
            (site / name).chmod(0o444)
    uid = _before_pod(stock, kubeconfig, run, release["image"], copies[side][check_id][role], dirs, check_id, namespaces,
                      track=track)
    out["seconds_boot"] = round(time.monotonic() - clock, 3)
    out["node"] = track.get("node")  # the room the node had for this Pod (diagnostic)
    _stage(track, "lab_target")
    lab = _lab_target(stock, kubeconfig, context, run, uid, env, release)
    out.update(run=run, pod_uid=lab["binding"]["pod_uid"], owner=lab["owner"], target_sha256=lab["sha256"])
    _stage(track, "role_file")
    paths = window["roles"][side][check_id][role]
    Path(paths["prepared"]).parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    if check_id == "SUP-03":
        request = {"session": secrets.token_hex(16), "role": role, "target_sha256": lab["sha256"],
                   "producer_sha256": window["digest"][side], **request_extra}
        (scratch / "role-request.json").write_bytes(json.dumps(request, sort_keys=True).encode())
        raw = _wait_file(scratch / "role-record.json", ROLE_RECEIPT_SECONDS)
        record = json.loads(raw)
        if (record.get("role") != role or record.get("target_sha256") != lab["sha256"]
                or record.get("producer_sha256") != window["digest"][side]):
            raise ValueError("SESSION_RECORD_CUSTODY_CHANGED")
        prepared = raw
        out["record"] = record
    else:
        _wait_file(scratch / "ready", ROLE_RECEIPT_SECONDS)
        markers = []
        if role == "challenge":
            prefix = "/case-work/" + "/".join(SUP04_MARKER_SITE)
            markers = [{"path": prefix + "/" + name, "sha256": sha256(data).hexdigest()}
                       for name, data in sorted(SUP04_MARKERS.items())]
        prepared = json.dumps({"schema": "byul-sup04-role/1", "check_id": "SUP-04", "role": role,
                               "target_sha256": lab["sha256"], "producer_sha256": window["digest"][side],
                               "markers": markers}, sort_keys=True, separators=(",", ":")).encode()
    _stage(track, "generation")
    if supply_lab.snapshot(kubeconfig, run, uid) != (lab["binding"], lab["owner"]):
        raise ValueError("SUPPLY_ENGINE_GENERATION_CHANGED")
    publish(paths["prepared"], prepared)
    publish(paths["target"], lab["raw"])
    out["published"] = True
    out["prepared_sha256"] = sha256(prepared).hexdigest()
    return out


def open_before_side(stock, kubeconfig, context, root, side, env, release, window, run_dir, attempt_id, *,
                     copies, namespaces, publish):
    """All before-main role Pods of one side, then `<side>-supply-window-before.json`.

    SUP-03 runs its normal role first: the challenge removes one approved file that role read.
    A check whose roles cannot be prepared is announced unavailable on its own.
    """
    checks = [cid for cid in BEFORE_MAIN_CHECKS if cid in window["checks"]]
    state = {"side": side, "phase": "before", "namespaces": [], "roles": {}, "announced": False, "root": root,
             "checks": checks, "estimate": estimate(checks)}
    before = set(namespaces)
    skipped = {}
    try:
        for check_id in checks:
            try:
                approved = window["policy"].get(check_id, {}).get("approved_supply_files")
                extra = {"approved": None, "removed": None}
                for role in ROLES:
                    if check_id == "SUP-03":
                        if type(approved) is not dict:
                            raise ValueError("SUP03_ROLE_POLICY_UNAVAILABLE")
                        copy = Path(copies[side][check_id][role])
                        listed = {path.relative_to(copy).as_posix() for path in copy.rglob("*") if path.is_file()}
                        normal = {key: value for key, value in approved.items()
                                  if key.startswith("model/") and key[len("model/"):] in listed}
                        if role == "normal":
                            extra = {"approved": normal, "removed": None}
                        else:
                            removed = choose_removed(state["roles"][f"{check_id}-normal"]["record"], normal)
                            extra = {"approved": {k: v for k, v in normal.items() if k != removed}, "removed": removed}
                    track = {}
                    try:
                        state["roles"][f"{check_id}-{role}"] = open_before_role(
                            stock, kubeconfig, context, root, side, check_id, role, env, release, window, copies,
                            namespaces, publish, request_extra=extra, track=track)
                    except Exception as error:  # noqa: BLE001 - kept as the role diagnostic, then the check stops
                        state["roles"][f"{check_id}-{role}"] = failure_details(
                            stock, kubeconfig, track.get("run"), error, namespaces, track)
                        raise
                    finally:
                        state["namespaces"] = sorted(set(namespaces) - before)
            except Exception as error:  # noqa: BLE001 - this check is announced unavailable with its code
                skipped[check_id] = stock.diagnostic(error)
        for row in state["roles"].values():
            row.pop("record", None)  # the published file is the record; keep the report small
        if skipped:
            state["unavailable_checks"] = skipped
        if set(skipped) >= set(checks):
            raise ValueError(next(iter(skipped.values())))
        write_announcement(run_dir, side, announcement(side, attempt_id, {cid: window["roles"][side][cid] for cid in checks},
                                                       skipped), publish, phase="before")
        state["announced"] = True
    except Exception as error:  # noqa: BLE001 - guard records the abort
        state["unavailable"] = stock.diagnostic(error)
        write_announcement(run_dir, side, unavailable(side, attempt_id, state["unavailable"]), publish, phase="before")
    return state


def close_before_side(stock, kubeconfig, state, namespaces):
    """Remove the before-main role namespaces (before the main dispatch) and the role copies."""
    import shutil
    if not state or "root" not in state:
        return {}
    out = {"namespaces": stock.cleanup_namespaces(
        kubeconfig, {run: namespaces[run] for run in state.get("namespaces", []) if run in namespaces})}
    for run, status in out["namespaces"].items():
        if status == "owned_namespace_removed":
            namespaces.pop(run, None)
    if set(out["namespaces"].values()) <= {"owned_namespace_removed"}:
        for check_id in state.get("checks", []):
            for role in ROLES:
                shutil.rmtree(copy_base(state["root"], state["side"], check_id, role), ignore_errors=True)
    return out
