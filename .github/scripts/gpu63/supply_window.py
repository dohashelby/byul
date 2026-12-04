"""Per-version supply window of the one-button campaign (2026-12-04 user decision "공급 대조 추가 기동 허용").

guard dispatches a version's main checks, writes `<side>-main-dispatched.txt` and waits. This
front step then removes that version's main engine Pod, boots one owned role Pod per supply
role (normal: the approved model copy; challenge: the same copy with one safetensors shard
replaced), runs the role producer in each, publishes each role's lab target and native
prepared manifest at the paths the campaign TOML already names, and announces their bytes
in `<side>-supply-window.json` (`byul-supply-window/1`). guard pins those bytes, dispatches
the window checks of that side in the same attempt and writes `<side>-dispatched.txt`; only
then are the role namespaces removed.

- Only checks with an implemented window path run here (SUP-05, SUP-09, SUP-10, SUP-11, SUP-12).
  The role Pods carry no GPU: the SUP-05 producer consumes the copy through the installed vLLM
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
  SUP-09, SUP-10, SUP-11 and SUP-12 take the product's default lifecycle manifest of the role session
  as their prepared input.
- Each check has its own two role Pods (namespace `<root>-<side>-w<check><role initial>`).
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
import time

ANNOUNCEMENT_SCHEMA = "byul-supply-window/1"
REPORT_SCHEMA = "byul-supply-window-front/1"
# Checks this front step can produce role inputs for (guard SUPPLY_WINDOW_SUPPORTED_CHECKS).
WINDOW_CHECKS = ("SUP-05", "SUP-09", "SUP-10", "SUP-11", "SUP-12")
# Window checks whose role session is the unmodified native lifecycle sensor over a model copy.
NATIVE_WINDOW_CHECKS = frozenset({"SUP-05"})
ROLES = ("normal", "challenge")
ROLE_FILES = ("target", "prepared")
POLL_SECONDS = 1.0
ROLE_RECEIPT_SECONDS = 1500
POD_READY_SECONDS = 135
# On-demand g6.2xlarge (single L4) in the owned account, used only for the diagnostic estimate.
NODE_HOURLY_USD = 1.27


def role_paths(published, side, check_id):
    """Where the front step publishes one side's role files; the campaign TOML names the same paths.

    The prepared manifest is generated in place: guard's `load_prepared` reads every asset the
    manifest names from the manifest's own directory, so each role keeps its own asset folder
    next to nothing else (`<role>/native17/` for SUP-05, `<role>/lifecycle/` for the default
    lifecycle manifest of the other window checks).
    """
    folder = Path(published) / f"{side}-supply-window" / check_id
    kind = "native17" if check_id in NATIVE_WINDOW_CHECKS else "lifecycle"
    return {role: {"target": str(folder / f"{role}-target.json"),
                   "prepared": str(folder / role / kind / "manifest.json")} for role in ROLES}


def role_namespace(root_name, side, check_id, role):
    """One owned namespace per side, check and role, so two window checks never share a name."""
    return f"{root_name}-{side}-w{check_id.lower().replace('-', '')}{role[0]}"


def side_declarations(published, producers, checks):
    """Per-side `[check_config.<CHECK>]` role files and `[run_binding.<CHECK>].record_producer`."""
    return {side: {"check_config": {cid: role_paths(published, side, cid) for cid in checks},
                   "run_binding": {cid: {"record_producer": str(producers[side])} for cid in checks}}
            for side in ("baseline", "candidate")}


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


def announcement(side, attempt_id, roles_by_check):
    """The published role files and their bytes, for guard to pin before its window dispatch."""
    return {"schema": ANNOUNCEMENT_SCHEMA, "side": side, "attempt_id": attempt_id,
            "checks": {cid: {role: {name: {"path": paths[role][name], "sha256": file_sha256(paths[role][name])}
                                    for name in ROLE_FILES} for role in ROLES}
                       for cid, paths in roles_by_check.items()}}


def unavailable(side, attempt_id, code):
    """A window the front step could not prepare: guard aborts it at once with SUPPLY_WINDOW_UNAVAILABLE."""
    return {"schema": ANNOUNCEMENT_SCHEMA, "side": side, "attempt_id": attempt_id,
            "diagnostics": {"unavailable": code}}


def write_announcement(run_dir, side, document, publish):
    publish(Path(run_dir) / f"{side}-supply-window.json",
            json.dumps(document, sort_keys=True, separators=(",", ":")).encode())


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
    return report


# ---------------------------------------------------------------------------
# On the owned L4: the role Pods of one side.

def prepare(published, folder, reference, checks):
    """Before guard starts: the role producer bundle and its path per side (bound by the recipe)."""
    import supply_lab
    producers, sources = {}, None
    for side in ("baseline", "candidate"):
        directory = Path(folder) / side
        directory.mkdir(mode=0o755, parents=True)
        archive, sources = supply_lab.bundle(directory, Path(reference))
        producers[side] = archive
    return {"checks": list(checks), "producers": producers, "sources": sources,
            "digest": {side: file_sha256(path) for side, path in producers.items()},
            "roles": {side: {cid: role_paths(published, side, cid) for cid in checks}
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


# All role Pods of a side (two per window check) stay up together while guard reads them, on one
# 8-vCPU / 32-GiB node: `open_side` runs one producer at a time and an idle role Pod only keeps its
# serve loop, so the requests stay small enough for every window check's Pods to be scheduled
# together (5 checks x 2 roles = 5 CPU, 20Gi requested); the limits leave the running producer room.
ROLE_RESOURCES = {"requests": {"cpu": "500m", "memory": "2Gi"}, "limits": {"cpu": "4", "memory": "20Gi"}}


def role_pod(pod):
    """The supply-lab producer Pod without a GPU and with role-window resources."""
    container, = pod["spec"]["containers"]
    if "runtimeClassName" in pod["spec"] or any("nvidia.com/gpu" in part for part in container["resources"].values()):
        raise ValueError("SUPPLY_WINDOW_ROLE_POD_GPU_ASSIGNED")
    container["resources"] = json.loads(json.dumps(ROLE_RESOURCES))
    return pod


def _role_pod(stock, kubeconfig, run, image, model_root, dirs, sources, namespaces):
    from base64 import b64encode
    import supply_lab
    from guard.models import canonical_json
    scratch, assets, journals, _ = dirs
    namespace = stock.create(kubeconfig, {"apiVersion": "v1", "kind": "Namespace", "metadata": {
        "name": run, "labels": {"byul.lab/owned": "true", stock.LABEL: run, "guard.run": run}}})
    uid = namespace["metadata"]["uid"]
    namespaces[run] = uid
    stock.default_service_account(kubeconfig, run, uid, wait=True)
    stock.add_network_policy(kubeconfig, run, "deny-all", stock.DENY_ALL)
    stock.verify_network(kubeconfig, run, serving=False)
    cm = {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "supply-producer", "namespace": run},
          "immutable": True, "binaryData": {k: b64encode(v).decode() for k, v in sources.items()}}
    stock.kube(kubeconfig, "create", "-f", "-", "-o", "name", data=canonical_json(cm))
    # No GPU: the producer reads the model copy on CPU; the main engine Pod is already gone.
    stock.create(kubeconfig, role_pod(supply_lab.engine_pod(run, image, model_root, scratch, assets, journals,
                                                            physical_gpu=False)))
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


def open_role(stock, kubeconfig, context, root, side, check_id, role, env, release, window, model_root, reference,
              namespaces, publish):
    """Boot one role Pod, run its producer, check the record and publish the role files."""
    from guard.executors.supply_boot_contract import validate_record
    from guard.models import canonical_json
    from guard.runtime.kubernetes_binding import validate_capture_target
    import supply_lab
    out = {"published": False}
    clock = time.monotonic()
    run = role_namespace(root.name, side, check_id, role)
    base = role_base(root, side, check_id, role)
    dirs = _host_dirs(base)
    scratch, assets, journals, control = dirs
    folder = base / "export"
    folder.mkdir(mode=0o700)
    uid = _role_pod(stock, kubeconfig, run, release["image"], model_root, dirs, window["sources"], namespaces)
    out["seconds_boot"] = round(time.monotonic() - clock, 3)
    binding, owner = supply_lab.snapshot(kubeconfig, run, uid)
    version = stock.kube(kubeconfig, "-n", run, "exec", "engine", "-c", "engine", "--",
                         "python3", "-I", "-S", "-B", "-c", stock.VERSION_PROGRAM).decode().strip()
    if version != env.engine.version or version != release["version"]:
        raise ValueError("SUPPLY_WINDOW_ENGINE_VERSION_CHANGED")
    target = {"schema": "guard-kubernetes-lifecycle-target/1", "run_id": run, "lab": True,
              "environment_ref": env.ref().model_dump(mode="json"),
              "kubernetes": {"context": context, "engine": binding}}
    validate_capture_target(target, env)
    target_raw = canonical_json(target)
    target_sha256 = sha256(target_raw).hexdigest()
    out.update(run=run, pod_uid=binding["pod_uid"], owner=owner, target_sha256=target_sha256)
    paths = window["roles"][side][check_id][role]
    if check_id in NATIVE_WINDOW_CHECKS:
        native = _native_assets(stock, Path(paths["prepared"]).parent.parent, check_id, role, env, target, reference,
                                assets, journals)
    else:
        native = _lifecycle_assets(stock, paths["prepared"])
    if Path(native["manifest_path"]) != Path(paths["prepared"]):
        raise ValueError("SUPPLY_WINDOW_PREPARED_PATH_CHANGED")
    request = {"session": native["session"], "role": role, "check_id": check_id,
               "environment_ref": target["environment_ref"], "target_sha256": target_sha256,
               "producer_sha256": window["digest"][side], "policy": {}}
    if check_id in NATIVE_WINDOW_CHECKS:
        request.update(native_session=native["session"], native_manifest_sha256=native["manifest_sha256"])
    started = time.monotonic()
    try:
        receipt = supply_lab.wait_receipt(control, scratch, request, timeout=ROLE_RECEIPT_SECONDS)
    finally:
        out["seconds_producer"] = round(time.monotonic() - started, 3)
        try:
            supply_lab.retain_case_files(scratch, native["session"], f"{check_id}-{role}", folder / "role")
        except (OSError, ValueError) as error:
            out["retain_error"] = stock.diagnostic(error)
    out.update(probe_exit=receipt.get("probe_exit"), receipt_published=bool(receipt.get("published")))
    if (receipt.get("pod_uid") != binding["pod_uid"] or receipt.get("session") != native["session"]
            or receipt.get("producer_sha256") != window["digest"][side] or receipt.get("role") != role
            or receipt.get("check_id") != check_id):
        raise ValueError("SESSION_RECORD_CUSTODY_CHANGED")
    if not receipt.get("published"):
        raise ValueError("SUPPLY_WINDOW_ROLE_RECORD_UNPUBLISHED")
    raw = (folder / "role" / "boot-record.json").read_bytes()
    validate_record(json.loads(raw), check_id=check_id, role=role, environment_ref=target["environment_ref"],
                    target_sha256=target_sha256, source_sha256=window["digest"][side])
    if sha256(raw).hexdigest() != receipt["record_sha256"]:
        raise ValueError("SESSION_RECORD_CUSTODY_CHANGED")
    if supply_lab.snapshot(kubeconfig, run, uid) != (binding, owner):
        raise ValueError("SUPPLY_ENGINE_GENERATION_CHANGED")
    # The prepared manifest and its assets were generated in place; only the target is published here.
    publish(paths["target"], target_raw)
    out.update(published=True, record_sha256=receipt["record_sha256"], session=native["session"])
    return out


def open_side(stock, kubeconfig, context, root, side, env, release, window, run_dir, attempt_id, *,
              model_root, reference, namespaces, publish):
    """All role Pods of one side, then the announcement (or an unavailable notice with its code)."""
    state = {"side": side, "namespaces": [], "roles": {}, "announced": False, "root": root,
             "checks": list(window["checks"])}
    before = set(namespaces)
    try:
        for check_id in window["checks"]:
            for role in ROLES:
                key = f"{check_id}-{role}"
                try:
                    state["roles"][key] = open_role(stock, kubeconfig, context, root, side, check_id, role, env,
                                                    release, window, model_root, reference, namespaces, publish)
                finally:
                    state["namespaces"] = sorted(set(namespaces) - before)
        write_announcement(run_dir, side, announcement(side, attempt_id, window["roles"][side]), publish)
        state["announced"] = True
    except Exception as error:  # noqa: BLE001 - the window stays a diagnostic; guard records the abort
        state["unavailable"] = stock.diagnostic(error)
        write_announcement(run_dir, side, unavailable(side, attempt_id, state["unavailable"]), publish)
    return state


def close_side(stock, kubeconfig, state, namespaces):
    """Retain the role journals as diagnostics, remove the role namespaces and the model copies."""
    import shutil
    import supply_lab
    if not state or "root" not in state:
        return {}
    out = {}
    for key in state.get("roles", {}):
        check_id, role = key.rsplit("-", 1)
        base = role_base(state["root"], state["side"], check_id, role)
        try:
            supply_lab.retain_journals(base / "native-journals", base / "export" / "native-journals")
        except (OSError, ValueError) as error:
            out.setdefault("journal_errors", {})[key] = stock.diagnostic(error)
    owned = {run: namespaces[run] for run in state.get("namespaces", []) if run in namespaces}
    out["namespaces"] = stock.cleanup_namespaces(kubeconfig, owned)
    for run, status in out["namespaces"].items():
        if status == "owned_namespace_removed":
            namespaces.pop(run, None)
    for check_id in state.get("checks", []):
        for role in ROLES:
            cases = role_base(state["root"], state["side"], check_id, role) / "case-work" / "cases"
            if cases.is_dir() and set(out["namespaces"].values()) <= {"owned_namespace_removed"}:
                shutil.rmtree(cases, ignore_errors=True)  # SUP-05 model copies (about 12 GB each), probe fixtures.
    return out
