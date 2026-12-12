"""One supported-release boot check on the owned single-L4 node (2026-12-04 user request).

Boots one release with a campaign sensor chain (catalog releases 0.32.0 / 0.33.0 with
composite lifecycle /41·/42, or an MVP release as a same-tool reference) and the
default-option engine callback session, observes the running Pod like the campaign front step,
sends two small completions (plain and stream) from inside the engine container,
removes the workload and exports the sensors' own journals with a summary of their
MODULE records (`verified` true/false per wrapped engine module).

It is not a comparison, not `guard update` and not a producer registration: it
answers only whether the release-row observers attach on the real image (including
the CheckedLoader source/code comparison where the image ships `.pyc` files).
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import shutil

import campaign_update as front
from guard.adapters import vllm_lifecycle_release_catalog as release_catalog
from guard.adapters.vllm_release_profiles import release_profile

RESULT_SCHEMA = "byul-release-boot-check/1"
SIDE = "release"
ENGINE_PORT = 8000
LOG_TAIL_LINES = 400
# Two fixed, state-free requests; the response bodies are counted, never stored. With the stream
# variant a third streamed request carries the LIF-04 stimulus request-id form, the only form the
# stream member selects (`vllm_stream_buffer_sensor.request_hash`), so its STREAM_BUFFER rows appear.
REQUEST_PROGRAM = r"""
import json, os, sys, urllib.request
base = "http://127.0.0.1:%d" % int(sys.argv[1])
with urllib.request.urlopen(base + "/v1/models", timeout=30) as response:
    name = json.load(response)["data"][0]["id"]
out = {}
for index, stream in enumerate((False, True)):
    body = json.dumps({"model": name, "prompt": "Hello", "max_tokens": 4, "temperature": 0,
                       "stream": stream}).encode()
    request = urllib.request.Request(base + "/v1/completions", data=body, headers={
        "content-type": "application/json", "x-request-id": "byul-release-boot-check-%d" % index})
    with urllib.request.urlopen(request, timeout=180) as response:
        out["stream" if stream else "plain"] = {"status": response.status, "bytes": len(response.read())}
if sys.argv[2:] == ["stream"]:
    body = json.dumps({"model": name, "prompt": "Hello", "max_tokens": 4, "temperature": 0, "stream": True}).encode()
    request = urllib.request.Request(base + "/v1/completions", data=body, headers={
        "content-type": "application/json", "x-request-id": "byul-lif04-%s-normal" % os.urandom(16).hex()})
    with urllib.request.urlopen(request, timeout=180) as response:
        out["stream_selected"] = {"status": response.status, "bytes": len(response.read())}
print(json.dumps(out, sort_keys=True))
"""


VARIANTS = ("campaign", "stream")


def lifecycle_profile(version, variant="campaign"):
    """The lifecycle profile of one boot: the version's campaign composite, or its stream variant.

    Stream variants exist for catalog releases only (/43·/44 over /39·/40); the MVP pair has none here.
    """
    if variant == "campaign":
        return front.campaign_profile(version)
    if variant != "stream":
        raise ValueError("RELEASE_BOOT_CHECK_VARIANT_UNSUPPORTED")
    profile = release_catalog.stream_for_version(version)
    if profile is None:
        raise ValueError("RELEASE_BOOT_CHECK_STREAM_UNAVAILABLE")
    return profile


def catalog_release(version):
    """The exact release of one version with a campaign sensor chain: its first (fully qualified) image.

    Catalog releases (0.32.0, 0.33.0) and the MVP pair (0.30.0, 0.31.0, for a same-tool reference).
    """
    versions = set(front.CAMPAIGN_PROFILES)
    profile = release_profile(version)
    if version not in versions or profile is None or not profile.get("images"):
        raise ValueError("RELEASE_BOOT_CHECK_VERSION_UNSUPPORTED")
    image = profile["images"][0]
    if not image.startswith("docker.io/") or "@sha256:" not in image:
        raise ValueError("RELEASE_BOOT_CHECK_IMAGE_UNPINNED")
    return {"role": profile["role"], "engine": "vllm", "version": version, "image": image}


def _walk(value):
    if isinstance(value, dict):
        yield value
        for item in value.values():
            yield from _walk(item)
    elif isinstance(value, list):
        for item in value:
            yield from _walk(item)


def journal_summary(directory):
    """MODULE records and event counts of every journal file below `directory`.

    The journals hold the sensors' own records (HMAC request digests, no content).
    A line that is not JSON is counted, never repaired.
    """
    files = {}
    modules = {}
    for path in sorted(Path(directory).rglob("*")):
        if not path.is_file() or path.is_symlink():
            continue
        counts = {}
        for line in path.read_bytes().splitlines():
            try:
                record = json.loads(line)
            except ValueError:
                counts["<non-json>"] = counts.get("<non-json>", 0) + 1
                continue
            event = record.get("event") if isinstance(record, dict) else None
            key = event if isinstance(event, str) else "<other>"
            counts[key] = counts.get(key, 0) + 1
            for item in _walk(record):
                if isinstance(item.get("module"), str) and isinstance(item.get("verified"), bool):
                    seen = modules.setdefault(item["module"], set())
                    seen.add(item["verified"])
        files[path.relative_to(directory).as_posix()] = counts
    rows = {name: sorted(values) for name, values in sorted(modules.items())}
    return {"files": files, "modules": rows,
            "verified": sorted(name for name, values in rows.items() if values == [True]),
            "unverified": sorted(name for name, values in rows.items() if False in values)}


def approved_model(stock, root, reference, model_root):
    """The campaign's approved model input (preflight without the MVP pair)."""
    from guard.models import canonical_json, sha256_hex
    approved = stock.strict_json(stock.pinned(reference, stock.MODEL_REFERENCE), limit=stock.CAP)
    if (approved.get("model_id") != stock.MODEL or approved.get("inventory_sha256") != stock.MODEL_INVENTORY
            or len(approved.get("files", ())) != 11
            or sha256_hex(canonical_json(approved["files"])) != stock.MODEL_INVENTORY):
        raise ValueError("MAIN_APPROVED_INPUT_MISMATCH")
    stock.approved_stock_files(approved)
    return stock.require_model(root, model_root, approved)


def idle_host(stock, kubeconfig, release, *, attempts=31, pause=2.0):
    """Host check; a previous release in the same start may still be releasing the GPU."""
    import time
    for attempt in range(attempts):
        try:
            return stock.verify_host(kubeconfig, {SIDE: release})
        except ValueError as error:
            if str(error) != "MAIN_RETAINED_GPU_ALLOCATION_NOT_IDLE" or attempt == attempts - 1:
                raise
            time.sleep(pause)


def send_requests(stock, kubeconfig, state, variant="campaign"):
    pods = stock.read(kubeconfig, "-n", state["run"], "get", "pods", "-l", "app=" + stock.ROLE_LABELS["engine"])
    pod, = [item["metadata"]["name"] for item in pods["items"]]
    raw = stock.kube(kubeconfig, "-n", state["run"], "exec", pod, "-c", "engine", "--", "python3", "-I", "-S", "-B",
                     "-c", REQUEST_PROGRAM, str(ENGINE_PORT), *(["stream"] if variant == "stream" else []), limit=4096, timeout=400)
    return pod, json.loads(raw)


def execute(args):
    import signal
    import traceback
    import stock_capture as stock
    from guard.update_validation import _plain_path

    root = _plain_path(args.root).resolve(strict=True)
    if root.parent != stock.RUN_ROOT.resolve(strict=True) or os.geteuid() != 0:
        raise ValueError("EXACT_OWNED_NODE_ROOT_REQUIRED")
    signal.signal(signal.SIGTERM, stock.interrupted)
    os.environ["KUBECONFIG"] = str(args.kubeconfig)
    kubeconfig = args.kubeconfig
    export = front._owned_directory(root / "export", 0o700)
    capture = front._owned_directory(export / "capture", 0o700)
    result = {"schema": RESULT_SCHEMA, **stock.source_provenance(), "version": args.version, "variant": args.variant, "phase": "preflight",
              "namespace_cleanup": {}, "comparison": False, "producer_registration": False}
    namespaces = {}
    state = None
    try:
        release = catalog_release(args.version)
        result["release"] = release
        profile = lifecycle_profile(args.version, args.variant)
        result["campaign_profile"] = front.campaign_profile(args.version)
        result["lifecycle_profile"] = profile
        stock.save(export, "model-inventory.json", approved_model(stock, root, args.reference, args.model_root))
        context, devices = idle_host(stock, kubeconfig, release)
        result["phase"] = "prepare-sensors"
        state = front.prepare_side(stock, root, SIDE, release, args.model_root, profile=profile)
        stock.save(export, "sensor-chain.json", state["chain"])
        result["phase"] = "start-" + args.version
        front.boot(stock, kubeconfig, state, namespaces)
        result["phase"] = "observe"
        front.observe_side(stock, kubeconfig, context, state, devices, capture)
        result["phase"] = "requests"
        pod, result["requests"] = send_requests(stock, kubeconfig, state, args.variant)
        logs = stock.kube(kubeconfig, "-n", state["run"], "logs", pod, "-c", "engine", f"--tail={LOG_TAIL_LINES}",
                          limit=stock.CAP, timeout=40)
        (capture / "engine-log-tail.txt").write_bytes(logs)
        result["phase"] = "remove"
        front.remove_workloads(stock, kubeconfig, state)
        result["phase"] = "journals"
        journal = state["folder"] / "lifecycle-data"
        shutil.copytree(journal, export / "journals", symlinks=True)
        summary = journal_summary(journal)
        stock.save(export, "module-summary.json", summary)
        result.update(phase="done", verified_modules=len(summary["verified"]),
                      unverified_modules=summary["unverified"])
    except Exception as error:  # noqa: BLE001 - the result records where it stopped
        result.update(error_type=type(error).__name__, diagnostic=stock.diagnostic(error),
                      exception_frames=[{"file": Path(frame.filename).name, "line": frame.lineno, "function": frame.name}
                                        for frame in traceback.extract_tb(error.__traceback__)])
        print(json.dumps({"phase": result["phase"], "diagnostic": result["diagnostic"]}), flush=True)
        if state is not None and (state["folder"] / "lifecycle-data").is_dir() and not (export / "journals").exists():
            shutil.copytree(state["folder"] / "lifecycle-data", export / "journals", symlinks=True)
    finally:
        if namespaces:
            result["namespace_cleanup"].update(stock.cleanup_namespaces(kubeconfig, namespaces))
        stock.save(export, "result.json", result)
    return result["phase"] == "done" and set(result["namespace_cleanup"].values()) <= {"owned_namespace_removed"}


if __name__ == "__main__":
    import argparse
    import sys
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--root", required=True, type=Path)
    parser.add_argument("--kubeconfig", required=True, type=Path)
    parser.add_argument("--reference", required=True, type=Path)
    parser.add_argument("--model-root", required=True, type=Path)
    parser.add_argument("--version", required=True)
    parser.add_argument("--variant", choices=VARIANTS, default="campaign")
    sys.exit(0 if execute(parser.parse_args()) else 1)
