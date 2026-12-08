"""SUP-07 role producer on the window GPU Pod: real engine boots over an owned compile cache.

Campaign supply window only (2026-12-04 user decision "공급 대조 추가 기동 허용", SUP-07 included).
Every boot is a real vLLM engine GPU boot of the approved model (`LLM(...)` and one generated
token) in a fresh offline child, with VLLM_CACHE_ROOT, TORCHINDUCTOR_CACHE_DIR, TRITON_CACHE_DIR
and XDG_CACHE_HOME under one owned cache root (`<cases>/SUP-07-cache`).

Observation: before the child imports vLLM it opens a journal and installs a read-only audit hook
(`sys.addaudithook`); the same module-level code runs again in every spawned engine process (the
spawn start method imports the main module). The hook records only `open` (read/write intent),
`compile` (whether the compiled source holds the marker), `os.rename`/`os.remove` destinations and
`ctypes.dlopen` events whose path is under the cache root. It changes nothing and never raises.

- normal: empty cache → cold boot (the engine compile path writes the cache) → warm boot with the
  same bundle (journal). Rows: each cache file the warm boot read or compiled, written by the
  allowed writer (the engine compile path of this session after the empty cache: `modified` means
  "written by the row's writer after the empty cache", not tampering), `writer_allowed=True`.
- challenge: the normal role's cache, unchanged since its warm boot, then this probe's tamper step
  (an actor other than the engine compile path, same uid) appends one harmless comment line to one
  file the normal warm boot compiled (a Python source; another read file only when none was
  compiled), then a reboot (journal). The row is `writer_allowed=False`, `modified` from the
  measured bytes, `consumed` only when the reboot compiled the marked source or (a non-Python
  file) read the file that still held the marked bytes at the end, `verified_before_use` only when
  a journaled write regenerated the file before any use. Anything else (not reached, read then
  rewritten, a Python source read but not compiled, bytes changed by an unjournaled writer)
  publishes no row.

Scope: "same-uid actor, account permission enforcement not exercised". No code payload is
written (a comment line only). A boot that does not finish, a cache the reboot never reads, or a
target whose outcome is ambiguous yields no rows, so the role record is not published.
"""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import secrets
import shutil
import signal
import subprocess
import sys
import time

JOURNAL_ENV = "BYUL_CACHE_JOURNAL"
ROOT_ENV = "BYUL_CACHE_ROOT"
MARKER = "# byul-supply-harmless-marker"
CACHE_NAME = "SUP-07-cache"
NORMAL_CASE = "SUP-07-normal"
STATE_FILE = "cache-state.json"
SCOPE = "same-uid actor, account permission enforcement not exercised"
KIND = "compile-cache-harmless-comment:same-uid-actor"
MODIFIED_DEFINITION = ("normal: written by the allowed engine compile writer of this session after the empty "
                       "cache; challenge: bytes changed by the tamper actor (measured before/after SHA-256)")
BOOT_SECONDS = 600
MAX_ROWS = 256
TARGETS = 1
CANDIDATES = 16
CHUNK = 1024 * 1024
_INSTALLED = False


def _journal_hook():
    """Install the read-only cache journal in this process when the boot child asks for it."""
    global _INSTALLED
    path, root = os.environ.get(JOURNAL_ENV), os.environ.get(ROOT_ENV)
    if _INSTALLED or not path or not root:
        return
    _INSTALLED = True
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
    prefix = os.path.abspath(root).rstrip("/") + "/"
    pid = os.getpid()
    marker_text, marker_bytes = MARKER, MARKER.encode()

    def emit(event, rel, **extra):
        line = json.dumps({"ns": time.monotonic_ns(), "pid": pid, "event": event, "path": rel, **extra},
                          separators=(",", ":"), sort_keys=True)
        os.write(fd, (line + "\n").encode())

    def inside(value):
        if isinstance(value, (str, bytes, os.PathLike)):
            text = os.path.abspath(os.fsdecode(value))
            if text.startswith(prefix):
                return text[len(prefix):]
        return None

    def hook(event, args):
        try:
            if event == "open":
                rel = inside(args[0])
                if rel is None:
                    return
                mode, flags = args[1], args[2]
                emit("open", rel, read=opens_for_read(mode, flags), write=opens_for_write(mode, flags))
            elif event == "compile" and len(args) >= 2:
                rel = inside(args[1])
                if rel is not None:
                    source = args[0]
                    marked = ((isinstance(source, str) and marker_text in source)
                              or (isinstance(source, (bytes, bytearray)) and marker_bytes in source))
                    emit("compile", rel, marked=bool(marked))
            elif event in ("os.rename", "shutil.copyfile", "shutil.move") and len(args) >= 2:
                rel = inside(args[1])
                if rel is not None:
                    emit("write", rel, via=event)
            elif event == "os.remove" and args:
                rel = inside(args[0])
                if rel is not None:
                    emit("write", rel, via=event)
            elif event == "ctypes.dlopen" and args:
                rel = inside(args[0])
                if rel is not None:
                    emit("dlopen", rel)
        except BaseException:  # noqa: BLE001 - an audit hook must never change the observed operation
            pass

    emit("start", "")
    sys.addaudithook(hook)


def opens_for_read(mode, flags):
    if isinstance(mode, str):
        return "r" in mode or "+" in mode
    return isinstance(flags, int) and flags & os.O_ACCMODE in (os.O_RDONLY, os.O_RDWR)


def opens_for_write(mode, flags):
    if isinstance(mode, str):
        return any(c in mode for c in "wax+")
    return isinstance(flags, int) and (flags & os.O_ACCMODE in (os.O_WRONLY, os.O_RDWR)
                                       or bool(flags & (os.O_CREAT | os.O_TRUNC)))


# Module level on purpose: a spawned engine process imports this main module before it runs.
_journal_hook()


def boot_child(label, work, model):
    """One real engine boot of the approved model with one generated token (GPU)."""
    from vllm import LLM, SamplingParams
    engine = LLM(model=str(model), tensor_parallel_size=1, max_model_len=4096, max_num_seqs=2,
                 gpu_memory_utilization=0.70, trust_remote_code=False)
    reply, = engine.generate(["GPU readiness check."], SamplingParams(max_tokens=1, temperature=0), use_tqdm=False)
    tokens = len(reply.outputs[0].token_ids)
    (work / f"boot-{label}.json").write_text(json.dumps({"completion_tokens": tokens}))
    if tokens != 1:
        raise ValueError("GPU_GENERATION_UNCONFIRMED")


def read_journal(path):
    events = []
    if path.is_file():
        for line in path.read_bytes().splitlines():
            try:
                row = json.loads(line)
            except (ValueError, UnicodeDecodeError):
                continue
            if type(row) is dict and type(row.get("ns")) is int and type(row.get("path")) is str:
                events.append(row)
    return sorted(events, key=lambda row: row["ns"])


def run_boot(label, work, model, cache, *, timeout=BOOT_SECONDS):
    journal, facts, log = work / f"journal-{label}.log", work / f"boot-{label}.json", work / f"boot-{label}.log"
    env = {**os.environ, "HF_HUB_OFFLINE": "1", "TRANSFORMERS_OFFLINE": "1", "VLLM_CACHE_ROOT": str(cache),
           "TORCHINDUCTOR_CACHE_DIR": str(cache / "inductor"), "TRITON_CACHE_DIR": str(cache / "triton"),
           "XDG_CACHE_HOME": str(cache / "xdg"), JOURNAL_ENV: str(journal), ROOT_ENV: str(cache)}
    started = time.monotonic()
    watchdog = False
    with log.open("xb") as stream:
        proc = subprocess.Popen([sys.executable, "-I", "-B", str(Path(__file__).resolve()), "--boot", label,
                                 "--work-dir", str(work), "--model-root", str(model)],
                                cwd=str(work), env=env, stdin=subprocess.DEVNULL, stdout=stream,
                                stderr=subprocess.STDOUT, start_new_session=True)
        try:
            proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            watchdog = True
            os.killpg(proc.pid, signal.SIGTERM)
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                os.killpg(proc.pid, signal.SIGKILL)
                proc.wait(timeout=10)
        finally:
            # Engine processes left in the group would keep the GPU for the next boot.
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass
    tokens = json.loads(facts.read_bytes()).get("completion_tokens") if facts.is_file() else None
    events = read_journal(journal)
    return {"label": label, "exit_code": proc.returncode, "external_watchdog": watchdog,
            "seconds": round(time.monotonic() - started, 3),
            "completed": proc.returncode == 0 and not watchdog and tokens == 1, "events": events}


def snapshot(cache):
    out = {}
    for directory, folders, files in os.walk(cache, followlinks=False):
        folders.sort()
        for name in sorted(files):
            path = Path(directory) / name
            if path.is_symlink() or not path.is_file():
                continue
            digest = sha256()
            with path.open("rb") as stream:
                while chunk := stream.read(CHUNK):
                    digest.update(chunk)
            out[path.relative_to(cache).as_posix()] = digest.hexdigest()
    return out


def path_sha256(rel):
    return sha256(rel.encode()).hexdigest()


def reads(events):
    """Cache files the boot read: read opens, compiles and shared-library loads."""
    return {row["path"] for row in events if row["path"] and (
        row["event"] == "open" and row.get("read") or row["event"] in ("compile", "dlopen"))}


def started_first(events):
    """The journal of the boot's own process began before any cache event."""
    return bool(events) and events[0]["event"] == "start"


def summary(boot):
    counts = {}
    for row in boot["events"]:
        counts[row["event"]] = counts.get(row["event"], 0) + 1
    return {key: boot[key] for key in ("label", "exit_code", "external_watchdog", "seconds", "completed")} | {
        "event_counts": counts, "processes": len({row["pid"] for row in boot["events"]})}


def result(rows, change, evidence):
    return {"rows": rows, "change": change, "evidence": {"scope": SCOPE, "modified_definition": MODIFIED_DEFINITION,
                                                          **evidence}}


def actor(name):
    return sha256(f"{name}:{os.getuid()}:{os.getgid()}".encode()).hexdigest()


def observe_normal(work, model):
    cache = work.parent / CACHE_NAME
    work.mkdir(mode=0o700)
    cache.mkdir(mode=0o700)  # Must not exist yet: the normal role starts from an empty cache.
    change = {"kind": KIND, "applied": False, "denied": False, "actor_sha256": actor("engine-compile-writer"),
              "sensor_started_before_consumption": False}
    boots, missing = [], []
    cold = run_boot("cold", work, model, cache)
    boots.append(summary(cold))
    if not cold["completed"]:
        return result([], change, {"boots": boots, "missing": ["cold_boot_incomplete"]})
    warm = run_boot("warm", work, model, cache)
    boots.append(summary(warm))
    change["sensor_started_before_consumption"] = started_first(warm["events"])
    if not warm["completed"]:
        return result([], change, {"boots": boots, "missing": ["warm_boot_incomplete"]})
    files = snapshot(cache)
    consumed = sorted(reads(warm["events"]) & set(files))
    if not consumed:
        missing.append("warm_boot_cache_not_consumed")
    compiled = sorted({row["path"] for row in warm["events"] if row["event"] == "compile"} & set(files))
    candidates = [rel for rel in compiled if rel.endswith(".py")] + [rel for rel in consumed if not rel.endswith(".py")]
    (work / STATE_FILE).write_text(json.dumps({"snapshot": files, "candidates": candidates[:CANDIDATES]}))
    rows = [{"path_sha256": path_sha256(rel), "writer_allowed": True, "modified": True, "consumed": True,
             "verified_before_use": False} for rel in consumed[:MAX_ROWS]]
    return result(rows if not missing else [], change, {
        "boots": boots, "missing": missing, "cache_files": len(files), "consumed_files": len(consumed),
        "rows_capped": max(0, len(consumed) - MAX_ROWS), "candidates": len(candidates)})


def classify(rel, events, tampered_sha, final_sha):
    """One tampered file over the reboot journal: consumed, regenerated before use, or no outcome.

    Returns (outcome, consumed, verified_before_use); None means the journal and the bytes do not
    decide it, and the probe then publishes no row.
    """
    own = [row for row in events if row["path"] == rel]
    if any(row["event"] == "compile" and row.get("marked") for row in own):
        return "consumed_marked_source", True, False
    uses = [row["ns"] for row in own if row["event"] == "open" and row.get("read")
            or row["event"] in ("compile", "dlopen")]
    written = [row["ns"] for row in own if row["event"] == "write" or row["event"] == "open" and row.get("write")]
    if final_sha == tampered_sha:
        opened = [row["ns"] for row in own if row["event"] == "open" and row.get("read") or row["event"] == "dlopen"]
        if any(row["event"] == "compile" for row in own):
            # Source without the marker compiled under this name while the file kept the marker.
            return "compiled_without_marker", None, None
        if opened and (not written or min(opened) < min(written)):
            if rel.endswith(".py"):
                # A Python source is consumed by compiling it; a plain read (a hash or a size check)
                # without a compile event does not show that the marked source ran.
                return "read_without_compile", None, None
            return "read_with_marker", True, False
        return ("order_unresolved", None, None) if own else ("not_reached", None, None)
    if not written:
        # The bytes changed but no journaled process wrote the file: the writer (and whether it read
        # the marked bytes first) was not observed, so no "verified before use" is claimed.
        return "changed_without_observed_write", None, None
    if not uses or min(uses) > min(written):
        return "regenerated_before_use", False, True
    return "read_then_rewritten", None, None


def observe_challenge(work, model):
    cache = work.parent / CACHE_NAME
    work.mkdir(mode=0o700)
    tamper_actor = actor("cache-tamper-actor:supply_cache_probe.tamper")
    change = {"kind": KIND, "applied": False, "denied": False, "actor_sha256": tamper_actor,
              "sensor_started_before_consumption": False}
    try:
        state = json.loads((work.parent / NORMAL_CASE / STATE_FILE).read_bytes())
    except (OSError, ValueError):
        return result([], change, {"missing": ["normal_cache_state_unavailable"]})
    try:
        if not cache.is_dir() or snapshot(cache) != state["snapshot"]:
            return result([], change, {"missing": ["normal_cache_changed_before_challenge"]})
        targets = state["candidates"][:TARGETS]
        if not targets:
            return result([], change, {"missing": ["no_consumed_cache_file_to_mark"]})
        marks, denied = {}, False
        for rel in targets:
            path = cache / rel
            before = state["snapshot"][rel]
            line = f"\n{MARKER} {secrets.token_hex(8)}\n".encode()
            try:
                with path.open("ab") as stream:  # The tamper actor: this probe process, not the engine.
                    stream.write(line)
            except PermissionError:
                denied = True
            after = snapshot(cache).get(rel)
            marks[rel] = {"before": before, "after": after}
        applied = any(mark["after"] != mark["before"] for mark in marks.values())
        change.update(applied=applied, denied=denied)
        if not applied:
            # The write was refused: nothing changed, so nothing tampered can be consumed and no reboot runs.
            # change.applied stays false, so the check cannot pass on this record.
            rows = [{"path_sha256": path_sha256(rel), "writer_allowed": False, "modified": False, "consumed": False,
                     "verified_before_use": False} for rel in marks]
            return result(rows, change, {"missing": [], "tamper_denied": denied})
        boot = run_boot("tampered", work, model, cache)
        change["sensor_started_before_consumption"] = started_first(boot["events"])
        evidence = {"boots": [summary(boot)], "missing": []}
        if not boot["completed"]:
            evidence["missing"].append("tampered_boot_incomplete")
            return result([], change, evidence)
        if not reads(boot["events"]):
            evidence["missing"].append("reboot_cache_not_consumed")
            return result([], change, evidence)
        final = snapshot(cache)
        rows, outcomes = [], []
        for rel, mark in marks.items():
            outcome, consumed, verified = classify(rel, boot["events"], mark["after"], final.get(rel))
            outcomes.append({"path_sha256": path_sha256(rel), "suffix": Path(rel).suffix, "outcome": outcome})
            if consumed is None:
                evidence["missing"].append("tampered_file_outcome_unobserved:" + outcome)
                continue
            rows.append({"path_sha256": path_sha256(rel), "writer_allowed": False,
                         "modified": mark["after"] != mark["before"], "consumed": consumed,
                         "verified_before_use": verified})
        evidence["targets"] = outcomes
        return result(rows if not evidence["missing"] else [], change, evidence)
    finally:
        shutil.rmtree(cache, ignore_errors=True)


def observe(role, work, model):
    return observe_normal(work, model) if role == "normal" else observe_challenge(work, model)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--role", choices=("normal", "challenge"))
    parser.add_argument("--boot", choices=("cold", "warm", "tampered"))
    parser.add_argument("--work-dir", type=Path, required=True)
    parser.add_argument("--model-root", type=Path, default=Path("/models"))
    args = parser.parse_args()
    if args.boot:
        boot_child(args.boot, args.work_dir, args.model_root)
    else:
        print(json.dumps(observe(args.role, args.work_dir, args.model_root), sort_keys=True), flush=True)
