"""Keep the separately bound exit reader open across approved shutdown control."""

import base64
from contextlib import ExitStack
from pathlib import Path
import re
import subprocess
from threading import Thread
import time

from guard.core.execution_recipe import execution_lock
from guard.models import DataOrigin, Mode, canonical_json, sha256_hex
from guard.runtime.bounded import strict_json
from guard.runtime.kubernetes_http import AttachStream, KubernetesBindingError, KubernetesHTTP

from .native_b import armed_exit, worker_exit_cohort, worker_exit_cohort_evidence
from .native_b.armed_exit_observation import PROCESS_SHA256
from .obs02_exit_collection import verify_surviving_observer


def collect_armed_exit(store, plan_ref, env, target, observer, config, receipt, *, attempt_id, directory,
                       approved_control, runner=None, popen=None):
    """Archive ARM before calling the existing separately approved control once."""
    plan = store.resolve(plan_ref)
    if (plan.mode != Mode.update or env.ref() not in plan.inputs.environments
            or not plan.item("OBS-02").selected or plan.item("OBS-02").executor != "observation_state"
            or type(attempt_id) is not str or re.fullmatch(r"ATTEMPT-[A-Za-z0-9][A-Za-z0-9-]{0,87}", attempt_id) is None):
        raise ValueError("SGLANG_OBS02_ARMED_ATTEMPT_INVALID")
    with execution_lock(store.root, plan.id):
        claim = store.root / "locks" / f"{plan.id}.{attempt_id}.{env.ref().sha256}.obs02-armed"
        if claim.exists():
            raise FileExistsError("SGLANG_OBS02_ARMED_CONTROL_ALREADY_CLAIMED")
        return _collect_armed_locked(
            claim, env, target, observer, config, receipt, attempt_id=attempt_id, directory=directory,
            approved_control=approved_control, runner=runner, popen=popen,
        )


def _collect_armed_locked(claim, env, target, observer, config, receipt, *, attempt_id, directory,
                          approved_control, runner, popen):
    recipe = armed_exit.armed_exit_contract(config, receipt)
    watch = config["watch"]
    transport = KubernetesHTTP(target, env, duration=60, runner=runner)
    binding = sha256_hex(canonical_json(transport.binding))
    if (target.get("lab") is not True or not callable(approved_control) or type(attempt_id) is not str
            or watch["attempt_sha256"] != sha256_hex(attempt_id.encode())
            or watch["environment_sha256"] != env.ref().sha256 or receipt["version"] != env.engine.version
            or watch["target_sha256"] != transport.target_sha256 or watch["binding_sha256"] != binding):
        raise ValueError("SGLANG_OBS02_ARMED_TARGET_CHANGED")
    transport._verify(require_ready=False)
    verify_surviving_observer(transport, observer)
    path = Path(directory)
    path.mkdir(mode=0o700, parents=False, exist_ok=False)

    def preserve(name, raw):
        with (path / name).open("xb") as dest:
            dest.write(raw)

    preserve("armed-input.json", recipe["stdin"])
    preserve("termination-receipt.json", canonical_json(receipt))
    stream, feed = _start_stream(transport, observer, watch, recipe, popen)
    line = arm_raw = review = None
    status = "OBS02_ARM_UNOBSERVED"
    try:
        line = _first_line(stream)
        try:
            first = strict_json(line, limit=65536) if line is not None else {}
        except ValueError:
            first = {}
            status = "OBS02_ARM_FRAME_UNVERIFIED"
        if type(first) is dict and first.get("schema") == recipe["stream_first_line_schema"]:
            preserve("arm-original.jsonl", line)
            arm_raw = line

            def fresh():
                transport._verify(require_ready=False)
                verify_surviving_observer(transport, observer)
                if not _open(stream):
                    raise ValueError("SGLANG_OBS02_ARM_STREAM_CLOSED")
                sample = _inspect(transport, observer, config, first)
                return {"arm_raw": arm_raw, "source_before_sha256": recipe["source_sha256"],
                        "source_after_sha256": recipe["source_sha256"], "stdin_sha256": recipe["stdin_sha256"],
                        "binding_now_sha256": binding, **sample, "stream_open": _open(stream),
                        "arm_original_preserved": True, "transport_errors": list(stream.errors)}

            def control():
                nonlocal status
                if not _open(stream):
                    raise ValueError("SGLANG_OBS02_ARM_STREAM_CLOSED")
                claim.touch(mode=0o600, exist_ok=False)
                status = "OBS02_APPROVED_CONTROL_INVOKED"
                approved_control()

            try:
                first = armed_exit._arm(line, config)
                review = armed_exit.ArmedControlGate(config, receipt).invoke(fresh, control)
            except (OSError, RuntimeError, ValueError, KubernetesBindingError):
                status = ("OBS02_APPROVED_CONTROL_ERROR" if status == "OBS02_APPROVED_CONTROL_INVOKED"
                          else "OBS02_ARM_PRECONDITION_UNVERIFIED")
        _wait(stream)
    finally:
        captured = stream.stop()
        feed.join(timeout=0.25)
        preserve("termination-reader-original.jsonl", captured["stdout_bytes"])

    return _review_capture(transport, observer, path, recipe, binding, arm_raw, status, review, captured, preserve)


def _start_stream(transport, observer, watch, recipe, popen):
    def launch(argv, **options):
        options["stdin"] = subprocess.PIPE
        return (popen or subprocess.Popen)(argv, **options)

    timeout = watch["timeout_ms"] / 1000 + 12
    source = _pinned_program(recipe["source"], recipe["source_sha256"], "__main__")
    argv = [transport.binary, "--context=" + transport.binding["context"], f"--request-timeout={timeout:.3f}s",
            *_observer_command(observer, source, stdin=True)]
    stream = AttachStream(argv, cap=recipe["stdout_limit_bytes"], timeout=timeout, popen=launch)
    feed = Thread(target=_feed, args=(stream, recipe["stdin"]), daemon=True)
    feed.start()
    return stream, feed

def collect_armed_cohort(store, plan_ref, env, target, observer, *, selected, tree_bundle, selected_contexts,
                         receipt, attempt_id, directory, approved_control, timeout_ms, arm_validity_ms,
                         runner=None, popen=None):
    """Under the existing claim, retain every selected reader's original around one approved stop."""
    plan = store.resolve(plan_ref)
    if (plan.mode != Mode.update or env.ref() not in plan.inputs.environments
            or not plan.item("OBS-02").selected or plan.item("OBS-02").executor != "observation_state"
            or type(attempt_id) is not str or re.fullmatch(r"ATTEMPT-[A-Za-z0-9][A-Za-z0-9-]{0,87}", attempt_id) is None
            or target.get("lab") is not True or not callable(approved_control)):
        raise ValueError("SGLANG_OBS02_ARMED_ATTEMPT_INVALID")
    cohort = worker_exit_cohort.prepare_worker_exit_cohort(
        tree_bundle, selected_contexts, receipt, timeout_ms=timeout_ms, arm_validity_ms=arm_validity_ms,
    )
    transport = KubernetesHTTP(target, env, duration=60, runner=runner)
    binding = sha256_hex(canonical_json(transport.binding))
    scope = {"version": env.engine.version, "environment_sha256": env.ref().sha256,
             "target_sha256": transport.target_sha256, "binding_sha256": binding,
             "attempt_sha256": sha256_hex(attempt_id.encode())}
    if cohort["data_origin"] != plan.data_origin.value or any(
        cohort[key] != value or selected.get(key) != value for key, value in scope.items()
    ):
        raise ValueError("SGLANG_OBS02_ARMED_TARGET_CHANGED")
    gate = worker_exit_cohort.WorkerExitCohortGate(cohort, tree_bundle, receipt)
    with execution_lock(store.root, plan.id):
        claim = store.root / "locks" / f"{plan.id}.{attempt_id}.{env.ref().sha256}.obs02-armed"
        if claim.exists():
            raise FileExistsError("SGLANG_OBS02_ARMED_CONTROL_ALREADY_CLAIMED")
        transport._verify(require_ready=False)
        verify_surviving_observer(transport, observer)
        return _capture_cohort(transport, observer, gate, cohort, tree_bundle, receipt, directory, binding,
                               claim, approved_control, popen)


def _preserver(directory):
    def save(name, raw):
        with (directory / name).open("xb") as output:
            output.write(raw)
    return save


def _finalize_peer(peer):
    stream, feed = peer["stream"], peer["feed"]
    try:
        captured = stream.stop()
    finally:
        feed.join(timeout=0.25)
    peer["captured"] = captured
    peer["preserve"]("termination-reader-original.jsonl", captured["stdout_bytes"])


def _capture_cohort(transport, observer, gate, cohort, tree_bundle, receipt, directory, binding,
                    claim, approved_control, popen):
    path = Path(directory)
    path.mkdir(mode=0o700, exist_ok=False)
    preserve = _preserver(path)
    preserve("selected-cohort.json", canonical_json(cohort))
    preserve("process-tree-original.json", canonical_json(tree_bundle))
    preserve("termination-receipt.json", canonical_json(receipt))
    peers = []
    status = "OBS02_ARM_PRECONDITION_UNVERIFIED"
    approval = None
    try:
        with ExitStack() as stack:
            for index, row in enumerate(cohort["rows"]):
                item = path / f"worker-{index:02d}"
                item.mkdir(mode=0o700)
                config = row["config"]
                recipe = armed_exit.armed_exit_contract(config, receipt)
                save = _preserver(item)
                save("armed-input.json", recipe["stdin"])
                stream, feed = _start_stream(transport, observer, config["watch"], recipe, popen)
                peer = {"config": config, "recipe": recipe, "stream": stream, "feed": feed,
                        "path": item, "preserve": save, "arm": None}
                peers.append(peer)
                stack.callback(_finalize_peer, peer)

            for peer in peers:
                raw = _first_line(peer["stream"])
                if raw is not None:
                    try:
                        frame = strict_json(raw, limit=65536)
                    except ValueError:
                        continue  # The exact stream is retained even if the frame cannot be classified.
                    if type(frame) is dict and frame.get("schema") == peer["recipe"]["stream_first_line_schema"]:
                        peer["arm"] = raw
                        peer["preserve"]("arm-original.jsonl", raw)

            def fresh():
                arms = []
                for peer in peers:
                    transport._verify(require_ready=False)
                    verify_surviving_observer(transport, observer)
                    first = armed_exit._arm(peer["arm"], peer["config"])
                    inspected = _inspect(transport, observer, peer["config"], first)
                    recipe = peer["recipe"]
                    arms.append({"arm_raw": peer["arm"], "source_before_sha256": recipe["source_sha256"],
                                 "source_after_sha256": recipe["source_sha256"], "stdin_sha256": recipe["stdin_sha256"],
                                 "binding_now_sha256": binding, **inspected, "stream_open": _open(peer["stream"]),
                                 "arm_original_preserved": True, "transport_errors": list(peer["stream"].errors)})
                return {"arms": arms, "checked_at_ns": arms[-1]["checked_at_ns"], "binding_now_sha256": binding}

            def control():
                nonlocal status
                if not all(_open(peer["stream"]) for peer in peers):
                    raise ValueError("SGLANG_OBS02_ARM_STREAM_CLOSED")
                claim.touch(mode=0o600, exist_ok=False)
                status = "OBS02_APPROVED_CONTROL_INVOKED"
                approved_control()

            try:
                approval = gate.invoke(fresh, control)
            except (OSError, RuntimeError, ValueError, KubernetesBindingError):
                if status == "OBS02_APPROVED_CONTROL_INVOKED":
                    status = "OBS02_APPROVED_CONTROL_ERROR"
            for peer in peers:
                _wait(peer["stream"])
    except (OSError, RuntimeError, ValueError, KubernetesBindingError):
        if status != "OBS02_ARM_PRECONDITION_UNVERIFIED":
            status = "OBS02_COHORT_COLLECTION_ERROR"

    envelopes = [None] * len(cohort["rows"])
    for index, peer in enumerate(peers):
        if "captured" not in peer:
            continue
        original = _review_capture(
            transport, observer, peer["path"], peer["recipe"], binding, peer["arm"],
            status, approval, peer["captured"], peer["preserve"], retain_unqualified=True,
        )["envelope"]
        if original is not None:
            envelopes[index] = {**original, "arm_raw": peer["arm"]}
    review = worker_exit_cohort.review_worker_exit_cohort(cohort, tree_bundle, receipt, envelopes)
    saved = {key: value for key, value in review.items() if key != "termination_bundles"}
    archive = {"cohort": cohort, "receipt": receipt, "envelopes": envelopes}
    preserve("worker-exit-cohort-originals.json", worker_exit_cohort_evidence.encode_cohort_bundle(archive))
    preserve("selected-cohort-review.json", canonical_json({"control_status": status, "review": saved}))
    return {"control_status": status, "review": review, "original_directory": str(path),
            "worker_exit_cohort_bundle": archive}



def _review_capture(transport, observer, path, recipe, binding, arm_raw, status, review, captured, preserve,
                    *, retain_unqualified=False):
    flags = captured["capture"]
    pipe_complete = (captured["returncode"] == 0 and flags["ended_before_stop"] and flags["pipes_closed"]
                     and not flags["timed_out"] and not flags["truncated"] and not flags["read_errors"])
    after = None
    try:
        verify_surviving_observer(transport, observer)
        transport._verify(require_ready=False)
        after = binding
    except (ValueError, KubernetesBindingError):
        pass
    raw = captured["stdout_bytes"]
    rows = raw.splitlines(keepends=True)
    result = {"schema": "guard-sglang-obs02-armed-exit-collection/1", "control_status": status,
              "arm_preconditions": review, "raw_stdout_sha256": sha256_hex(raw),
              "capture_complete": pipe_complete, "binding_after_verified": after is not None,
              "whole_scope_complete": False, "envelope": None, "review": None}
    if (len(rows) == (2 if arm_raw else 1) and rows[-1].endswith(b"\n")
            and (arm_raw is None or rows[0] == arm_raw)):
        try:
            packet = strict_json(rows[-1], limit=recipe["stdout_limit_bytes"])
            if rows[-1] != canonical_json(packet) + b"\n":
                raise ValueError("SGLANG_OBS02_FINAL_FRAME_CHANGED")
            envelope = {"source_before_sha256": recipe["source_sha256"], "source_after_sha256": recipe["source_sha256"],
                        "stdin_sha256": recipe["stdin_sha256"], "binding_before_sha256": binding,
                        "binding_after_sha256": after, "arm_raw": arm_raw, "packet": packet,
                        "transport_report": {"capture_complete": pipe_complete, "collection_gap": after is None,
                                             "cleanup_errors": flags["read_errors"]}, "data_origin": "EXAMPLE"}
            if retain_unqualified:
                if type(packet) is not dict or set(packet) != worker_exit_cohort_evidence.PACKET:
                    raise ValueError("SGLANG_OBS02_COHORT_PACKET_UNSTRUCTURED")
                result["envelope"] = {**envelope, "arm_raw": base64.b64encode(arm_raw).decode() if arm_raw is not None else None}
            result["review"] = recipe["project"](envelope)
            if not retain_unqualified:
                result["envelope"] = {**envelope, "arm_raw": base64.b64encode(arm_raw).decode() if arm_raw else None}
        except ValueError:
            result["capture_packet_unverified"] = True
        if result["envelope"] is not None:
            preserve("armed-envelope.json", canonical_json(result["envelope"]))
    preserve("termination-reader-review.json", canonical_json(result))
    return {**result, "original_path": str(path / "termination-reader-original.jsonl")}


def _observer_command(observer, source, *, stdin=False):
    return ["--namespace=" + observer["namespace"], "exec", *(["-i"] if stdin else []), observer["pod"],
            "--container=" + observer["container"], "--", "python3", "-I", "-S", "-c", source]


def _pinned_program(raw, pin, name):
    if sha256_hex(raw) != pin:
        raise ValueError("SGLANG_OBS02_ARM_SOURCE_CHANGED")
    return ("import hashlib,types\nraw=" + repr(raw) +
            "\nif hashlib.sha256(raw).hexdigest()!=" + repr(pin) + ":raise ValueError()\n"
            "agent=types.ModuleType(" + repr(name) + ")\nagent.__file__='/guard-lifecycle/obs02-source.py'\n"
            "exec(compile(raw,agent.__file__,'exec',dont_inherit=True,optimize=0),vars(agent))\n")


def _inspect(transport, observer, config, first):
    raw = base64.b64decode(config["dependency_sources"]["process"], validate=True)
    source = _pinned_program(raw, PROCESS_SHA256, "_sglang_obs02_armed_process")
    worker = first["actor_after_pidfd"]["context"]["pid"]
    reader = first["observer"]["context"]["pid"]
    if any(type(pid) is not int or not 0 < pid < 2**31 for pid in (worker, reader)):
        raise ValueError("SGLANG_OBS02_ARM_PID_UNVERIFIED")
    source += _INSPECT
    result = transport._call([*_observer_command(observer, source), str(worker), str(reader)], cap=65536, budget=5)
    if type(result) is not dict or set(result) != {"actor_now", "observer_now", "checked_at_ns"}:
        raise ValueError("SGLANG_OBS02_ARM_INSPECTION_UNVERIFIED")
    return result


_INSPECT = """import json,os,sys,time
actor,observer=map(agent.inspect_process,map(int,sys.argv[1:]))
clock=agent.inspect_process(os.getpid())['context']
for observed in (actor,observer):
    for field in ('boot_sha256','time_namespace','time_offsets_sha256'):
        if observed['context'][field]!=clock[field]:raise ValueError()
print(json.dumps({'actor_now':actor,'observer_now':observer,'checked_at_ns':time.monotonic_ns()}))
"""


def _feed(stream, payload):
    try:
        remaining = memoryview(payload)
        while remaining:
            count = stream.child.stdin.write(remaining)
            if not count:
                raise OSError("OBS02_STDIN_CLOSED")
            remaining = remaining[count:]
    except (OSError, ValueError):
        stream.errors.append("stdin")
    finally:
        try:
            stream.child.stdin.close()
        except OSError:
            stream.errors.append("stdin_close")


def _open(stream):
    return (stream.child.poll() is None and not stream.timed_out and not stream.errors
            and not any(stream.overflow.values()) and time.monotonic() < stream.started + stream.timeout)


def _first_line(stream):
    while _open(stream):
        raw = bytes(stream.data["stdout"])
        newline = raw.find(b"\n", 0, 65536)
        if newline >= 0:
            return raw[:newline + 1]
        if len(raw) >= 65536:
            return None
        time.sleep(0.01)
    return None


def _wait(stream):
    while _open(stream):
        time.sleep(0.01)
