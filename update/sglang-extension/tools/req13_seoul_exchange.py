"""Relay bounded REQ-13 readiness files over the existing approved SSM channel."""

from base64 import b64decode
from contextlib import ExitStack, contextmanager
from hashlib import sha256
import json
from pathlib import PurePosixPath
import re
import shlex
import time

from req08_seoul_relay import CONTROL, WORKER, aws, checked, get, invocation, put, send, wait


_IPC_TIMEOUT = "ipc messaging received timeout signal"
_RECEIPT_BACKOFF = (4, 8)
_POLL_INTERVAL = 8


def _checked_files(node, paths, *, deadline):
    """Check the selected receipt paths in one read-only Run Command."""
    if not paths:
        return set()
    commands = [
        f"if test -s {shlex.quote(path)}; then printf '%s\\n' {shlex.quote(label)}; fi"
        for label, path in paths.items()
    ]
    delays = iter(_RECEIPT_BACKOFF)
    while True:
        if time.monotonic() >= deadline:
            raise TimeoutError("REQ13_RECEIPT_CHECK_BUDGET_EXCEEDED")
        command = send(node, commands, "REQ13 check protected receipts", budget=20)
        frame = wait(node, command, min(85, max(0, deadline - time.monotonic())))
        status = frame["Status"]
        if status == "Success":
            labels = frame["StandardOutputContent"].splitlines()
            if len(set(labels)) != len(labels) or any(label not in paths for label in labels):
                raise ValueError("REQ13_RECEIPT_CHECK_INVALID")
            return set(labels)
        detail = "\n".join(frame.get(key, "") for key in ("StandardOutputContent", "StandardErrorContent"))
        retryable = status == "Failed" and _IPC_TIMEOUT in detail.casefold()
        delay = next(delays, None) if retryable else None
        if delay is not None and time.monotonic() + delay >= deadline:
            delay = None
        print(json.dumps({"req13_stage": "receipt_poll_failed", "node": node, "command": command,
                          "status": status, "reason": "SSM_WORKER_IPC_TIMEOUT" if retryable else "SSM_COMMAND_FAILED",
                          "retry_in_seconds": delay}), flush=True)
        if delay is None:
            raise RuntimeError(f"REQ13_RECEIPT_CHECK_FAILED {node} {command} {status}")
        time.sleep(delay)


def _publish_receipt(control, target, raw):
    sha_path = str(PurePosixPath(target).with_suffix(".sha256"))
    put(control, sha_path, sha256(raw).hexdigest().encode(), purpose="REQ13 preserve worker SHA")
    put(control, target, raw, purpose="REQ13 publish exact worker receipt")


@contextmanager
def observer_configuration(root, prefix):
    """Refresh only the existing observer and transport its token encrypted."""
    private = root + "/exchange"
    certificate = checked(WORKER, [
        f"cd {private}",
        "openssl req -x509 -newkey rsa:2048 -sha256 -nodes -days 1 -subj /CN=REQ13-local-stage "
        "-keyout transfer.key -out transfer.cert 2>/dev/null",
        "base64 -w0 transfer.cert",
    ], "REQ13 prepare private target feed transport")
    try:
        put(CONTROL, private + "/transfer.cert", b64decode(certificate.strip(), validate=True),
            purpose="REQ13 bind observer transport certificate")
        encrypted = checked(CONTROL, [
            f"cd {private}", "export KUBECONFIG=/etc/kubernetes/admin.conf",
            "kubectl -n serving-lab auth can-i list pods --as=system:serviceaccount:serving-lab:observer >/dev/null",
            "kubectl -n serving-lab create token observer --duration=55m | "
            "openssl cms -encrypt -binary -aes256 -outform DER transfer.cert | base64 -w0",
        ], "REQ13 refresh existing read-only observer")
        put(WORKER, private + "/observer.der", b64decode(encrypted.strip(), validate=True),
            purpose="REQ13 relay encrypted observer refresh")
        checked(WORKER, [prefix + "python3 -c "
                        + shlex.quote("from pathlib import Path; from req08_seoul_worker import configure_observer; "
                                      f"configure_observer(Path({private!r}))")],
                "REQ13 verify worker observer permissions")
        yield
    finally:
        checked(WORKER, [f"cd {private}; rm -f -- transfer.key observer.der observer.kubeconfig"],
                "REQ13 tear down private observer credentials")


def exchange(root, attempt, prepared_sha256, sealed_sha256, *, timeout=2630):
    """Prerequisite: verified package and private observer config on both owned nodes."""
    if (not re.fullmatch(r"/var/lib/byul-req13-[a-f0-9]{12}", root)
            or not re.fullmatch(r"ATTEMPT-[A-Za-z0-9][A-Za-z0-9-]{0,95}", attempt)
            or not re.fullmatch(r"[a-f0-9]{64}", prepared_sha256)
            or not re.fullmatch(r"[a-f0-9]{64}", sealed_sha256)):
        raise ValueError("REQ13_EXCHANGE_SCOPE_UNVERIFIED")
    partition = root + "/exchange"
    prefix = (f"cd {root}; export PYTHONPATH={root}/deps:{root}/src:{root}/extension:"
              f"{root}/runtime:{root}/tools; ")
    for side in ("candidate", "baseline"):
        out = checked(WORKER, [
            prefix + f"python3 tools/stage_req13_private_trial.py {root}/sealed {side} --manifest-sha256 {sealed_sha256}",
        ], "REQ13 stage sealed worker assets")
        receipt = json.loads(out)
        if not isinstance(receipt, dict) or not out.strip():
            raise ValueError("REQ13_WORKER_STAGE_OUTPUT_INVALID")
        _publish_receipt(CONTROL, f"{partition}/{side}-staged.json", out.encode())

    with observer_configuration(root, prefix):
        return _run_selected(root, attempt, prepared_sha256, partition, prefix, timeout)


def _run_selected(root, attempt, prepared_sha256, partition, prefix, timeout, *,
                  controller_program="tools/run_req13_seoul_private.py", seoul_worker_identity=None,
                  sides=("candidate", "baseline")):
    if controller_program not in ("tools/run_req13_seoul_private.py", "tools/req13_site_context_runner.py"):
        raise ValueError("REQ13_CONTROLLER_PROGRAM_UNVERIFIED")
    if sides not in (("candidate", "baseline"), ("candidate",)):
        raise ValueError("REQ13_CONTROLLER_RELEASE_SCOPE_UNVERIFIED")
    controller = send(CONTROL, [prefix + "export KUBECONFIG=/etc/kubernetes/admin.conf; "
                      f"exec python3 {controller_program} {root} {prepared_sha256}"],
                      "REQ13 selected Guard execution", budget=timeout)
    active = ("Pending", "InProgress", "Delayed")
    identity_argument = ""
    if seoul_worker_identity is not None:
        identity_argument = " --seoul-worker-identity " + shlex.quote(
            json.dumps(seoul_worker_identity, separators=(",", ":"))
        )
    statuses, finished = {}, set()
    deadline = time.monotonic() + timeout + 35
    try:
        while time.monotonic() < deadline:
            frame = invocation(CONTROL, controller)
            if frame["Status"] not in active:
                return controller, frame, statuses
            controller_paths = {
                f"{side}-{'finish' if side in statuses else 'binding'}":
                    f"{partition}/{side}-feed{'-finish' if side in statuses else ''}.json"
                for side in sides if side not in finished
            }
            controller_receipts = _checked_files(CONTROL, controller_paths, deadline=deadline)
            worker_paths = {
                side: f"{partition}/{side}-feed-ready.json"
                for side, state in statuses.items()
                if (side not in finished and not state["ready"] and "feed_terminal_status" not in state
                    and f"{side}-finish" not in controller_receipts)
            }
            worker_receipts = _checked_files(WORKER, worker_paths, deadline=deadline)
            for side in sides:
                controls = f"{partition}/{side}-feed.json"
                work = f"{partition}/{side}-feed"
                if f"{side}-binding" in controller_receipts:
                    config = json.loads(get(CONTROL, controls, purpose="REQ13 collect selected engine binding", limit=16384))
                    data_root = f"/srv/serving/guard-env-s/env-s-r48-scope/{side}/req13/{attempt}/gateway"
                    if (config["attempt"] != attempt or config["side"] != side or config["root"] != data_root
                            or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", config["run"])):
                        raise ValueError("REQ13_EXCHANGE_FEED_INPUT_CHANGED")
                    body = json.dumps(config["binding"], separators=(",", ":")).encode()
                    put(WORKER, work + "-binding.json", body, purpose="REQ13 send selected engine generation")
                    statuses[side] = {
                        "command": send(WORKER, [prefix +
                            f"exec python3 tools/run_req13_target_feed.py {data_root} {work}-binding.json "
                            f"{partition}/observer.kubeconfig {config['run']}{identity_argument}"],
                            "REQ13 publish selected engine snapshot", budget=1250),
                        "ready": False,
                    }
                chosen = statuses.get(side)
                if not chosen or side in finished:
                    continue
                if f"{side}-finish" in controller_receipts:
                    _stop(WORKER, chosen["command"])
                    finished.add(side)
                    continue
                if side in worker_paths:
                    if side in worker_receipts:
                        raw = get(WORKER, work + "-ready.json", purpose="REQ13 collect actual target feed readiness", limit=4096)
                        _publish_receipt(CONTROL, work + "-ready.json", raw)
                        chosen["ready"] = True
                    else:
                        feed_status = invocation(WORKER, chosen["command"])["Status"]
                        if feed_status not in active:
                            # Let the controller's bounded receipt wait exit through deployment rollback.
                            chosen["feed_terminal_status"] = feed_status
                            print(json.dumps({"req13_stage": "worker_feed_stopped_before_ready", "side": side,
                                              "command": chosen["command"], "status": feed_status}), flush=True)
            time.sleep(min(_POLL_INTERVAL, max(0, deadline - time.monotonic())))
        raise TimeoutError("REQ13_CONTROLLER_COMMAND_EXCEEDED")
    finally:
        with ExitStack() as cleanup:
            for side, state in statuses.items():
                if side not in finished:
                    cleanup.callback(_stop, WORKER, state["command"])
            _stop(CONTROL, controller)


def _stop(node, command):
    if invocation(node, command)["Status"] in {"Pending", "InProgress", "Delayed"}:
        aws("ssm", "cancel-command", "--command-id", command, "--instance-ids", node)
        wait(node, command, 40)
