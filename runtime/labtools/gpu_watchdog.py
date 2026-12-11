"""Record and check the GPU host's current demonstration block heartbeat."""

import argparse
import json
import math
import os
from pathlib import Path
import re
import shlex
import subprocess
import tempfile
import time

BOOT_ID = Path("/proc/sys/kernel/random/boot_id")
DEFAULT_IDLE_SECONDS = 90 * 60
ACTIVE, EXPIRED, UNAVAILABLE = 0, 3, 2


def mark(path, block, phase, *, boot, now):
    if not all(re.fullmatch(r"[a-zA-Z0-9_-]{1,32}", value) for value in (block, phase)):
        raise ValueError("block and phase must be short identifiers")
    state = {"version": 1, "boot": boot, "block": block, "phase": phase, "monotonic": now}
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as writer:
        temporary = Path(writer.name)
        try:
            json.dump(state, writer)
            writer.write("\n")
            writer.flush()
            os.fsync(writer.fileno())
            os.replace(temporary, path)
        finally:
            temporary.unlink(missing_ok=True)


def check(path, idle_seconds, *, boot, now):
    try:
        with path.open("rb") as stream:
            state = json.loads(stream.read(4097))
        if state["version"] != 1 or state["boot"] != boot:
            return UNAVAILABLE, "heartbeat_from_another_boot"
        stamp = state["monotonic"]
        if type(stamp) not in (int, float) or not math.isfinite(stamp) or not 0 <= stamp <= now:
            return UNAVAILABLE, "heartbeat_timestamp_invalid"
    except (OSError, KeyError, TypeError, ValueError, RecursionError):
        return UNAVAILABLE, "heartbeat_unavailable"
    return (EXPIRED, "block_heartbeat_expired") if now - stamp >= idle_seconds else (ACTIVE, "block_heartbeat_current")


def shutdown_if_expired(path, idle_seconds, *, boot, now, shutdown):
    code, reason = check(path, idle_seconds, boot=boot, now=now)
    print(reason, flush=True)
    if code == EXPIRED:
        shutdown()
        return ACTIVE
    return code


def run_block(command, publish, *, interval, timeout):
    """Keep the heartbeat current while a bounded rollout command waits."""
    deadline = time.monotonic() + timeout
    publish()
    with subprocess.Popen(command) as process:
        try:
            while (remaining := deadline - time.monotonic()) > 0:
                try:
                    return process.wait(timeout=min(interval, remaining))
                except subprocess.TimeoutExpired:
                    if time.monotonic() < deadline:
                        publish()
            return 124
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--heartbeat", type=Path, required=True)
    commands = parser.add_subparsers(dest="action", required=True)
    publish = commands.add_parser("mark")
    publish.add_argument("--block", required=True)
    publish.add_argument("--phase", required=True)
    inspect = commands.add_parser("check")
    inspect.add_argument("--idle-seconds", type=int, default=DEFAULT_IDLE_SECONDS)
    stop = commands.add_parser("shutdown-if-expired")
    stop.add_argument("--idle-seconds", type=int, default=DEFAULT_IDLE_SECONDS)
    supervise = commands.add_parser("run")
    supervise.add_argument("--block", required=True)
    supervise.add_argument("--phase", required=True)
    supervise.add_argument("--interval-seconds", type=int, default=60)
    supervise.add_argument("--timeout-seconds", type=int, required=True)
    supervise.add_argument("--gpu-host")
    supervise.add_argument("--gpu-watchdog-script", type=Path)
    supervise.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args(argv)
    if args.action == "run":
        command = args.command[1:] if args.command[:1] == ["--"] else args.command
        if not command or not 1 <= args.interval_seconds <= args.timeout_seconds:
            parser.error("run requires a command and 1 <= interval <= timeout")
        if args.gpu_host is not None:
            if (not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.@-]*", args.gpu_host)
                    or args.gpu_watchdog_script is None or not args.gpu_watchdog_script.is_absolute()):
                parser.error("GPU host and absolute watchdog script path are required for remote heartbeats")
            remote = ["python3", str(args.gpu_watchdog_script), "--heartbeat", str(args.heartbeat),
                      "mark", "--block", args.block, "--phase", args.phase]

            def publish():
                subprocess.run(["ssh", "-o", "BatchMode=yes", args.gpu_host, shlex.join(remote)],
                               check=True, timeout=5)
        else:
            if args.gpu_watchdog_script is not None:
                parser.error("--gpu-watchdog-script requires --gpu-host")
            boot = BOOT_ID.read_text(encoding="ascii").strip()

            def publish():
                mark(args.heartbeat, args.block, args.phase, boot=boot, now=time.monotonic())

        return run_block(command, publish, interval=args.interval_seconds, timeout=args.timeout_seconds)
    boot = BOOT_ID.read_text(encoding="ascii").strip()
    now = time.monotonic()
    if args.action == "mark":
        mark(args.heartbeat, args.block, args.phase, boot=boot, now=now)
        return ACTIVE
    if args.idle_seconds <= 0:
        parser.error("--idle-seconds must be positive")
    if args.action == "shutdown-if-expired":
        return shutdown_if_expired(
            args.heartbeat, args.idle_seconds, boot=boot, now=now,
            shutdown=lambda: subprocess.run(["/usr/sbin/shutdown", "-h", "now"], check=True),
        )
    code, reason = check(args.heartbeat, args.idle_seconds, boot=boot, now=now)
    print(reason)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
