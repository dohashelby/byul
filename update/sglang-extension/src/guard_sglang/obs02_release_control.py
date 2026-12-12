"""Release only a selected live POSIX child held by the OBS-02 parser bootstrap."""

import os
from pathlib import Path
import select
import stat
from time import monotonic_ns

from guard.models import canonical_json, sha256_hex

from .native_b import process_analysis, process_observation
from .native_b.stderr_pipe import prepare_stderr_pipe, stderr_pipe_contract
from .native_b.stderr_pipe_observation import identity
from .obs02_startup_control import prepare_selected_startup

_ACTOR_ID = ("context", "source_process_context", "namespace_pid_chain", "network_namespace",
             "executable_link_sha256", "executable_device", "executable_inode")


def release_selected_parser(store, plan_ref, env, target, *, case, attempt_id, normal_arguments, normal_launch,
                            child, child_release_fd, release_writer_fd, stderr_config, stderr_ready):
    """Consume the owned writer after independently checking the held child and stderr pipe."""
    preparation = prepare_selected_startup(store, plan_ref, env, target, normal_arguments=normal_arguments,
                                           attempt_id=attempt_id, normal_launch=normal_launch)
    if (not callable(getattr(os, "pidfd_open", None)) or type(child_release_fd) is not int or child_release_fd < 3
            or type(release_writer_fd) is not int or release_writer_fd < 3
            or type(stderr_config) is not dict or not process_analysis._metadata(child) or child["context"]["pid"] == os.getpid()
            or child["context"]["uid"] != os.geteuid()):
        raise ValueError("SGLANG_OBS02_RELEASE_ACTOR_UNVERIFIED")
    expected = prepare_stderr_pipe(preparation, case=case, context=child["source_process_context"],
        pipe_identity=stderr_config.get("pipe_identity"), timeout_ms=stderr_config.get("timeout_ms"))
    pipe = stderr_pipe_contract(expected)
    if (stderr_config != expected or type(stderr_ready) is not dict or set(stderr_ready) != {
            "schema", "input_sha256", "pipe_identity", "registered_ns", "pidfd_armed", "execution_authorized"}
            or stderr_ready["schema"] != pipe["ready_schema"] or stderr_ready["input_sha256"] != pipe["stdin_sha256"]
            or stderr_ready["pipe_identity"] != expected["pipe_identity"]
            or stderr_ready["pidfd_armed"] is not False or stderr_ready["execution_authorized"] is not False
            or type(stderr_ready["registered_ns"]) is not int or stderr_ready["registered_ns"] < 0):
        raise ValueError("SGLANG_OBS02_RELEASE_STDERR_NOT_ARMED")
    pid = child["context"]["pid"]
    proc = Path("/proc") / str(pid) / "fd"
    writer = os.fstat(release_writer_fd)
    if (not stat.S_ISFIFO(writer.st_mode) or writer.st_uid != os.geteuid()
            or identity(writer) == expected["pipe_identity"]):
        raise ValueError("SGLANG_OBS02_RELEASE_FD_UNVERIFIED")
    pidfd = os.pidfd_open(pid)
    try:
        current = process_observation.inspect_process(pid)
        observer = process_observation.inspect_process(os.getpid())
        if (any(current[k] != child[k] for k in _ACTOR_ID)
                or any(observer["context"][k] != child["context"][k]
                       for k in ("boot_sha256", "time_namespace", "time_offsets_sha256"))
                or identity((proc / str(child_release_fd)).stat()) != identity(writer)
                or identity((proc / "2").stat()) != expected["pipe_identity"]):
            raise ValueError("SGLANG_OBS02_RELEASE_FD_OR_GENERATION_CHANGED")
        poll = select.poll()
        poll.register(pidfd, select.POLLIN)
        checked = monotonic_ns()
        if (poll.poll(0) or not child["observed_started_ns"] <= stderr_ready["registered_ns"] <= checked
                or checked >= stderr_ready["registered_ns"] + expected["timeout_ms"] * 1000000):
            raise ValueError("SGLANG_OBS02_RELEASE_ACTOR_NOT_HELD")
        digest = sha256_hex(canonical_json(preparation))
        token = digest.encode("ascii") + b"\n"
        try:
            if os.write(release_writer_fd, token) != len(token):
                raise OSError("SGLANG_OBS02_RELEASE_SHORT_WRITE")
        finally:
            os.close(release_writer_fd)
        return {"schema": "guard-sglang-obs02-parser-release/1", "preparation_sha256": digest,
                "actor_context_sha256": sha256_hex(canonical_json(child["context"])), "checked_ns": checked,
                "stderr_ready_sha256": sha256_hex(canonical_json(stderr_ready)), "pidfd_live_before_release": True,
                "independent_final_exit_verified": False, "resource_cleanup_verified": False}
    finally:
        os.close(pidfd)
