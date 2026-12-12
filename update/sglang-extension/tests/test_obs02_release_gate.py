"""Exercise the held startup pipe with actual Linux descriptors."""

import os
import sys

import pytest

from guard_sglang.obs02_parser_boot import wait_for_release


@pytest.mark.skipif(sys.platform != "linux", reason="POSIX kernel pipe gate")
@pytest.mark.parametrize(("version", "valid"), [("0.5.22", True), ("0.5.23", True), ("0.5.23", False)])
def test_actual_release_pipe_checks_token_and_consumes_descriptor(monkeypatch, version, valid):
    from test_native_b_startup_inputs import prepare
    from guard.models import canonical_json, sha256_hex

    scope = sha256_hex(canonical_json(prepare(version)))
    reader, writer = os.pipe()
    monkeypatch.setenv("GUARD_SGLANG_OBS02_RELEASE_FD", str(reader))
    os.write(writer, (scope if valid else "0"*64).encode() + b"\n")
    os.close(writer)
    if valid:
        wait_for_release(scope)
    else:
        with pytest.raises(RuntimeError, match="TOKEN_CHANGED"):
            wait_for_release(scope)
    assert "GUARD_SGLANG_OBS02_RELEASE_FD" not in os.environ
    with pytest.raises(OSError):
        os.fstat(reader)


@pytest.mark.skipif(sys.platform != "linux", reason="POSIX kernel pidfd and pipes")
@pytest.mark.parametrize(("version", "damaged"), [("0.5.22", False), ("0.5.23", False), ("0.5.23", True)])
def test_selected_controller_releases_only_owned_stderr_and_child_descriptors(monkeypatch, version, damaged):
    from concurrent.futures import ThreadPoolExecutor
    from queue import Queue
    import subprocess

    from guard.models import canonical_json, sha256_hex
    from guard.adapters.engine_provider import get_provider
    from guard_sglang import obs02_release_control
    from guard_sglang.native_b.process_observation import inspect_process
    from guard_sglang.native_b.stderr_pipe import prepare_stderr_pipe
    from guard_sglang.native_b.stderr_pipe_observation import identity, observe
    from test_native_b_startup_inputs import prepare

    selected = prepare(version)
    digest = sha256_hex(canonical_json(selected))
    gate_read, gate_write = os.pipe()
    error_read, error_write = os.pipe()
    env = {**os.environ, "GUARD_SGLANG_OBS02_RELEASE_FD": str(gate_read)}
    proc = subprocess.Popen([sys.executable, "-c",
         "import os,sys; from guard_sglang.obs02_parser_boot import wait_for_release; "
         "wait_for_release(sys.argv[1]); os.write(2,b'EXAMPLE owned release')", digest],
         stderr=error_write, stdout=subprocess.DEVNULL, env=env, pass_fds=(gate_read,))
    os.close(gate_read)
    os.close(error_write)
    try:
        child = inspect_process(proc.pid)
        config = prepare_stderr_pipe(selected, case="normal_start", context=child["source_process_context"],
                                    pipe_identity=identity(os.fstat(error_read)), timeout_ms=4000)
        ready = Queue()
        monkeypatch.setattr(obs02_release_control, "prepare_selected_startup", lambda *args, **kwargs: selected)
        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(observe, config, error_read, ready.put)
            ack = ready.get(timeout=3)
            if damaged:
                ack["input_sha256"] = "0"*64
            release = get_provider("sglang").evidence_contract
            kwargs = {"case": "normal_start", "attempt_id": "ATTEMPT-EXAMPLE-HELD",
                      "normal_arguments": [], "normal_launch": {}, "child": child,
                      "child_release_fd": gate_read, "release_writer_fd": gate_write,
                      "stderr_config": config, "stderr_ready": ack}
            if damaged:
                with pytest.raises(ValueError, match="STDERR_NOT_ARMED"):
                    release("sglang_owned_obs02_release_selected_parser", None, None, None, None, **kwargs)
                assert proc.poll() is None
                os.close(gate_write)
            else:
                result = release("sglang_owned_obs02_release_selected_parser", None, None, None, None, **kwargs)
                assert result["pidfd_live_before_release"] and not result["independent_final_exit_verified"]
            gate_write = None
            assert proc.wait(timeout=5) != 0 if damaged else proc.wait(timeout=5) == 0
            packet = future.result(timeout=5)
            assert packet["EOF_observed"]
            if not damaged:
                assert packet["retained_sha256"] == sha256_hex(b"EXAMPLE owned release")
    finally:
        if gate_write is not None:
            os.close(gate_write)
        os.close(error_read)
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=3)
