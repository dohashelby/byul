"""Profile an unmodified BYUL Gateway against a loopback-only fake vLLM server."""

import argparse
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from functools import wraps
from http.client import HTTPConnection, HTTPSConnection
from http.server import ThreadingHTTPServer
import json
from multiprocessing import get_context
from pathlib import Path
import ssl
import subprocess
import tempfile
from threading import Barrier, Lock, Thread, Timer
from time import monotonic, monotonic_ns, sleep
from unittest.mock import patch

from serving_runtime.config.config import MVPConfig
from serving_runtime.devtools.fake_backend import FakeBackend
from serving_runtime.gateway import app, relay, request_flow
from serving_runtime.gateway.auth import CHAT_ROUTE, READ_API_ROUTE, token_digest
from serving_runtime.gateway.backend import load_backend_config
from serving_runtime.gateway.request_records import RequestRecords
from serving_runtime.gateway.response_timeout import DeadlineWatchdog
from serving_runtime.observation.store import JsonlStore
from serving_runtime.policy.policy import load_policy

if __package__:
    from . import sample_gateway
else:
    import sample_gateway

TOKEN = "independent-loopback-profile-token"


class FakeHTTPServer(ThreadingHTTPServer):
    request_queue_size = 128


def json_file(directory, name, value):
    path = directory / name
    path.write_text(json.dumps(value))
    path.chmod(0o600)
    return path


def install_timers(stack, samples):
    lock = Lock()

    def timed(owner, field, name, label=None):
        original = getattr(owner, field)

        @wraps(original)
        def observe(*args, **kwargs):
            started = monotonic_ns()
            try:
                return original(*args, **kwargs)
            finally:
                elapsed = monotonic_ns() - started
                key = name if label is None else f"{name}.{label(args[0])}"
                with lock:
                    samples[key].append(elapsed)

        stack.enter_context(patch.object(owner, field, observe))

    flow = request_flow.RequestFlow
    for method, name in [
        ("_prepare_request", "before_admission"),
        ("_authenticate_request", "auth"),
        ("_check_size_and_policy", "policy_size"),
        ("_check_target_and_cache", "policy_target_cache"),
        ("_check_principal_model", "policy_principal_model"),
        ("_recheck_policy_after_wait", "policy_after_admission"),
        ("_read_validated_request", "read_and_validate"),
        ("_count_request_input_tokens", "tokenize_rpc"),
        ("_start_request", "after_admission_before_relay"),
        ("_stream_receipts_and_cancel", "stream_receipt"),
    ]:
        timed(flow, method, name)
    timed(request_flow, "evaluate_policy", "policy_evaluate")
    timed(request_flow, "validate_request", "input_validate")
    timed(relay.Relay, "_open_stream", "engine_open_through_headers")
    timed(DeadlineWatchdog, "connect", "engine_connect")
    timed(relay, "relay_payload", "serialize_engine_request")
    timed(relay, "_sanitize_sse_event", "sanitize_sse_event")
    timed(RequestRecords, "build", "build_audit_record")
    timed(JsonlStore, "append", "journal_append")
    timed(ssl.SSLSocket, "do_handshake", "server_tls_handshake")
    timed(Thread, "start", "thread_start", lambda thread: (
        "watchdog_timer" if isinstance(thread, Timer) else thread.name.split(" (")[-1].rstrip(")")
    ))


def gateway_server(control, directory, backend_url, model_id, opts):
    policy = {
        "schema_version": "runtime-mvp/1.1", "policy_id": "independent-b5-profile",
        "policy_version": "1", "target_id": "local-fake-vllm", "allowed_models": ["test-model"],
        "output_default_tokens": 32, "output_max_tokens": 32, "max_body_bytes": 65536,
    }
    if opts["context_check"]:
        policy["max_context_tokens"] = 2048
    policy_path = json_file(directory, "policy.json", policy)
    backend_path = json_file(directory, "backend.json", {
        "schema_version": "runtime-backend/1.0", "kind": "vllm", "base_url": backend_url,
        "model_map": {"test-model": model_id}, "health_path": "/health", "models_path": "/v1/models",
        "version_path": "/version", "timeouts": {
            "relay_timeout_s": 2, "stream_idle_timeout_s": 2, "request_deadline_s": 8,
        },
    })
    auth_path = json_file(directory, "auth.json", {
        "schema_version": "runtime-auth/1.0", "auth_ref": "LOCAL-PROFILE",
        "principals": [
            {"principal_id": "local", "roles": ["inference"], "token_sha256": token_digest(TOKEN)},
            {"principal_id": "viewer", "roles": ["viewer"], "token_sha256": token_digest(TOKEN + "-read")},
        ],
        "route_roles": {CHAT_ROUTE: ["inference"], READ_API_ROUTE: ["viewer"]},
    })
    config = MVPConfig(
        host="127.0.0.1", gateway_port=0, backend="vllm", backend_config_path=str(backend_path),
        auth_config_path=str(auth_path), policy_path=str(policy_path), data_dir=str(directory / "gateway"),
        require_client_auth=True, max_concurrent_requests=16,
        collector_interval_s=60, collector_stale_after_s=120, inference_port=0,
        inference_tls_cert=str(directory / "cert.pem"), inference_tls_key=str(directory / "key.pem"),
    )
    gateway = app.GatewayApp(config, load_policy(policy_path), backend_config=load_backend_config(backend_path, environ={}))
    listener = app.LimitedThreadingHTTPServer

    def local_listener(address, *args, **kwargs):
        return listener(("127.0.0.1", address[1]), *args, **kwargs)

    with patch.object(app, "LimitedThreadingHTTPServer", local_listener):
        gateway.start()

    try:
        control.send({"http": gateway.address, "https": gateway._inference_server.server_address})
        if control.recv() != "start":
            return
        samples = defaultdict(list)
        with ExitStack() as stack:
            probe = None
            if opts.get("slot_probe_revision"):
                probe_stream = stack.enter_context(sample_gateway.output_file(opts["output"] / "slots.jsonl"))
                probe = stack.enter_context(sample_gateway.Probe(1, opts["requests"], 84513, opts["slot_probe_revision"]))
            install_timers(stack, samples)
            if opts["profiler"] == "viztracer":
                from viztracer import VizTracer

                tracer = VizTracer(
                    tracer_entries=600_000, min_duration=4, verbose=0, file_info=False,
                    output_file=str(opts["output"] / "trace.json"),
                )
                stack.enter_context(tracer)
            elif opts["profiler"].startswith("yappi"):
                import yappi

                yappi.set_clock_type(opts["profiler"].split("-")[1])
                yappi.start(builtins=True, profile_threads=True)
                stack.callback(yappi.stop)
            control.send("ready")
            if control.recv() != "stop":
                raise RuntimeError("unexpected profiling command")
            until = monotonic() + 5
            while gateway._server.connection_status()["active"]:
                if monotonic() >= until:
                    raise RuntimeError("Gateway still holds client handlers after the trial")
                sleep(0.005)
            if probe is not None:
                probe.dump(probe_stream)
        if opts["profiler"].startswith("yappi"):
            stats = yappi.get_func_stats()
            stats.save(str(opts["output"] / "profile.pstat"), type="pstat")
            rows = [
                {"function": f.full_name, "calls": f.ncall, "total_s": f.ttot, "self_s": f.tsub}
                for f in stats
            ]
            thread_stats = [{"name": thread.name, "total_s": thread.ttot, "schedules": thread.sched_count}
                            for thread in yappi.get_thread_stats()]
            (opts["output"] / "yappi.json").write_text(json.dumps({"functions": rows, "threads": thread_stats}))
        (opts["output"] / "stages.json").write_text(json.dumps(samples))
    finally:
        gateway.stop()
        control.close()


def request_once(address, tls, body, completion_boundary):
    conn = HTTPSConnection(*address, context=tls, timeout=10) if tls else HTTPConnection(*address, timeout=10)
    row = {}
    try:
        started = monotonic_ns()
        conn.connect()
        connected = monotonic_ns()
        tls_reused = conn.sock.session_reused if tls else None
        conn.request("POST", "/v1/chat/completions", body=body, headers={
            "Content-Type": "application/json", "Authorization": f"Bearer {TOKEN}", "Connection": "close",
        })
        response = conn.getresponse()
        row.update(status=response.status, connect_ns=connected - started, tls_resumed=tls_reused,
                   request_id=response.headers.get("X-Request-ID"), client_start_ns=started,
                   response_headers_observed_ns=monotonic_ns())
        if response.status != 200:
            row["error"] = json.loads(response.read()).get("error", {}).get("code")
            return row
        for line in response:
            if not line.startswith(b"data:"):
                continue
            data = line[5:].strip()
            if data == b"[DONE]":
                row["done_observed_ns"] = monotonic_ns()
                row["done_ns"] = row["done_observed_ns"] - started
                if completion_boundary == "done":
                    break
                continue
            event = json.loads(data)
            if any(choice.get("delta", {}).get("content") for choice in event.get("choices", [])):
                row.setdefault("ttft_ns", monotonic_ns() - started)
        if completion_boundary == "eof":
            row["eof_observed_ns"] = monotonic_ns()
            row["eof_ns"] = row["eof_observed_ns"] - started
        return row
    finally:
        conn.close()
        row["client_close_ns"] = monotonic_ns()


def run(opts):
    output = opts["output"]
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    with tempfile.TemporaryDirectory(dir="/private/tmp" if Path("/private/tmp").is_dir() else None) as scratch:
        directory = Path(scratch)
        subprocess.run([
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
            "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1",
            "-keyout", str(directory / "key.pem"), "-out", str(directory / "cert.pem"),
        ], check=True, capture_output=True)
        with patch("serving_runtime.devtools.fake_backend.ThreadingHTTPServer", FakeHTTPServer):
            engine = FakeBackend(port=0, stream_interval_s=0.005, header_delay_s=0.006).start()
        context = get_context("spawn")
        parent, child = context.Pipe()
        process = context.Process(target=gateway_server, args=(child, directory, engine.base_url, engine.model_id, opts))
        process.start()
        child.close()
        try:
            if not parent.poll(15):
                raise RuntimeError("Gateway child did not start")
            listeners = parent.recv()
            address = listeners[opts["transport"]]
            tls = ssl.create_default_context(cafile=str(directory / "cert.pem")) if opts["transport"] == "https" else None
            body = json.dumps({
                "model": "test-model", "messages": [{"role": "user", "content": "word " * opts["words"]}],
                "max_tokens": 32, "stream": True,
            }).encode()
            warmups = [request_once(address, tls, body, opts["completion_boundary"]) for _ in range(5)]
            if any("ttft_ns" not in row or "done_ns" not in row for row in warmups):
                raise RuntimeError(f"warmup failed: {warmups}")
            before_tokenize = engine.tokenize_calls
            parent.send("start")
            if not parent.poll(15) or parent.recv() != "ready":
                raise RuntimeError("Gateway child did not enable profiling")
            workers = opts["concurrency"]
            barrier = Barrier(workers)

            def worker(index):
                barrier.wait(10)
                rows = []
                for sequence in range(index, opts["requests"], workers):
                    row = request_once(address, tls, body, opts["completion_boundary"])
                    row.update(worker=index, sequence=sequence)
                    rows.append(row)
                return rows

            started = monotonic_ns()
            with ThreadPoolExecutor(max_workers=workers) as pool:
                rows = [row for results in pool.map(worker, range(workers)) for row in results]
            wall = monotonic_ns() - started
            parent.send("stop")
            process.join(45)
            if process.exitcode != 0:
                raise RuntimeError("Gateway profiling child failed")
            (output / "requests.json").write_text(json.dumps({
                "conditions": {key: value for key, value in opts.items() if key != "output"},
                "rows": rows, "wall_ns": wall, "upstream_tokenize_requests": engine.tokenize_calls - before_tokenize,
            }))
        finally:
            if process.is_alive():
                process.terminate()
                process.join(5)
            parent.close()
            engine.stop()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--transport", choices=("http", "https"), default="https")
    parser.add_argument("--profiler", choices=("stages", "viztracer", "yappi-wall", "yappi-cpu"), default="stages")
    parser.add_argument("--context-check", action=argparse.BooleanOptionalAction, default=True)
    parser.add_argument("--concurrency", type=int, choices=(1, 4, 8, 16), default=8)
    parser.add_argument("--words", type=int, choices=(32, 256), default=32)
    parser.add_argument("--requests", type=int, default=120)
    parser.add_argument("--slot-probe-revision", choices=sample_gateway.SUPPORTED_SOURCES)
    parser.add_argument("--completion-boundary", choices=("done", "eof"), default="eof")
    args = parser.parse_args()
    if args.slot_probe_revision and not 1 <= args.requests <= 4096:
        parser.error("the slot probe supports at most 4096 requests per trial")
    if args.requests < args.concurrency:
        parser.error("requests must be at least the configured concurrency")
    run(vars(args))


if __name__ == "__main__":
    main()
