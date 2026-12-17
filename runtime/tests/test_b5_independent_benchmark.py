"""B5 preflights reject missing instrumentation before issuing requests."""

import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace

import pytest


@pytest.fixture
def benchmark():
    path = Path(__file__).resolve().parents[1] / "labtools" / "b5_independent" / "benchmark.py"
    spec = importlib.util.spec_from_file_location("b5_benchmark", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_ssh_config_checked_before_other_environment_or_output(benchmark, tmp_path, monkeypatch):
    monkeypatch.delenv("BYUL_SSH_CONFIG", raising=False)
    monkeypatch.delenv("SCENE_CONTEXT", raising=False)
    with pytest.raises(SystemExit, match="BYUL_SSH_CONFIG"):
        benchmark.configure([str(tmp_path), "byul_plugin_on", "gateway",
                             "--profile", "extended", "--expected-max-num-seqs", "16"])
    assert not list(tmp_path.iterdir())


def test_parse_vllm_prometheus_sample_names(benchmark):
    actual = benchmark.parse_engine_metrics(
        '# TYPE vllm:prefix_cache_hits_total counter\n'
        'vllm:num_requests_running{engine="0"} 2\n'
        'vllm:num_requests_running{engine="1"} 3\n'
        'vllm:num_requests_waiting{engine="0"} 0\n'
        'vllm:kv_cache_usage_perc{engine="0"} 0.4\n'
        'vllm:kv_cache_usage_perc{engine="1"} 0.6\n'
        'vllm:prefix_cache_queries_total{model_name="model with spaces"} 33 100123\n'
        'vllm:prefix_cache_hits_total{model_name="model with spaces"} 10\n'
        'vllm:gpu_cache_usage_perc 0.9\n'
    )
    assert actual == {
        "vllm:num_requests_running": 5,
        "vllm:num_requests_waiting": 0,
        "vllm:kv_cache_usage_perc": 0.6,
        "vllm:prefix_cache_queries_total": 33,
        "vllm:prefix_cache_hits_total": 10,
        "prefix_cache_counter_series": [
            {"labels": {"model_name": "model with spaces"}, "hits": 10, "queries": 33},
        ],
    }
    benchmark.instrumentation_preflight(actual, benchmark.parse_gpu_metrics("0, 4232, 23034\n"))


@pytest.mark.parametrize("missing", ["gpu", "cache"])
def test_failed_instrumentation_stops_before_even_warmup(benchmark, tmp_path, monkeypatch, missing):
    monkeypatch.setattr(benchmark, "args", SimpleNamespace(profile="extended"), raising=False)
    monkeypatch.setattr(benchmark, "OUT", tmp_path, raising=False)
    monkeypatch.setattr(benchmark, "engine_state", lambda: {})
    metrics = benchmark.parse_engine_metrics("\n".join(f"{name} 0" for name in benchmark.ENGINE_METRICS))
    gpu = benchmark.parse_gpu_metrics("0, 1, 2")
    if missing == "gpu":
        gpu = {"gpu_error_type": "CalledProcessError"}
    else:
        metrics.pop("vllm:prefix_cache_hits_total")
    monkeypatch.setattr(benchmark, "engine_metrics", lambda: metrics)
    monkeypatch.setattr(benchmark, "resource_metrics", lambda: gpu)
    monkeypatch.setattr(benchmark, "requests_for_worker", lambda *args: pytest.fail("warmup started"))
    with pytest.raises(RuntimeError, match="GPU metrics|prefix_cache_hits_total"):
        benchmark.measure("short", 16, 1)
    assert (tmp_path / "short-c16-r1-metrics-preflight-failure.json").is_file()


def test_reuse_is_required_during_warmup(benchmark, monkeypatch):
    monkeypatch.setattr(benchmark, "args", SimpleNamespace(profile="legacy", connection="reuse"), raising=False)
    monkeypatch.setattr(benchmark, "engine_state", lambda: {})
    monkeypatch.setattr(benchmark, "engine_metrics", lambda: {})
    monkeypatch.setattr(benchmark, "requests_for_worker", lambda *args: [{"connection_reused": False}] * 5)
    with pytest.raises(RuntimeError, match="reuse was not observed"):
        benchmark.measure("short", 16, 1)


@pytest.mark.parametrize("close", [False, True])
def test_actual_http_connection_reuse(benchmark, monkeypatch, close):
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from threading import Thread

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_POST(self):
            self.rfile.read(int(self.headers["Content-Length"]))
            data = b'data: {"choices":[{"delta":{"content":"hello"},"finish_reason":"stop"}]}\n\ndata: [DONE]\n\n'
            self.send_response(200)
            self.send_header("Content-Length", str(len(data)))
            if close:
                self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(data)

    try:
        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    except PermissionError:
        pytest.skip("loopback listener unavailable")
    with server:
        worker = Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            monkeypatch.setattr(benchmark, "args", SimpleNamespace(connection="reuse"), raising=False)
            monkeypatch.setattr(benchmark, "SCHEME", "http", raising=False)
            monkeypatch.setattr(benchmark, "PORT", server.server_port, raising=False)
            monkeypatch.setattr(benchmark, "TOKEN", None, raising=False)
            monkeypatch.setenv("SCENE_MODEL", "test-model")
            rows = benchmark.requests_for_worker(range(3), "short")
            assert all(row["success"] for row in rows)
            assert [row["connection_reused"] for row in rows] == [False, not close, not close]
            assert [row["connect_setup_s"] is not None for row in rows] == [True, close, close]
            assert all(row["tls_session_resumed"] is None for row in rows)
        finally:
            server.shutdown()
            worker.join()


def test_prefix_cache_exporter_must_record_warmup_queries(benchmark, monkeypatch):
    initial = benchmark.parse_engine_metrics("\n".join(f"{name} 0" for name in benchmark.ENGINE_METRICS))
    resources = benchmark.parse_gpu_metrics("0, 0, 1")
    monkeypatch.setattr(benchmark, "engine_metrics", lambda: initial)
    with pytest.raises(RuntimeError, match="warmup query window"):
        benchmark.cache_after_warmup(initial, resources, timeout_s=0)

    current = initial | {
        benchmark.CACHE_QUERIES: 20,
        benchmark.CACHE_SERIES: [{"labels": {}, "hits": 0, "queries": 20}],
    }
    monkeypatch.setattr(benchmark, "engine_metrics", lambda: current)
    assert benchmark.cache_after_warmup(initial, resources, timeout_s=0) == current
    assert benchmark.cache_counter_deltas(initial, current) == {
        benchmark.CACHE_HITS: 0, benchmark.CACHE_QUERIES: 20,
    }
    assert benchmark.cache_counter_deltas(current, initial) is None


def test_counter_reset_cannot_be_hidden_by_other_series(benchmark):
    def parse(one, two):
        raw = "\n".join(
            f'{name}{{model_name="test",engine="{engine}"}} {count}'
            for engine, count in enumerate((one, two))
            for name in (benchmark.CACHE_HITS, benchmark.CACHE_QUERIES)
        )
        return benchmark.parse_engine_metrics(raw)

    assert benchmark.cache_counter_deltas(parse(10, 10), parse(9, 100)) is None
    assert benchmark.cache_counter_deltas(parse(10, 10), parse(12, 12)) == {
        benchmark.CACHE_HITS: 4, benchmark.CACHE_QUERIES: 4,
    }


@pytest.mark.parametrize("metric", [
    'vllm:prefix_cache_hits_total{engine="0"} NaN',
    'vllm:prefix_cache_hits_total{engine="0",engine="1"} 2',
    'vllm:kv_cache_usage_perc 1.5',
])
def test_invalid_exposition_rejected(benchmark, metric):
    with pytest.raises(ValueError):
        benchmark.parse_engine_metrics(metric)


def test_extended_measure_reports_live_cache_and_gpu(benchmark, tmp_path, monkeypatch):
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from threading import Lock, Thread
    from urllib.request import urlopen

    lock = Lock()
    seen = 0

    class Handler(BaseHTTPRequestHandler):
        def reply(self, body):
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            with lock:
                count = seen
            values = {name: 0 for name in benchmark.ENGINE_METRICS}
            values[benchmark.CACHE_QUERIES] = count * 10
            values[benchmark.CACHE_HITS] = count * 3
            self.reply("\n".join(f'{name}{{model_name="fixture",engine="0"}} {value}'
                                 for name, value in values.items()).encode())

        def do_POST(self):
            nonlocal seen
            self.rfile.read(int(self.headers["Content-Length"]))
            with lock:
                seen += 1
            self.reply(b'data: {"choices":[{"delta":{"content":"ok"},"finish_reason":"stop"}],"usage":{"completion_tokens":1}}\n\n'
                       b'data: [DONE]\n\n')

    try:
        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    except PermissionError:
        pytest.skip("loopback listener unavailable")
    with server:
        worker = Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            fixture = SimpleNamespace(profile="extended", connection="fresh")
            for key, value in {"args": fixture, "OUT": tmp_path, "SCHEME": "http", "PORT": server.server_port,
                               "REMOTE_PORT": 8000, "TOKEN": None, "PHASE": "byul_plugin_on",
                               "ROUTE": "engine_direct"}.items():
                monkeypatch.setattr(benchmark, key, value, raising=False)
            monkeypatch.setenv("SCENE_MODEL", "fixture")
            monkeypatch.setattr(benchmark, "engine_state", lambda: {"engine_model_name": "fixture", "max_num_seqs": 16})
            monkeypatch.setattr(benchmark, "resource_metrics", lambda: benchmark.parse_gpu_metrics("12, 1024, 4096"))
            monkeypatch.setattr(benchmark, "urlopen", lambda _url, **kw: urlopen(
                f"http://127.0.0.1:{server.server_port}/metrics", **kw))
            result = benchmark.measure("short", 4, 1)
            assert result["success_count"] == 50 and seen == 55
            assert result["cache_counter_deltas"] == {benchmark.CACHE_HITS: 150, benchmark.CACHE_QUERIES: 500}
            assert all(result["resource_available"][name] for name in ("engine", "gpu", "cache"))
            assert (tmp_path / "short-c4-r1.csv").is_file()
        finally:
            server.shutdown()
            worker.join()


def test_independent_output_does_not_write_original_b5_path(benchmark, tmp_path, monkeypatch):
    ssh_config = tmp_path / "ssh_config"
    ssh_config.write_text("Host gpu\n")
    original = tmp_path / "B5-Extended" / "byul_plugin_on" / "engine_direct"
    original.mkdir(parents=True)
    keep = original / "summary.json"
    keep.write_text("saved data")
    monkeypatch.setenv("BYUL_SSH_CONFIG", str(ssh_config))
    monkeypatch.setenv("SCENE_CONTEXT", "local-fixture")
    monkeypatch.setenv("SCENE_KUBECONFIG", str(tmp_path / "kubeconfig"))
    monkeypatch.setenv("SCENE_NAMESPACE", "local-fixture")
    for key in ("B5_TRANSPORT", "B5_TARGET_PORT", "B5_CONNECTION"):
        monkeypatch.delenv(key, raising=False)
    benchmark.configure([str(tmp_path), "byul_plugin_on", "engine_direct",
                         "--profile", "extended", "--expected-max-num-seqs", "16"])
    assert benchmark.OUT == tmp_path / "B5-Independent-Extended" / "byul_plugin_on" / "engine_direct"
    assert benchmark.OUT.is_dir() and keep.read_text() == "saved data"


def test_preflight_only_writes_no_benchmark_results(benchmark, tmp_path, monkeypatch):
    for key, value in {"INPUTS": ("short", "long"), "CONCURRENCIES": (1, 4, 8, 16),
                       "REPEATS": (1, 2, 3), "OUT": tmp_path}.items():
        monkeypatch.setattr(benchmark, key, value, raising=False)
    seen = []

    def preflight(name, concurrency, repeat):
        seen.append((name, concurrency, repeat))
        return {}, {}, {}, [{"success": True}] * 5

    monkeypatch.setattr(benchmark, "preflight_cell", preflight)
    monkeypatch.setattr(benchmark, "measure", lambda *a: pytest.fail("measured load started"))
    checks = benchmark.preflight_only()
    assert seen == [("short", 1, 1), ("long", 1, 1)]
    assert [check["warmup_count"] for check in checks] == [5, 5]
    assert [check["measured_requests"] for check in checks] == [0, 0]
    assert {path.name for path in tmp_path.iterdir()} == {"preflight-result.json"}


@pytest.mark.parametrize("diagnostic", [False, True])
def test_done_and_http_eof_dispatch_are_distinct(benchmark, monkeypatch, diagnostic):
    from concurrent.futures import ThreadPoolExecutor
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from threading import Event, Thread

    marker = Event()
    allow_close = Event()

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            self.rfile.read(int(self.headers["Content-Length"]))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'data: {"choices":[{"delta":{"content":"ok"},"finish_reason":"stop"}]}\n\ndata: [DONE]\n\n')
            self.wfile.flush()
            marker.set()
            allow_close.wait(5)

    try:
        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    except PermissionError:
        pytest.skip("loopback listener unavailable")
    with server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            for key, value in {"args": SimpleNamespace(connection="fresh", diagnostic_eof=diagnostic),
                               "SCHEME": "http", "PORT": server.server_port, "TOKEN": None}.items():
                monkeypatch.setattr(benchmark, key, value, raising=False)
            monkeypatch.setenv("SCENE_MODEL", "fixture")
            with ThreadPoolExecutor(max_workers=1) as pool:
                future = pool.submit(benchmark.requests_for_worker, (0,), "short")
                try:
                    assert marker.wait(2)
                    if diagnostic:
                        assert not future.done()
                    else:
                        assert future.result(timeout=2)[0]["http_eof_at"] is None
                finally:
                    allow_close.set()
                row = future.result(timeout=2)[0]
            assert row["success"] and row["done_at"]
            assert row["tcp_connect_s"] <= row["connect_setup_s"]
            assert row["request_written_s"] <= row["response_headers_s"] <= row["ttft_s"] <= row["done_s"]
            assert (row["eof_wait_s"] is not None) == diagnostic
        finally:
            server.shutdown()
            thread.join()


def test_eof_and_preflight_cannot_use_the_main_result_folder(benchmark, tmp_path, monkeypatch):
    for key in ("B5_TRANSPORT", "B5_TARGET_PORT", "B5_CONNECTION"):
        monkeypatch.delenv(key, raising=False)
    base_flags = [str(tmp_path), "byul_plugin_on", "gateway",
                  "--profile", "extended", "--expected-max-num-seqs", "16", "--transport", "http"]
    ssh = tmp_path / "ssh.conf"
    ssh.write_text("Host gpu\n")
    token = tmp_path / "token"
    token.write_text("synthetic-placeholder")
    for key, val in {"BYUL_SSH_CONFIG": str(ssh), "SCENE_CONTEXT": "fixture",
                     "SCENE_NAMESPACE": "fixture", "SCENE_KUBECONFIG": "fixture",
                     "SCENE_TOKEN_A_FILE": str(token)}.items():
        monkeypatch.setenv(key, val)
    exporter = tmp_path / "exporter"
    exporter.write_text("fixture-token")
    exporter.chmod(0o600)
    base_flags += ["--gateway-evidence-token-file", str(exporter)]
    benchmark.configure(base_flags)
    original = benchmark.OUT
    benchmark.configure(base_flags + ["--diagnostic-eof"])
    assert benchmark.OUT == original / "diagnostic-eof"
    benchmark.configure(base_flags + ["--preflight-only"])
    assert benchmark.OUT == original / "preflight-only"


def test_existing_listener_cannot_satisfy_forward_preflight(benchmark, tmp_path, monkeypatch):
    log = tmp_path / "forward.log"
    log.write_text("")
    listener = SimpleNamespace(poll=lambda: 1)
    monkeypatch.setattr(benchmark.socket, "create_connection", lambda *a, **kw: pytest.fail("unowned port probed"))
    with pytest.raises(RuntimeError, match="port-forward exited"):
        benchmark.wait_forward(listener, 18000, 8000, log)


def test_forward_is_cleaned_up_when_readiness_fails(benchmark, tmp_path, monkeypatch):
    from contextlib import ExitStack

    stopped = []
    process = object()
    monkeypatch.setattr(benchmark, "BASE", ["kubectl", "--context", "fixture"], raising=False)
    monkeypatch.setattr(benchmark.subprocess, "Popen", lambda *a, **kw: process)
    monkeypatch.setattr(benchmark, "stop_forward", stopped.append)

    def fail(*args):
        raise RuntimeError("fixture readiness failure")

    monkeypatch.setattr(benchmark, "wait_forward", fail)
    with pytest.raises(RuntimeError, match="readiness failure"), ExitStack() as stack:
        benchmark.start_forward(stack, "serving-engine", 18000, 8000, tmp_path / "forward.log")
    assert stopped == [process]


def test_measurement_target_requires_live_forward_and_same_ready_generation(benchmark, monkeypatch):
    target = {"name": "engine-1", "uid": "one", "container_id": "containerd://first"}
    current = dict(target)
    process = SimpleNamespace(poll=lambda: None)
    monkeypatch.setattr(benchmark, "ready_target", lambda *args: dict(current))
    forwards = [(process, "serving-engine", "engine", target)]
    assert benchmark.validate_forwards(forwards) == {"serving-engine": target}
    current["uid"] = "replacement"
    with pytest.raises(RuntimeError, match="target changed"):
        benchmark.validate_forwards(forwards)
    process.poll = lambda: 1
    with pytest.raises(RuntimeError, match="port-forward exited"):
        benchmark.validate_forwards(forwards)


def test_extended_gateway_pass_requires_completion_usage_and_every_resource(benchmark):
    base = dict(failure_count=0, transport={"matched": True}, completion_tokens_per_s=50,
                resource_available={"gpu": True, "cache": True, "engine": True, "gateway": True})
    assert benchmark.measurement_issues(base, "extended", "gateway") == []
    incomplete = {**base, "completion_tokens_per_s": None,
                  "resource_available": {**base["resource_available"], "gateway": False}}
    assert set(benchmark.measurement_issues(incomplete, "extended", "gateway")) == {
        "COMPLETION_USAGE_MISSING", "GATEWAY_RESOURCES_MISSING",
    }


def test_gateway_cpu_pairs_fit_the_observed_window_and_counter_epoch(benchmark):
    def sample(start, end, value, generation="boot:7"):
        return {
            "gateway_started_monotonic_s": start,
            "gateway_finished_monotonic_s": end,
            "gateway_cpu_usage_usec": value,
            "gateway_generation": generation,
        }
    outside = sample(0, 2, 5)
    first = sample(2, 3, 200000)
    last = sample(3, 4, 700000)
    late = sample(4, 6, 800000)
    assert benchmark.gateway_cpu([outside, first, last, late], 1.5, 4.5) == ([200000, 700000], 0.5, [2.5, 3.5])
    assert benchmark.gateway_cpu([first, sample(3, 4, 1), sample(4, 4.5, 900000)], 1.5, 4.5) is None
    assert benchmark.gateway_cpu([first, {**last, "gateway_generation": "boot:8"}], 1.5, 4.5) is None


@pytest.mark.parametrize("stop_in_preflight", [False, True])
def test_interrupted_rerun_replaces_only_selected_summary_cells(
    benchmark, tmp_path, monkeypatch, stop_in_preflight,
):
    def configure(_):
        benchmark.OUT = tmp_path
        benchmark.args = SimpleNamespace(profile="extended", preflight_only=False)
        benchmark.PORT = 18000
        benchmark.REPEATS = (1,)
        benchmark.INPUTS = ("short", "long")
        benchmark.CONCURRENCIES = (16,)

    def engine_state():
        if stop_in_preflight:
            raise RuntimeError("target unavailable")
        return {}

    def measure(input_name, concurrency, repeat, *, validate, run_id):
        assert input_name == "short"
        result = {
            "input": input_name, "concurrency": concurrency, "repeat": repeat, "run_id": run_id,
            "measurement_state": "incomplete", "measurement_issues": ["TARGET_BINDING_LOST"],
        }
        benchmark.write_result(tmp_path / "short-c16-r1.json", result)
        return result

    summary_path = tmp_path / "summary.json"
    summary_path.write_text(json.dumps([
        {"input": "short", "concurrency": 16, "repeat": 1, "measurement_state": "complete"},
        {"input": "long", "concurrency": 16, "repeat": 1, "measurement_state": "complete"},
        {"input": "long", "concurrency": 16, "repeat": 2, "measurement_state": "complete"},
    ]))
    monkeypatch.setattr(benchmark, "configure", configure)
    monkeypatch.setattr(benchmark, "engine_state", engine_state)
    monkeypatch.setattr(benchmark, "ready_target", lambda *_: {"name": "fixture"})
    monkeypatch.setattr(benchmark, "start_forward", lambda *_: object())
    monkeypatch.setattr(benchmark, "validate_forwards", lambda _: {})
    monkeypatch.setattr(benchmark, "measure", measure)
    if stop_in_preflight:
        with pytest.raises(RuntimeError, match="target unavailable"):
            benchmark.main([])
    else:
        assert benchmark.main([]) == 1

    first, pending, archived = json.loads(summary_path.read_text())
    assert first["measurement_state"] == pending["measurement_state"] == "incomplete"
    assert first["run_id"] == pending["run_id"]
    assert pending["measurement_issues"] == ["MEASUREMENT_NOT_COMPLETED"]
    assert archived["repeat"] == 2 and archived["measurement_state"] == "complete"
    if stop_in_preflight:
        assert first["measurement_issues"] == ["MEASUREMENT_NOT_COMPLETED"]
    else:
        assert first == json.loads((tmp_path / "short-c16-r1.json").read_text())
        assert first["measurement_issues"] == ["TARGET_BINDING_LOST"]


def test_engine_sampling_requires_both_timestamps_in_measurement(benchmark):
    def sample(start, finish, running):
        return {
            "engine_started_monotonic_s": start,
            "engine_finished_monotonic_s": finish,
            "vllm:num_requests_running": running,
        }

    valid = sample(10.0, 10.25, 2)
    samples = [sample(9.5, 10.1, 64), sample(10.5, 11.01, 64), valid]
    assert benchmark.in_measurement(samples, "engine", 10.0, 11.0) == [valid]


@pytest.mark.parametrize("drift,expected", [
    (None, "matched"),
    ("other-uid", "target_mismatch"),
    ("no-completion", "completed_upstream_delivery_unverified"),
    ("missing-direct", "direct_pod_unverified"),
    ("expired-session", "completed_upstream_delivery_unverified"),
])
def test_gateway_route_proof_rejects_mismatched_or_unproven_deliveries(benchmark, monkeypatch, drift, expected):
    expected_pod = {"name": "engine", "uid": "pod-uid", "node": "node-a"}
    pod = {"source": "direct_pod", "pod_name": "engine", "pod_uid": "pod-uid", "node": "node-a", "namespace": "test"}
    doc = {
        "final_state": {"final_outcome": "completed", "http_status": 200,
                        "delivery": {"attempted": True, "response": "completed", "backend_pod": pod}},
        "window": {"gateway_search_complete": True}, "same_observation_session": True,
    }
    if drift == "other-uid":
        pod["pod_uid"] = drift
    elif drift == "no-completion":
        doc["final_state"]["final_outcome"] = None
    elif drift == "missing-direct":
        pod["source"] = "service"
    elif drift == "expired-session":
        doc["same_observation_session"] = False
    monkeypatch.setattr(benchmark, "gateway_request_evidence", lambda request_id, token: doc)
    rid = "a" * 32
    observed = benchmark.confirm_gateway_routes([{"request_id": rid, "success": True}], expected_pod, "test", "fixture")
    assert observed["requests"] == [{"request_id": rid, "state": expected}]
    assert observed["state"] == ("matched" if drift is None else "unconfirmed")


def test_unverified_gateway_warmup_stops_before_measured_requests(benchmark, tmp_path, monkeypatch):
    monkeypatch.setattr(benchmark, "ROUTE", "gateway", raising=False)
    monkeypatch.setattr(benchmark, "OUT", tmp_path, raising=False)
    monkeypatch.setattr(benchmark, "args", SimpleNamespace(gateway_evidence_token="fixture"), raising=False)
    monkeypatch.setenv("SCENE_NAMESPACE", "test")
    monkeypatch.setattr(benchmark, "preflight_cell", lambda *_: ({}, {}, {}, [{"success": True}]))
    monkeypatch.setattr(benchmark, "confirm_gateway_routes", lambda *_: {"state": "unconfirmed"})
    monkeypatch.setattr(benchmark, "requests_for_worker", lambda *_: pytest.fail("measured load started"))
    with pytest.raises(RuntimeError, match="warmup route is unverified"):
        benchmark.measure("short", 16, 1, validate=lambda: {"serving-engine": {"uid": "expected"}})
    raw = tmp_path / "short-c16-r1-route-warmup-failure.json"
    assert json.loads(raw.read_text()) == {"state": "unconfirmed"}
    assert not (tmp_path / "short-c16-r1.json").exists()


def test_preflight_evidence_rejection_is_recorded_without_measured_load(benchmark, tmp_path, monkeypatch):
    monkeypatch.setattr(benchmark, "OUT", tmp_path, raising=False)
    monkeypatch.setattr(benchmark, "INPUTS", ("short", "long"), raising=False)
    monkeypatch.setattr(benchmark, "CONCURRENCIES", (16,), raising=False)
    monkeypatch.setattr(benchmark, "REPEATS", (1,), raising=False)
    monkeypatch.setenv("SCENE_NAMESPACE", "fixture")
    monkeypatch.setattr(benchmark, "preflight_cell", lambda *args: ({}, {}, {}, [{"success": True}]))
    monkeypatch.setattr(benchmark, "confirm_gateway_routes", lambda *args: {"state": "unconfirmed"})
    monkeypatch.setattr(benchmark, "measure", lambda *args: pytest.fail("measured load started"))
    checks = benchmark.preflight_only(validate=lambda: {"serving-engine": {"uid": "target"}}, evidence_token="fixture")
    assert len(checks) == 1
    saved = json.loads((tmp_path / "preflight-result.json").read_text())
    assert saved["checks"][0]["gateway_route_evidence"]["state"] == "unconfirmed"
    assert saved["measured_requests"] == 0


@pytest.mark.parametrize("reasons,done,expected", [
    (["stop"], True, None), (["length"], True, None),
    (["abort"], True, "ENGINE_ABORTED"),
    (["abort", "stop"], True, "ENGINE_ABORTED"),
    (["error"], True, "STREAM_INVALID_FINISH"),
    ([None], True, "STREAM_FINISH_MISSING"),
    (["stop"], False, "STREAM_INCOMPLETE"),
])
def test_stream_success_requires_normal_finish_and_done(benchmark, monkeypatch, reasons, done, expected):
    from io import BytesIO
    from unittest.mock import MagicMock, patch
    from labtools import perf_compare

    choices = [{"delta": {"content": "응답"}, "finish_reason": reason} for reason in reasons]
    body = b"data: " + json.dumps({"choices": choices}).encode() + b"\n\n"
    if done:
        body += b"data: [DONE]\n\n"
    conn = MagicMock()
    response = conn.getresponse.return_value
    response.status = 200
    response.will_close = False
    response.readline = BytesIO(body).readline
    response.__enter__.return_value = response
    response.__iter__.return_value = iter(body.splitlines())
    monkeypatch.setattr(benchmark, "args", SimpleNamespace(connection="fresh"), raising=False)
    monkeypatch.setattr(benchmark, "TOKEN", None, raising=False)
    monkeypatch.setenv("SCENE_MODEL", "test-model")
    measured = benchmark.one(0, "short", conn)
    with patch.object(perf_compare.http.client, "HTTPConnection", return_value=conn):
        compared = perf_compare._request_once("http://localhost:8000", {}, stream=True, timeout_s=1)
    assert measured["success"] is compared["success"] is (expected is None)
    assert measured["error_type"] == compared["error_code"] == expected
