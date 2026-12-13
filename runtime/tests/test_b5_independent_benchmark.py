"""B5 preflights reject missing instrumentation before issuing requests."""

import importlib.util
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
            data = b'data: {"choices":[{"delta":{"content":"hello"}}]}\n\ndata: [DONE]\n\n'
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
            self.reply(b'data: {"choices":[{"delta":{"content":"ok"}}],"usage":{"completion_tokens":1}}\n\n'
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
