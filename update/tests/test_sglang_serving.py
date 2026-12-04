"""Run SGLang's normal consumers through the shipped bounded probe protocol.

The HTTP server and Kubernetes API are EXAMPLE fixtures, not engine measurements.
"""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import threading

import pytest

from guard.adapters.engine_provider import get_provider
from guard.adapters.engine_profiles import supports
from guard.executors.registry import build_executor
from guard.models import DataOrigin, ExecStatus, canonical_json, sha256_hex
from guard.runtime.kubernetes_http import (KubernetesHTTP, KubernetesBindingError, NORMAL_COMPLETION_PROFILE,
                                         NORMAL_TOKEN_COMPLETION_PROFILE)
from tests.test_kubernetes_sampling import World, normal_sampling_inputs
from tests.test_kubernetes_normal_request_latency import VALUES as LATENCY_VALUES
from tests.test_kubernetes_normal_serving_readiness import VALUES as READY_VALUES
from tools.sglang_campaign import ROOT
from guard.models import load_pack

PACK = load_pack(ROOT / "packs/PACK-BASELINE")


def bound_inputs(tmp_path, version):
    env, target, _, path = normal_sampling_inputs(tmp_path, "0.31.0")
    env.engine.name, env.engine.version = "sglang", version
    env = env.seal()
    target.update(engine_kind="sglang", observed_version=version, environment_ref=env.ref().model_dump(mode="json"))
    target["engine"]["command"] = ["python3", "-m", "sglang.launch_server"]
    path.write_bytes(canonical_json(target))
    return env, target, path


@pytest.mark.parametrize("version", ["0.5.22", "0.5.23"])
def test_normal_transport_never_admits_native_input_or_mutation_fixtures(tmp_path, version):
    env, target, _ = bound_inputs(tmp_path, version)
    assert not supports("sglang", version, "native_input")
    transport = KubernetesHTTP(target, env, duration=5, profile=NORMAL_COMPLETION_PROFILE, runner=lambda *a, **k: None)
    body = {"model": transport.api_model, "prompt": "ping", "max_tokens": 1}
    control = {"path": "/v1/completions", "control": body, "prompt_tokens": None, "fields": {}}
    for change in ({"fields": {"code_revision": "other"}}, {"prompt_tokens": {"max_length": 8, "max_value": 5}},
                   {"path": "/v1/chat/completions"}, {"control": {**body, "max_tokens": True}},
                   {"control": {**body, "max_tokens": 8}}, {"control": {**body, "stream": True}}):
        with pytest.raises(KubernetesBindingError):
            transport.declare_input_contract({**control, **change})
    transport.declare_input_contract(control)
    request = {"id": "func|POST_/v1/completions", "method": "POST", "headers": {}, "body": body}
    transport._input_validation_request(request)
    for changed in ({**request, "headers": {"Authorization": "secret"}},
                    {**request, "body": {**body, "trust_remote_code": True}},
                    {**request, "body": {**body, "prompt": "arbitrary"}}):
        with pytest.raises(KubernetesBindingError):
            transport._input_validation_request(changed)
    with pytest.raises(KubernetesBindingError):
        transport.declare_input_contract(control)


@pytest.mark.parametrize("version", ["0.5.22", "0.5.23"])
def test_token_transport_admits_only_a_sealed_bounded_token_control(tmp_path, version):
    env, target, _ = bound_inputs(tmp_path, version)
    transport = KubernetesHTTP(target, env, duration=5, profile=NORMAL_TOKEN_COMPLETION_PROFILE,
                               runner=lambda *a, **k: None)
    body = {"model": transport.api_model, "prompt": [23, 41], "max_tokens": 1}
    control = {"path": "/v1/completions", "control": body, "prompt_tokens": None, "fields": {}}
    for prompt in ([], [True], [-1], [2**31], list(range(65)), "ping"):
        with pytest.raises(KubernetesBindingError):
            transport.declare_input_contract({**control, "control": {**body, "prompt": prompt}})
    for change in ({"fields": {"input_ids": [2]}}, {"path": "/v1/chat/completions"},
                   {"prompt_tokens": {"max_length": 64}}, {"control": {**body, "store": True}}):
        with pytest.raises(KubernetesBindingError):
            transport.declare_input_contract({**control, **change})
    transport.declare_input_contract(control)
    request = {"id": "func|POST_/v1/completions", "method": "POST", "headers": {}, "body": body}
    transport._input_validation_request(request)
    with pytest.raises(KubernetesBindingError):
        transport._input_validation_request({**request, "body": {**body, "prompt": [42]}})


@pytest.mark.parametrize("version,fault", [("0.5.22", None), ("0.5.23", None),
                                          ("0.5.23", "token-type"), ("0.5.22", "window")])
def test_sglang_tokenizer_window_and_control_reach_the_shipped_collector(tmp_path, version, fault):
    from tests.test_kubernetes_input_validation import NORMAL_INPUT_POLICY
    from guard.executors.stream_probe import collect
    seen = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            seen.append((self.path, self.headers.get("Authorization"), body))
            value = ({"tokens": [True, 41] if fault == "token-type" else [23, 41], "count": 2,
                      "max_model_len": 64 if fault == "window" else 131072}
                     if self.path == "/tokenize" else
                     {"model": "fixture-model", "choices": [{"text": "EXAMPLE-private-output", "finish_reason": "length"}],
                      "usage": {"prompt_tokens": 2, "completion_tokens": 1, "total_tokens": 3}})
            raw = canonical_json(value)
            self.send_response(200)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        env, target, path = bound_inputs(tmp_path, version)
        target["engine"]["trusted_url"] = f"http://127.0.0.1:{server.server_port}"
        target["comparison_config"] = {"launch": {"max_model_len": 128}}
        path.write_bytes(canonical_json(target))
        world = World(target)
        original = world.runner

        def runner(argv, **kwargs):
            if "exec" not in argv:
                return original(argv, **kwargs)
            packet = json.loads(kwargs["input_bytes"])
            world.after_exec = True
            world.execs.extend(packet["requests"])
            return {"returncode": 0, "stdout_bytes": canonical_json(collect(packet["requests"], packet["timeout"])),
                    "stderr_bytes": b"", "capture": {"complete": True}}

        executor = build_executor("input_validation", "kubernetes", {"input_validation": {
            "target": str(path), "normal_token_input_only": True},
            "_kubernetes_target_sha256": sha256_hex(path.read_bytes())}, engine="sglang", version=version)
        executor._kubectl_runner = runner
        draft = executor.run(PACK.checks["REQ-09"], env, NORMAL_INPUT_POLICY, get_provider("sglang").adapter(), tmp_path / "work")
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
    assert len(seen) == (1 if fault else 2), draft.abort_reason
    assert all(row[1] is None for row in seen)
    if not fault:
        assert seen[1] == ("/v1/completions", None, {"model": "fixture-model", "prompt": [23, 41], "max_tokens": 1})
    assert draft.status == (ExecStatus.ABORTED if fault else ExecStatus.COMPLETED)
    assert draft.data_origin == DataOrigin.EXAMPLE
    assert draft.observations["input_matrix_complete"].value is False
    raw = draft.artifacts[0].path.read_text(encoding="utf-8")
    summary = json.loads(raw)
    assert summary["configured_context_window"] == 128
    assert summary["runtime_context_enforcement_verified"] is False
    assert summary["tokenizer_window_kind"] == "tokenizer_max_length"
    assert "EXAMPLE-private-output" not in raw and "[23,41]" not in raw


@pytest.mark.parametrize("version,cid,readiness_path", [
    (version, check, path) for version in ("0.5.22", "0.5.23")
    for check, path in (("LIF-03", "/ready"), ("REQ-10", "/ready"),
                        ("OBS-02", "/ready"), ("OBS-02", "/health"), ("OBS-02", "/unsupported"))
])
def test_normal_consumers_collect_owned_example_responses_without_claiming_native_scope(tmp_path, version, cid,
                                                                                      readiness_path):
    seen = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            seen.append((self.path, self.headers.get("Authorization"), body))
            raw = canonical_json({"model": "fixture-model", "choices": [{"text": "EXAMPLE-private-output",
                "finish_reason": "length"}], "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2}})
            self.send_response(200)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        env, target, path = bound_inputs(tmp_path, version)
        target["engine"]["trusted_url"] = f"http://127.0.0.1:{server.server_port}"
        path.write_bytes(canonical_json(target))
        world = World(target)
        original_runner = world.runner

        def runner(argv, **kwargs):
            if "exec" not in argv:
                return original_runner(argv, **kwargs)
            # Exercise the shipped collector in-process on Windows. The image's
            # Linux python3 bootstrap is qualified by AWS, not this fixture.
            from guard.executors.stream_probe import collect
            packet = json.loads(kwargs["input_bytes"])
            world.execs.extend(packet["requests"])
            world.after_exec = True
            value = collect(packet["requests"], packet["timeout"])
            return {"returncode": 0, "stdout_bytes": canonical_json(value), "stderr_bytes": b"",
                    "capture": {"complete": True}}

        def ready(role, document, after):
            if role == "namespaces":
                for row in document["items"]:
                    row["kind"] = "Namespace"
                return
            document["kind"] = "Pod"
            if role == "engine":
                document["spec"]["containers"][0]["readinessProbe"] = {
                    "httpGet": {"path": readiness_path, "port": server.server_port}, "periodSeconds": 5}
                document["status"]["conditions"][0]["lastTransitionTime"] = "2026-10-26T00:00:11Z"

        world.mutate = ready
        name = PACK.checks[cid].executor
        option = {"LIF-03": "normal_request_latency_only", "REQ-10": "normal_sampling_only",
                  "OBS-02": "normal_serving_readiness_only"}[cid]
        executor = build_executor(name, "kubernetes", {name: {"target": str(path), option: True},
            "_kubernetes_target_sha256": sha256_hex(path.read_bytes())}, engine="sglang", version=version)
        if cid == "REQ-10":
            executor._kubectl_runner = runner
            values = {"allowed_sampling_options": ["temperature", "top_p", "max_tokens", "min_tokens"],
                      "rejection_codes": ["400", "422"]}
        else:
            executor.runner = runner
            values = LATENCY_VALUES if cid == "LIF-03" else READY_VALUES
        draft = executor.run(PACK.checks[cid], env, values, get_provider("sglang").adapter(), tmp_path / "work")
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
    if readiness_path == "/unsupported":
        assert seen == []
        assert draft.status == ExecStatus.ABORTED
        assert draft.abort_reason == "OBS02_NORMAL_BEFORE_READY_UNVERIFIED"
        return
    assert len(seen) == 1, (draft.abort_reason, len(world.execs), [a.path.read_text(encoding="utf-8") for a in draft.artifacts])
    assert seen[0][0] == "/v1/completions" and seen[0][1] is None
    assert draft.status == ExecStatus.COMPLETED
    assert draft.data_origin == DataOrigin.EXAMPLE
    assert all(not step.attempted for step in draft.challenges)
    for artifact in draft.artifacts:
        assert "EXAMPLE-private-output" not in artifact.path.read_text(encoding="utf-8")
    if cid == "REQ-10":
        assert draft.observations["runner_consumption_verified"].value is False
    else:
        assert draft.observations["activation_scope_complete"].value is False
    if cid == "OBS-02":
        summary = json.loads(draft.artifacts[0].path.read_bytes())
        assert summary["observed_scope"]["readiness_before"]["readiness_probe"]["path"] == readiness_path


@pytest.mark.parametrize('version,complete', [('0.5.22', True), ('0.5.23', True), ('0.5.23', False)])
def test_owned_request_binding_keeps_ordinary_chat_pairs_without_attribution_claims(tmp_path, version, complete):
    from guard.configuration import NORMAL_REQUEST_BINDING_OPTION
    from guard.core.reviewed_normal_dispatch import eligible

    env, target, path = bound_inputs(tmp_path, version)
    world = World(target)
    batches = []

    def runner(argv, **kwargs):
        if 'exec' not in argv:
            return world.runner(argv, **kwargs)
        requests = json.loads(kwargs['input_bytes'])['requests']
        batches.append(requests)
        rows = []
        for req in requests:
            assert req['url'].endswith('/v1/chat/completions') and req['headers'] == {}
            assert set(req['body']) == {'model', 'messages', 'max_tokens', 'stream'} and req['body']['max_tokens'] == 1
            mode = req['mode']
            value = {'id': 'chatcmpl-example-' + req['id'], 'model': 'fixture-model',
                     'object': 'chat.completion.chunk' if mode == 'sse' else 'chat.completion',
                     'choices': [{'index': 0, 'finish_reason': 'length'}]}
            rows.append({'id': req['id'], 'outcome': 200, 'capture_complete': True, 'eof': True,
                         'content_type': 'text/event-stream' if mode == 'sse' else 'application/json',
                         'terminal_seen': mode == 'sse' and complete, 'body': canonical_json(value).decode(),
                         'events': [{'seq': 0, 'data': canonical_json(value).decode()},
                                    {'seq': 1, 'data': '[DONE]'}] if mode == 'sse' else []})
        return {'returncode': 0, 'stdout_bytes': canonical_json(rows), 'stderr_bytes': b'',
                'capture': {'complete': True}}

    settings = {'target': str(path), NORMAL_REQUEST_BINDING_OPTION: True}
    check = PACK.checks['REQ-11']
    executor = build_executor('request_binding', 'kubernetes', {'request_binding': settings,
        '_kubernetes_target_sha256': sha256_hex(path.read_bytes())}, engine='sglang', version=version)
    executor._kubectl_runner = runner
    values = {'result_binding': 'originating_connection', 'client_request_id_trust': 'untrusted_correlation'}
    assert eligible(check, settings, executor, env=env)
    draft = executor.run(check, env, values, get_provider('sglang').adapter(), tmp_path / 'work')
    assert [len(batch) for batch in batches] == [2, 2]
    assert draft.status == (ExecStatus.COMPLETED if complete else ExecStatus.ABORTED)
    assert draft.data_origin is DataOrigin.EXAMPLE
    assert draft.observations['output_binding_verified'].collected is False
    assert draft.observations['input_projection_verified'].collected is False
    assert draft.observations['collection_complete'].value is False


@pytest.mark.parametrize("executor", ["stream_buffer", "sampling_validation", "observation_state"])
def test_provider_rejects_full_native_modes_before_any_network_io(executor):
    with pytest.raises(ValueError, match="SGLANG_NATIVE_"):
        build_executor(executor, "kubernetes", {executor: {"target": "must-not-read.json"}},
                       engine="sglang", version="0.5.23")


@pytest.mark.parametrize("version", ["0.5.22", "0.5.23"])
def test_normal_sglang_sse_keeps_memory_observation_separate_from_native_buffer_proof(tmp_path, version):
    from tests.test_lif04_normal_stream import configuration, World as StreamWorld, reply, PRIVATE_OUTPUT
    from tests.test_stream_probe import _server
    env, target, config, values = configuration(tmp_path)
    env.engine.name, env.engine.version = "sglang", version
    env = env.seal()
    target.update(engine_kind="sglang", observed_version=version, environment_ref=env.ref().model_dump(mode="json"))
    if target["model_mapping"].get("schema"):
        target["model_mapping"]["environment_ref"] = env.ref().model_dump(mode="json")
    values["buffer_environment_sha256"] = env.ref().sha256
    values["buffer_target_sha256"] = sha256_hex(canonical_json(target))
    Path(config["target"]).write_bytes(canonical_json(target))
    with _server(reply) as (endpoint, _):
        world = StreamWorld(target, endpoint, "normal")
        executor = build_executor("stream_buffer", "kubernetes", {"stream_buffer": config,
            "_kubernetes_target_sha256": values["buffer_target_sha256"]}, engine="sglang", version=version)
        executor.runner = world.runner
        draft = executor.run(PACK.checks["LIF-04"], env, values, get_provider("sglang").adapter(), tmp_path / "work")
    assert draft.status == ExecStatus.COMPLETED and draft.data_origin == DataOrigin.EXAMPLE
    assert draft.observations["activation_scope_complete"].value is False
    observed, = draft.observations["activation_steps"].value
    assert observed["same_memory_domain_verified"] is True
    assert observed["per_connection_peak_or_release_verified"] is False
    assert world.requests == ["lif04-normal-before", "lif04-normal", "lif04-normal-after"]
    assert PRIVATE_OUTPUT not in draft.artifacts[0].path.read_text(encoding="utf-8")
