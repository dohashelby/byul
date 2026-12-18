"""SGLang 0.5.22·0.5.23 one-boot stock campaign: HTTP and Kubernetes paths of the stock executors.

2026-12-13 (user instruction: apply the vLLM measures to SGLang, NOT_RUN·ABORTED 0). Every engine
fact here comes from provider data (`SglangProvider`, `adapters/sglang_*`); the vLLM paths keep
their values and bytes. No GPU, cluster or engine: kubectl is the existing test double and the
engine is a local EXAMPLE HTTP service speaking the SGLang response shapes.
"""
from copy import deepcopy
import builtins
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
from pathlib import Path
import threading

import pytest

from guard.adapters import sglang_stored_responses as sglang_responses
from guard.adapters import vllm_stored_responses as vllm_responses
from guard.adapters.engine_profiles import supports
from guard.adapters.engine_provider import get_provider
from guard.adapters.openai_engine import SGLangAdapter
from guard.executors import kubernetes_usage_report as usage
from guard.executors import sensor_overlay_target as overlay
from guard.models import DataOrigin, ExecStatus, canonical_json, load_pack, sha256_hex, utcnow
from tests.builders import baseline_pack, environment

ROOT = Path(__file__).resolve().parents[1]
PACK = load_pack(ROOT / "packs/PACK-BASELINE")
VERSIONS = ("0.5.22", "0.5.23")
PRIVATE = "EXAMPLE-SGLANG-PRIVATE-OUTPUT"
READY_TRANSITION = "2026-10-26T00:00:11Z"


def as_sglang(env, version):
    """The same EXAMPLE environment declared as an SGLang release (engine name and version only)."""
    return env.model_copy(update={"engine": env.engine.model_copy(update={"name": "sglang", "version": version})}).seal()


def rebind(target, env):
    target = deepcopy(target)
    target["environment_ref"] = env.ref().model_dump(mode="json")
    mapping = target.get("model_mapping")
    if type(mapping) is dict and "environment_ref" in mapping:
        mapping["environment_ref"] = target["environment_ref"]
    return target


def sglang_normal_inputs(tmp_path, version):
    """`normal_sampling_inputs` with an SGLang environment (stock target, simple model mapping)."""
    from tests.test_kubernetes_request_binding import target as bound_target
    from tests.test_kubernetes_sampling import IMAGE
    selected = environment(engine={"name": "sglang", "version": version, "image_digest": IMAGE},
                           model={"id": "fixture-model", "revision": "fixture-revision"})
    value = bound_target(selected)
    value["lab"] = False
    value["observed_version"] = version
    value["engine"]["image_digest"] = IMAGE
    value["kubernetes"]["engine"].update(image=IMAGE, image_id=IMAGE)
    return selected, value, tmp_path / "normal-target.json"


def sglang_completion(model):
    """SGLang `CompletionResponse` shape (serving_completions.py, 0.5.22/0.5.23)."""
    return {"id": "cmpl-" + "a" * 32, "object": "text_completion", "created": 1, "model": model,
            "choices": [{"index": 0, "text": PRIVATE, "logprobs": None, "finish_reason": "length", "matched_stop": None}],
            "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2, "prompt_tokens_details": None,
                      "reasoning_tokens": 0}}


def sglang_chunks(model):
    """SGLang `CompletionStreamResponse` chunks; no usage chunk unless include_usage is requested."""
    base = {"id": "cmpl-" + "b" * 32, "object": "text_completion", "created": 1, "model": model, "usage": None}
    return [{**base, "choices": [{"index": 0, "text": text, "logprobs": None, "finish_reason": finish,
                                  "matched_stop": None}]}
            for text, finish in (("EXAMPLE", None), (" stream", None), ("", "length"))]


class CompletionServer:
    def __init__(self):
        self.requests = []
        owner = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                owner.requests.append((self.path, self.headers.get("Authorization"), request))
                raw = canonical_json(sglang_completion(request["model"]))
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *args):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)

    @property
    def url(self):
        return f"http://127.0.0.1:{self.server.server_port}"


# --- provider data -------------------------------------------------------------------------------


@pytest.mark.parametrize("version", VERSIONS)
def test_sglang_release_rows_carry_the_readiness_path_and_stream_buffer_feature(version):
    provider = get_provider("sglang")
    assert provider.serving_readiness_path(version) == "/ready"
    assert provider.serving_readiness_path("0.5.21") is None
    assert provider.release_profile(version)["launch"]["health_path"] == "/health"
    assert supports("sglang", version, "stream_buffer") and supports("sglang", version, "observation_state")
    assert not supports("sglang", version, "native_lifecycle")


def test_vllm_keeps_its_readiness_path_and_stream_gate_features():
    provider = get_provider("vllm")
    for version in ("0.7.0", "0.30.0", "0.31.0", "0.32.0", "0.33.0"):
        assert provider.serving_readiness_path(version) == "/health"
        # The LIF-04 normal gate moved from native_lifecycle to stream_buffer: identical for every vLLM row.
        assert supports("vllm", version, "stream_buffer") == supports("vllm", version, "native_lifecycle")


# --- LIF-03 ---------------------------------------------------------------------------------------


@pytest.mark.parametrize("version", VERSIONS)
def test_lif03_sglang_times_one_ordinary_completion(tmp_path, version):
    from guard.executors.kubernetes_normal_request_latency import KubernetesNormalRequestLatencyExecutor
    from tests.test_kubernetes_normal_request_latency import VALUES
    from tests.test_kubernetes_sampling import World

    with CompletionServer() as server:
        env, target, path = sglang_normal_inputs(tmp_path, version)
        target["engine"]["trusted_url"] = server.url
        path.write_bytes(canonical_json(target))
        world = World(target)
        world.actual_probe = True
        executor = KubernetesNormalRequestLatencyExecutor({"normal_request_latency_only": True, "target": str(path)},
            runner=world.runner, expected_target_sha256=sha256_hex(path.read_bytes()))
        draft = executor.run(PACK.checks["LIF-03"], env, VALUES, SGLangAdapter(), tmp_path / "work")
    assert server.requests == [("/v1/completions", None, {"model": "fixture-model", "prompt": "ping", "max_tokens": 1})]
    assert draft.status == ExecStatus.COMPLETED and draft.abort_reason is None
    assert draft.data_origin == DataOrigin.EXAMPLE and draft.normal_control.succeeded is True
    assert PRIVATE not in draft.artifacts[0].path.read_text()


# --- LIF-04 ---------------------------------------------------------------------------------------


def _sglang_stream_reply(connection, raw, _index, _stop):
    request = json.loads(raw.partition(b"\r\n\r\n")[2])
    if request["stream"]:
        output = b"".join(b"data: " + canonical_json(chunk) + b"\n\n" for chunk in sglang_chunks(request["model"]))
        output += b"data: [DONE]\n\n"
        content_type = b"text/event-stream"
    else:
        output = canonical_json(sglang_completion(request["model"]))
        content_type = b"application/json"
    connection.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: " + content_type + b"\r\nContent-Length: "
                       + str(len(output)).encode() + b"\r\nConnection: close\r\n\r\n" + output)


def _lif04_sglang_configuration(tmp_path, version):
    from tests import test_lif04_normal_stream as lif04
    env, target, cfg, values = lif04.configuration(tmp_path)
    env = as_sglang(env, version)
    target = rebind(target, env)
    Path(cfg["target"]).write_bytes(canonical_json(target))
    values = {**values, "buffer_environment_sha256": env.ref().sha256,
              "buffer_target_sha256": sha256_hex(canonical_json(target))}
    return env, target, cfg, values


@pytest.mark.parametrize("version", VERSIONS)
def test_lif04_sglang_normal_stream_completes_on_the_stream_buffer_feature(tmp_path, version):
    from guard.executors.kubernetes_stream_buffer import KubernetesStreamBufferExecutor
    from tests import test_lif04_normal_stream as lif04
    from tests.test_stream_probe import _server

    env, target, cfg, values = _lif04_sglang_configuration(tmp_path, version)
    with _server(_sglang_stream_reply) as (endpoint, _):
        world = lif04.World(target, endpoint, "normal")
        executor = KubernetesStreamBufferExecutor(cfg, runner=world.runner, environ={},
                                                  expected_target_sha256=values["buffer_target_sha256"])
        draft = executor.run(PACK.checks["LIF-04"], env, values, SGLangAdapter(), tmp_path / "work")
    assert draft.status == ExecStatus.COMPLETED and draft.data_origin == DataOrigin.EXAMPLE
    assert world.requests == ["lif04-normal-before", "lif04-normal", "lif04-normal-after"]
    assert world.memory_reads == 2
    row, = draft.observations["activation_steps"].value
    assert [trial["normal_shape_verified"] for trial in row["trials"]] == [True, True, True]
    assert row["trials"][1]["event_count"] == len(sglang_chunks("fixture-model")) + 1
    assert PRIVATE not in draft.artifacts[0].path.read_text()


def test_lif04_normal_gate_is_stream_buffer_and_the_lab_gate_keeps_native_lifecycle(tmp_path):
    from guard.executors.stream_buffer_contract import normalize_policy
    from guard.runtime.engine_http import KubernetesBindingError
    from guard.runtime.kubernetes_stream_buffer_http import KubernetesStreamBufferHTTP

    env, target, _, values = _lif04_sglang_configuration(tmp_path, "0.5.22")
    _, _, profiles = normalize_policy(values, normal_only=True)

    def no_kubectl(*args, **kwargs):
        raise AssertionError("constructing a transport must not read Kubernetes")

    KubernetesStreamBufferHTTP(target, env, read_profiles=profiles, runner=no_kubectl, normal_only=True)
    # The owned lab path (slow readers, sensor records) still needs the release's native lifecycle feature.
    with pytest.raises(KubernetesBindingError):
        KubernetesStreamBufferHTTP({**target, "lab": True}, env, read_profiles=profiles, runner=no_kubectl,
                                   normal_only=False)


# --- OBS-02 ---------------------------------------------------------------------------------------

OBS02_VALUES = {"observation_state_required_components": ["http_listener", "request_selection", "engine_core", "worker"],
                "profiler_backend_kind": "torch", "profiler_required_ranks": ["0", "1"]}


@pytest.mark.parametrize("version", VERSIONS)
@pytest.mark.parametrize("probe_path,matched", [("/ready", True), ("/health", False)])
def test_obs02_sglang_reads_the_release_readiness_path(tmp_path, version, probe_path, matched):
    from guard.executors.kubernetes_normal_serving_readiness import KubernetesNormalServingReadinessExecutor
    from tests.test_kubernetes_sampling import World

    with CompletionServer() as server:
        env, target, path = sglang_normal_inputs(tmp_path, version)
        target["engine"]["trusted_url"] = server.url
        path.write_bytes(canonical_json(target))
        port = server.server.server_port
        world = World(target)
        world.actual_probe = True

        def pod_readback(role, document, after):
            if role == "namespaces":
                for row in document["items"]:
                    row["kind"] = "Namespace"
                return
            document["kind"] = "Pod"
            if role != "engine":
                return
            container, = document["spec"]["containers"]
            container["ports"] = [{"name": "http", "containerPort": port}]
            container["readinessProbe"] = {"httpGet": {"path": probe_path, "port": "http"}, "periodSeconds": 5}
            condition, = document["status"]["conditions"]
            condition["lastTransitionTime"] = READY_TRANSITION

        world.mutate = pod_readback
        executor = KubernetesNormalServingReadinessExecutor({"normal_serving_readiness_only": True, "target": str(path)},
            runner=world.runner, expected_target_sha256=sha256_hex(path.read_bytes()))
        draft = executor.run(PACK.checks["OBS-02"], env, OBS02_VALUES, SGLangAdapter(), tmp_path / "work")
    assert draft.status == (ExecStatus.COMPLETED if matched else ExecStatus.ABORTED)
    summary = json.loads(draft.artifacts[0].path.read_text())
    if matched:
        assert len(server.requests) == 1
        row, = draft.observations["activation_steps"].value
        assert row["readiness_before"]["readiness_probe"]["path"] == "/ready"
        assert row["readiness_before"]["readiness_probe"] == row["readiness_after"]["readiness_probe"]
        assert summary["readiness_correspondence_observed"] is True
    else:
        # SGLang's /health is not its declared readiness probe: nothing is sent.
        assert server.requests == [] and draft.abort_reason == "OBS02_NORMAL_BEFORE_READY_UNVERIFIED"


# --- OBS-03 ---------------------------------------------------------------------------------------


@pytest.mark.parametrize("version", VERSIONS)
def test_obs03_sglang_plain_text_log_completes_with_a_format_gap(tmp_path, version):
    from guard.executors.kubernetes_log_analysis import KubernetesLogAnalysisExecutor
    from tests.test_kubernetes_passive_log_analysis import LogWorld, VALUES
    from tests.test_model_preparation_integration import full_inputs

    class SglangLogWorld(LogWorld):
        def runner(self, argv, **kwargs):
            if "logs" not in argv:
                return super().runner(argv, **kwargs)
            self.log_reads += 1
            stamp = utcnow().isoformat()
            text = (f"{stamp} [2026-12-13 00:00:00] Receive: obj=GenerateReqInput(text={PRIVATE!r})\n"
                    f'{stamp} [2026-12-13 00:00:00] INFO:     10.0.0.2:1 - "POST /v1/completions HTTP/1.1" 200 OK\n')
            pipes = {"schema": "guard-pipe-capture/1", "complete": True, "bounded_at_source": True,
                     "timed_out": False, "truncated": False, "pipes_closed": True, "read_errors": []}
            return {"returncode": 0, "stdout_bytes": text.encode(), "stderr_bytes": b"", "capture": pipes}

    base_env, base_target = full_inputs()
    env = as_sglang(base_env, version)
    target = rebind(base_target, env)
    world = SglangLogWorld(target, "clean")
    path = tmp_path / "target.json"
    path.write_bytes(canonical_json(target))
    draft = KubernetesLogAnalysisExecutor({"target": str(path)}, runner=world.runner).run(
        PACK.checks["OBS-03"], env, VALUES, SGLangAdapter(), tmp_path / "work")
    assert len(world.packets) == world.log_reads == 1
    assert draft.status == ExecStatus.COMPLETED and draft.abort_reason is None
    summary = json.loads(draft.artifacts[0].path.read_bytes().splitlines()[-1])
    assert "ENGINE_LOG_FORMAT_PARTIAL" in summary["gaps"] and summary["source"]["available"] is True
    assert PRIVATE.encode() not in draft.artifacts[0].path.read_bytes()


# --- OBS-04 / OBS-05 ------------------------------------------------------------------------------


def test_vllm_local_usage_reader_is_the_same_reviewed_profile_and_bytes():
    from guard.adapters import vllm_usage_local
    env = environment(engine={"name": "vllm", "version": "0.31.0"})
    assert usage._local_usage_profile(env) is True
    assert usage._LOCAL_READER == vllm_usage_local.READER
    # The reader text from before the move (2026-12-13) is unchanged byte for byte.
    assert hashlib.sha256(usage._LOCAL_READER.encode()).hexdigest() == (
        "daf507ea6e407e65b4f673c7ede58fb69d2870cc86f17a5760cb96d6db3bc4a6")
    assert usage._OPTOUT_SETTINGS == ("VLLM_NO_USAGE_STATS", "DO_NOT_TRACK")
    for version in VERSIONS:
        assert usage._local_usage_profile(environment(engine={"name": "sglang", "version": version})) is False
        assert get_provider("sglang").evidence_contract("usage_report_source", environment(
            engine={"name": "sglang", "version": version})) is None


def test_process_reader_prints_only_start_ticks_and_an_environment_name_digest(monkeypatch, capsys):
    environ = b"HF_TOKEN=" + PRIVATE.encode() + b"\0SGLANG_RUST_SERVER=0\0HOME=/root\0"
    fake = {"/proc/1/environ": environ, "/proc/1/stat": b"1 (python3) " + b"0 " * 19 + b"88"}
    original = builtins.open

    def owned_proc(path, *args, **kwargs):
        if path in fake:
            return io.BytesIO(fake[path])
        return original(path, *args, **kwargs)

    monkeypatch.setattr(builtins, "open", owned_proc)
    exec(compile(usage._PROCESS_READER, "process reader", "exec"), {})
    raw = capsys.readouterr().out
    names = sorted([b"HF_TOKEN", b"HOME", b"SGLANG_RUST_SERVER"])
    assert json.loads(raw) == {"process_start_ticks": 88, "environment_name_count": 3,
                               "environment_names_sha256": hashlib.sha256(b"\0".join(names)).hexdigest()}
    assert PRIVATE not in raw and "HF_TOKEN" not in raw and "VLLM" not in usage._PROCESS_READER


def _sglang_usage_world():
    from tests.test_kubernetes_usage_report import LocalUsageWorld

    class SglangUsageWorld(LocalUsageWorld):
        def runner(self, argv, **kwargs):
            if "exec" in argv and "input_bytes" not in kwargs:
                engine = self.target["kubernetes"]["engine"]
                assert engine["pod"] in argv and "--container=" + engine["container"] in argv
                assert argv[-2] == usage.supervised_source(usage._PROCESS_READER)
                assert not any("VLLM" in item for item in argv)
                self.snapshots += 1
                ticks = 90 if self.mode == "process-changed" and self.snapshots == 2 else 88
                value = {"process_start_ticks": ticks, "environment_names_sha256": "e" * 64, "environment_name_count": 7}
                return {"returncode": 0, "stdout_bytes": canonical_json(value), "stderr_bytes": b"",
                        "capture": {"complete": True, "bounded_at_source": True, "timed_out": False, "truncated": False}}
            return super().runner(argv, **kwargs)

    return SglangUsageWorld


@pytest.mark.parametrize("version", VERSIONS)
@pytest.mark.parametrize("check_id,mode,completed", [("OBS-04", "absent", True), ("OBS-05", "absent", True),
                                                     ("OBS-04", "process-changed", False)])
def test_obs04_obs05_sglang_without_a_reviewed_usage_profile(tmp_path, version, check_id, mode, completed):
    from tests.test_kubernetes_usage_report import LOCAL_VALUES, SCOPE_VALUES
    from tests.test_model_preparation_integration import full_inputs

    base_env, base_target = full_inputs()
    env = as_sglang(base_env, version)
    target = rebind(base_target, env)
    target["lab"] = False
    world = _sglang_usage_world()(target, mode)
    path = tmp_path / "target.json"
    path.write_bytes(canonical_json(target))
    values = LOCAL_VALUES if check_id == "OBS-04" else SCOPE_VALUES
    executor = usage.KubernetesUsageReportExecutor({"target": str(path), "local_observation_only": True,
                                                    "usage_wait_seconds": 0}, runner=world.runner,
                                                   expected_target_sha256=sha256_hex(canonical_json(target)))
    draft = executor.run(PACK.checks[check_id], env, values, SGLangAdapter(), tmp_path / "work")
    assert world.snapshots == 2 and world.controls == 1
    assert draft.status == (ExecStatus.COMPLETED if completed else ExecStatus.ABORTED)
    if not completed:
        assert draft.abort_reason == "KUBERNETES_USAGE_LOCAL_COLLECTION_INCOMPLETE"
    observations = {key: value.model_dump() for key, value in draft.observations.items()}
    for key in ("usage_effective_settings", "usage_settings_fresh_process", "usage_new_local_reports",
                "usage_sink_receipts"):
        assert observations[key] == {"value": None, "collected": False}, key
    assert observations["usage_policy_forbidden"] == {"value": True, "collected": True}
    assert observations["usage_send_sensor_available"] == {"value": False, "collected": True}
    assert observations["functional_probe_results"] == {"value": {"inference": "pass"}, "collected": True}
    assert draft.normal_control.attempted is True and draft.normal_control.succeeded is True
    assert not any(challenge.attempted for challenge in draft.challenges)
    summary = next(row for row in map(json.loads, draft.artifacts[0].path.read_text().splitlines()) if row.get("summary"))
    assert usage.PROFILE_UNREVIEWED in summary["diagnostic_codes"]
    assert summary["settings_collected"] is False and summary["local_reports_collected"] is False
    assert summary["process_identity_stable"] is completed
    persisted = b"".join(artifact.path.read_bytes() for artifact in draft.artifacts)
    assert b"VLLM_NO_USAGE_STATS" not in persisted and PRIVATE.encode() not in persisted


def test_process_only_reader_accepts_only_its_own_program():
    from guard.executors.kubernetes_lifecycle_capture import KubernetesCaptureError
    reader = usage._UsageReader.__new__(usage._UsageReader)
    reader.binding = {"engine": {"container": "engine"}}
    reader._paths, reader._sink, reader._local, reader._process_only = [], False, True, True
    assert reader._program("engine", ["python3", "-c", usage._PROCESS_READER], usage._SNAPSHOT_BYTES) == "usage"
    for argv in (["python3", "-c", usage._LOCAL_READER, ",".join(usage._OPTOUT_SETTINGS), "0", "/root/usage.jsonl"],
                 ["python3", "-c", usage._PROCESS_READER, "/etc/shadow"]):
        with pytest.raises(KubernetesCaptureError):
            reader._program("engine", argv, usage._SNAPSHOT_BYTES)


# --- OBS-09 ---------------------------------------------------------------------------------------


@pytest.mark.parametrize("version", VERSIONS)
def test_obs09_sglang_without_a_native_log_contract_sends_nothing_and_completes(tmp_path, monkeypatch, version):
    from guard.executors import kubernetes_log_integrity as module
    from tests.test_kubernetes_log_integrity import Transport, summary
    from tests.test_log_integrity import IMAGE, VALUES, World, check, target as log_target

    monkeypatch.setattr(module, "ATTACH_SETTLE_SECONDS", 0)
    data = log_target()
    data["kubernetes"] = {"run_id": "EXAMPLE-log-run"}
    path = tmp_path / "target.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    fake = Transport(World())
    monkeypatch.setattr(module, "KubernetesHTTP", lambda *args, **kwargs: fake)
    env = environment(engine={"name": "sglang", "version": version, "image_digest": IMAGE}, model={"id": "fixture-model"})
    draft = module.KubernetesLogIntegrityExecutor({"target": str(path), "request_timeout": 1}).run(
        check(), env, deepcopy(VALUES), SGLangAdapter(), tmp_path / "work")
    assert fake.validated == [] and fake.attached == 1
    assert draft.status == ExecStatus.COMPLETED and draft.data_origin == DataOrigin.EXAMPLE
    assert draft.observations["log_identity_verified"].value is False
    assert draft.observations["log_trials_reached"].value == []
    assert summary(draft)["log_profile_status"] == "NATIVE_LOG_CONTRACT_UNAVAILABLE"


# --- PLT-06 ---------------------------------------------------------------------------------------


@pytest.mark.parametrize("case,completed", [("sglang-processes", True), ("sglang-unnamed-row", False)])
def test_plt06_no_process_carrying_a_declared_marker_is_a_completed_observation(tmp_path, case, completed):
    from guard.executors.kubernetes_ipc_product import KubernetesIPCProductExecutor
    from tests.test_kubernetes_worker_trust_metadata import VALUES, WorkerWorld
    from tests.test_model_preparation_integration import full_inputs

    class SglangWorkerWorld(WorkerWorld):
        def runner(self, argv, **kwargs):
            result = super().runner(argv, **kwargs)
            if "exec" in argv:
                packet = json.loads(result["stdout_bytes"])
                first, second = packet["processes"]
                first["name"] = "sglang::schedul"
                second["name"] = None if case == "sglang-unnamed-row" else "sglang::detoke"
                result["stdout_bytes"] = canonical_json(packet)
            return result

    base_env, base_target = full_inputs()
    env = as_sglang(base_env, "0.5.22")
    target = rebind(base_target, env)
    target["lab"] = False
    world = SglangWorkerWorld(target, case)
    path = tmp_path / "target.json"
    path.write_bytes(canonical_json(target))
    executor = KubernetesIPCProductExecutor({"target": str(path), "worker_trust_metadata_only": True},
                                            runner=world.runner, expected_target_sha256=sha256_hex(canonical_json(target)))
    draft = executor.run(PACK.checks["PLT-06"], env, VALUES, SGLangAdapter(), tmp_path / "work")
    assert world.process_reads == 1
    assert draft.status == (ExecStatus.COMPLETED if completed else ExecStatus.ABORTED)
    summary = json.loads(draft.artifacts[0].path.read_text().splitlines()[-1])
    assert summary["declared_markers_absent_from_stable_processes"] is completed
    assert "WORKER_TRUST_MARKERS_NOT_OBSERVED" in summary["diagnostic_codes"]
    assert draft.observations["worker_trust_group_map"].collected is False
    if completed:
        assert draft.observations["worker_trust_groups_missing"].value == sorted(VALUES["worker_trust_group_markers"])
        assert draft.cleanup_errors == []


# --- REQ-06 ---------------------------------------------------------------------------------------


@pytest.mark.parametrize("version", VERSIONS)
def test_req06_sglang_contract_is_core_provider_data_with_the_tag_source_pins(version):
    contract = get_provider("sglang").evidence_contract("stored_responses_contract", version)
    assert contract["creation_body"] is sglang_responses.creation_body
    assert contract["response_projection"] is sglang_responses.response_projection
    assert set(contract["sources"]) == set(vllm_responses.REVIEWED_SOURCES)
    catalog = json.loads((ROOT / "sglang-extension/src/guard_sglang/native_c/assets/sglang_serving_sources.json").read_bytes())
    row, = [item for item in catalog["releases"] if item["version"] == version]
    files = {"api_router": "sglang/srt/entrypoints/http_server.py",
             "serving": "sglang/srt/entrypoints/openai/serving_responses.py",
             "protocol": "sglang/srt/entrypoints/openai/protocol.py"}
    assert contract["sources"] == {key: row["sources"][path]["sha256"] for key, path in files.items()}
    assert get_provider("sglang").evidence_contract("stored_responses_contract", "0.5.21") is None
    vllm = get_provider("vllm").evidence_contract("stored_responses_contract", "0.31.0")
    assert vllm["sources"] == vllm_responses.REVIEWED_SOURCES and vllm["creation_body"] is vllm_responses.creation_body


def test_req06_sglang_bodies_keep_background_objects_running_and_project_without_owner_claims():
    body = sglang_responses.creation_body("fixture-model", "resp_x", background=True)
    assert body["background"] is True and body["store"] is True
    assert body["max_output_tokens"] == sglang_responses.BACKGROUND_MAX_OUTPUT_TOKENS < 4096
    # SGLang keeps two tokens of headroom (`max_new_tokens = max_output_tokens - 2`) and refuses a negative budget
    # with 400 (campaign-b5fa15cf8ede, 2026-12-14): every body leaves at least the one new token vLLM's asks for.
    assert sglang_responses.creation_body("fixture-model", "resp_x")["max_output_tokens"] == 3
    for kwargs in ({}, {"background": True}, {"previous": "resp_x"}, {"overwrite": "owner"}, {"overwrite": "cross"}):
        tokens = sglang_responses.creation_body("fixture-model", "resp_z", **kwargs)["max_output_tokens"]
        assert tokens - sglang_responses.RESPONSE_TOKEN_HEADROOM >= 1
    previous = sglang_responses.creation_body("fixture-model", "resp_y", previous="resp_x")
    assert previous["store"] is False and previous["previous_response_id"] == "resp_x"
    value = {"id": "resp_x", "object": "response", "model": "fixture-model", "status": "completed", "output": [],
             "metadata": {"guard_probe": "owned-original"}}
    projected = sglang_responses.response_projection(value, expected_id="resp_x", api_model="fixture-model")
    assert projected["object_shape_verified"] and projected["probe_marker"] == "owned-original"
    assert projected["object_owner_verified"] is False and projected["store_effect_verified"] is False


@pytest.mark.parametrize("version", VERSIONS)
def test_req06_policy_and_run_binding_follow_the_release_source_pins(tmp_path, version):
    from datetime import timedelta
    from guard.executors import run_binding
    from guard.executors.stored_response_contract import normalize_policy, reviewed_sources
    from tests.test_a1_stored_responses_product import ROLES, SESSION
    from tests.test_run_binding import target_file

    env = environment(engine={"name": "sglang", "version": version}, model={"id": "m", "revision": "r"})
    pins = sglang_responses.REVIEWED_SOURCES[version]
    assert reviewed_sources(env) == pins
    _, values = run_binding.compute(PACK.checks["REQ-06"], {"target": str(target_file(tmp_path))}, env, side="single",
                                    attempt_id=None, issued_at=utcnow(), run_cfg={"record_session": SESSION},
                                    policy_row={})
    assert {key: values[f"stored_{key}_source_sha256"] for key in pins} == pins
    # An engine without its own contract keeps the original reviewed adapter pins (existing behavior).
    _, original = run_binding.compute(PACK.checks["REQ-06"], {"target": str(target_file(tmp_path))},
                                      environment(model={"id": "m", "revision": "r"}), side="single", attempt_id=None,
                                      issued_at=utcnow(), run_cfg={"record_session": SESSION}, policy_row={})
    assert {key: original[f"stored_{key}_source_sha256"] for key in pins} == vllm_responses.REVIEWED_SOURCES
    now = utcnow()
    policy_values = {"stored_environment_sha256": env.ref().sha256, "stored_target_sha256": "2" * 64,
                     "stored_session": SESSION, "stored_identity_policy_sha256": "9" * 64,
                     "stored_validity_start": (now - timedelta(minutes=1)).isoformat(),
                     "stored_validity_end": (now + timedelta(minutes=1)).isoformat(),
                     "stored_origins": ["gateway", "direct"], "stored_operations": ["read", "cancel", "previous", "overwrite"],
                     "stored_retention": "retain-owned-lab-objects"}
    sglang_values = {**policy_values, **{f"stored_{key}_source_sha256": sha for key, sha in pins.items()}}
    vllm_values = {**policy_values, **{f"stored_{key}_source_sha256": sha
                                       for key, sha in vllm_responses.REVIEWED_SOURCES.items()}}
    normalize_policy(sglang_values, ROLES)  # Policy preparation: one reviewed pin set of some release.
    normalize_policy(vllm_values, ROLES)
    normalize_policy(sglang_values, ROLES, sources=pins)
    with pytest.raises(ValueError, match="STORED_RESPONSE_POLICY_INVALID"):
        normalize_policy(sglang_values, ROLES, sources=dict(vllm_responses.REVIEWED_SOURCES))
    with pytest.raises(ValueError, match="STORED_RESPONSE_POLICY_INVALID"):
        normalize_policy({**vllm_values, "stored_serving_source_sha256": "0" * 64}, ROLES)


@pytest.mark.parametrize("version", VERSIONS)
def test_req06_sglang_transport_sends_the_sglang_bodies_and_claims_its_pins(tmp_path, version):
    from guard.runtime.kubernetes_stored_responses import KubernetesStoredResponsesHTTP
    from tests.test_a1_stored_responses_product import KEY_A, KEY_B, inputs, scope_value

    base_env, world, _, _, _ = inputs(tmp_path)
    env = as_sglang(base_env, version)
    world.t = rebind(world.t, env)
    world.normal_max_output_tokens = sglang_responses.MAX_OUTPUT_TOKENS
    transport = KubernetesStoredResponsesHTTP(world.t, env, scope=scope_value(), credentials={"A": KEY_A, "B": KEY_B},
                                              runner=world.runner)
    created = transport.perform("gateway", "A", "A", "read", "create", "create")
    assert world.packets[-1][0]["body"]["max_output_tokens"] == 3
    read = transport.perform("gateway", "A", "A", "read", "get", "owner-before")
    assert created["object_shape_verified"] and read["object_shape_verified"] and read["status"] == "completed"
    transport.perform("gateway", "A", "A", "cancel-normal", "create", "create")
    body = world.packets[-1][0]["body"]
    assert body["background"] is True and body["max_output_tokens"] == sglang_responses.BACKGROUND_MAX_OUTPUT_TOKENS
    report = transport.report()
    assert report["reviewed_source_claims"] == sglang_responses.REVIEWED_SOURCES[version]
    assert report["object_owner_verified"] is False and report["producer_authenticated"] is False


# REQ-06 on an SGLang stock target without any guard overlay (no sensor is attached to SGLang): the
# front step publishes no `guard_sensor_overlay`, `guard_sensor_mounts`, `guard_overlay_code` or
# `guard_stock_container` key; the release's provider data admits that shape for REQ-06 only.
SG_UID = "12345678-1234-1234-1234-1234567890ab"
SG_NAMESPACE_UID = "abcdef01-2345-6789-abcd-ef0123456789"
SG_COMMAND = ["python3", "-m", "sglang.launch_server"]
SG_ARGV = ["--model-path", "/models", "--served-model-name", "fixture-model", "--context-length", "4096",
           "--log-requests", "--log-requests-level", "1", "--enable-response-store"]


def sglang_stock_pod():
    container = {"name": "engine", "command": list(SG_COMMAND), "args": list(SG_ARGV),
                 "env": [{"name": "SGLANG_RUST_SERVER", "value": "0"}, {"name": "TMPDIR", "value": "/cache/tmp"}],
                 "volumeMounts": [{"name": "model", "mountPath": "/models", "readOnly": True},
                                  {"name": "cache", "mountPath": "/cache"}]}
    return {"metadata": {"uid": SG_UID}, "spec": {"containers": [container], "volumes": [
        {"name": "model", "hostPath": {"path": "/srv/models/r", "type": "Directory"}},
        {"name": "cache", "hostPath": {"path": "/srv/cache/run", "type": "Directory"}}]}}


def sglang_stock_target(version="0.5.22", engine_kind="sglang"):
    return {"lab": False, "engine_kind": engine_kind, "observed_version": version,
            "engine": {"command": list(SG_COMMAND)}, "comparison_config": {"launch": {"argv": list(SG_ARGV)}}}


class _BoundPod:
    def __init__(self, pod, *, owned=True):
        self.binding = {"engine": {"namespace": "run-a", "namespace_uid": SG_NAMESPACE_UID, "pod_uid": SG_UID,
                                   "container": "engine"},
                        "probe": {"namespace": "run-a", "namespace_uid": SG_NAMESPACE_UID}}
        self.pod, self.owned, self.calls = pod, owned, []

    def _verify(self):
        self.calls.append("verify")
        return {"engine": deepcopy(self.pod)}

    def _call(self, args, **kwargs):
        self.calls.append(tuple(args))
        labels = {overlay.OWNED_LABEL: "true"} if self.owned else {}
        return {"kind": "List", "items": [{"kind": "Namespace", "metadata": {"name": "run-a", "uid": SG_NAMESPACE_UID,
                                                                           "labels": labels}}]}


@pytest.mark.parametrize("version", VERSIONS)
def test_overlay_free_stock_admission_is_release_data_not_target_shape(version):
    assert overlay.overlay_free_release("sglang", version, "stored_responses") is True
    assert overlay.overlay_free_release("sglang", "0.5.21", "stored_responses") is False
    assert overlay.overlay_free_release("sglang", version, "direct_route") is False  # not a stock-campaign executor
    for release in ("0.30.0", "0.31.0", "0.32.0", "0.33.0"):
        assert overlay.overlay_free_release("vllm", release, "stored_responses") is False
    assert overlay.overlay_free_release(None, version, "stored_responses") is False
    assert overlay.overlay_free_release("unknown-engine", version, "stored_responses") is False


def test_req06_overlay_free_stock_target_is_admitted_only_for_a_sensorless_caller():
    target = sglang_stock_target()
    assert overlay.statically_declared(target, frozenset(), overlay_free=True)
    # Without the release decision the same shape stays refused (the vLLM rule), and every
    # sensor-reading caller still needs its declared overlay.
    assert not overlay.statically_declared(target, frozenset())
    assert not overlay.statically_declared(target, overlay_free=True)
    value = overlay.qualify(target, sglang_stock_pod(), "engine", parts=frozenset(), overlay_free=True)
    assert value["pod_uid"] == SG_UID and value["excluded_mounts"] == []
    summary = {"diagnostic_codes": []}
    transport = _BoundPod(sglang_stock_pod())
    document = overlay.admit(target, transport, summary, parts=frozenset(), state_change=True, overlay_free=True)
    assert overlay.valid_admission(document, SG_UID, state_change=True)
    assert document["owned_namespaces"] == [{"name": "run-a", "uid": SG_NAMESPACE_UID}]
    assert overlay.recheck_admission(document, target, transport, summary, overlay_free=True) is True
    refused = {"diagnostic_codes": []}
    assert overlay.admit(target, _BoundPod(sglang_stock_pod(), owned=False), refused, parts=frozenset(),
                         state_change=True, overlay_free=True) is None
    assert refused["stock_overlay_admission"]["diagnostic_codes"] == [overlay.NAMESPACE_NOT_OWNED]
    undeclared = {"diagnostic_codes": []}
    assert overlay.admit(target, _BoundPod(sglang_stock_pod()), undeclared, parts=frozenset(), state_change=True) is None
    assert undeclared["stock_overlay_admission"]["diagnostic_codes"] == ["SENSOR_OVERLAY_UNDECLARED"]


@pytest.mark.parametrize("change,code", [
    ("mounts-declared", "SENSOR_OVERLAY_UNDECLARED"),
    ("overlay-code", "SENSOR_OVERLAY_UNDECLARED"),
    ("code-env", "SUP04_UNDECLARED_CODE_ENV"),
    ("chain-env", "SENSOR_OVERLAY_ENV_UNDECLARED"),
    ("args", "SUP04_ARGS_CHANGED"),
    ("command", "SUP04_COMMAND_CHANGED"),
    ("guard-mount", "SENSOR_OVERLAY_MOUNTS_DUPLICATED"),
    ("recorded-changed", "SENSOR_OVERLAY_STOCK_ENV_CHANGED"),
])
def test_req06_overlay_free_stock_pod_carries_no_guard_addition(change, code):
    from guard.collectors import sensor_chain
    target, pod = sglang_stock_target(), sglang_stock_pod()
    container = pod["spec"]["containers"][0]
    if change == "mounts-declared":
        target["guard_sensor_mounts"] = {"schema": "guard-sensor-mounts/1", "mounts": [], "volumes": []}
    elif change == "overlay-code":
        target["guard_overlay_code"] = {}
    elif change == "code-env":
        container["env"].append({"name": "LD_PRELOAD", "value": "/elsewhere/lib.so"})
    elif change == "chain-env":
        container["env"].append({"name": "GUARD_LIFECYCLE_CONFIG", "value": "/guard-lifecycle/settings.json"})
    elif change == "args":
        container["args"] = [*SG_ARGV, "--trust-remote-code"]
    elif change == "command":
        container["command"] = ["python3", "-m", "elsewhere"]
    elif change == "guard-mount":
        name = next(iter(sensor_chain.OVERLAY_MOUNTS))
        path, read_only = sensor_chain.OVERLAY_MOUNTS[name]
        container["volumeMounts"].append({"name": name, "mountPath": path, "readOnly": read_only})
        pod["spec"]["volumes"].append({"name": name, "hostPath": {"path": "/run/" + name, "type": "Directory"}})
    else:
        # A target that does record its original container is compared with it.
        target["guard_stock_container"] = overlay.stock_container_record(sglang_stock_pod(), "engine")
        container["env"].append({"name": "EXAMPLE_EXTRA", "value": "1"})
    with pytest.raises(overlay.SensorOverlayTargetError) as error:
        overlay.qualify(target, pod, "engine", parts=frozenset(), overlay_free=True)
    assert code in error.value.codes


def test_req06_overlay_free_target_with_its_matching_record_qualifies():
    target = {**sglang_stock_target(), "guard_stock_container": overlay.stock_container_record(sglang_stock_pod(), "engine")}
    value = overlay.qualify(target, sglang_stock_pod(), "engine", parts=frozenset(), overlay_free=True)
    assert value["stock_container_sha256"] == sha256_hex(canonical_json(target["guard_stock_container"]))


@pytest.mark.parametrize("version", VERSIONS)
def test_req06_lab_gate_opens_the_overlay_free_sglang_target_only(tmp_path, version):
    from guard.executors.kubernetes_lab_targets import LAB_TARGET_REQUIRED, lab_target_gap
    stop = LAB_TARGET_REQUIRED + "; LAB_CAUSE_SENSOR_OVERLAY_UNDECLARED"
    paths = {}
    for name, value in (("sglang", sglang_stock_target(version)), ("vllm", sglang_stock_target("0.31.0", "vllm")),
                        ("bare", {"lab": False})):
        paths[name] = tmp_path / (name + ".json")
        paths[name].write_text(json.dumps(value), encoding="utf-8")
    assert lab_target_gap("REQ-06", "stored_responses", {"target": str(paths["sglang"])}) is None
    # The same shape declared as a vLLM release keeps the declared-overlay rule; so does a bare target.
    assert lab_target_gap("REQ-06", "stored_responses", {"target": str(paths["vllm"])}) == stop
    assert lab_target_gap("REQ-06", "stored_responses", {"target": str(paths["bare"])}) == stop
    # A reader of sensor records (LIF-07) is not opened by an overlay-free target.
    assert lab_target_gap("LIF-07", "initialization", {"target": str(paths["sglang"])}) == stop


# --- REQ-11 ---------------------------------------------------------------------------------------


@pytest.mark.parametrize("version", VERSIONS)
def test_req11_sglang_without_a_reviewed_binding_contract_sends_nothing_and_completes(tmp_path, version):
    from guard.executors.kubernetes_request_binding import KubernetesRequestBindingExecutor
    from tests import test_kubernetes_request_binding as binding

    env = as_sglang(binding.env(), version)
    value = binding.target(env)
    world = binding.World(value)
    path = tmp_path / "target.json"
    path.write_text(json.dumps(value), encoding="utf-8")
    draft = KubernetesRequestBindingExecutor({"target": str(path)}, runner=world.runner, environ={}).run(
        baseline_pack().checks["REQ-11"], env, deepcopy(binding.VALUES), SGLangAdapter(), tmp_path / "work")
    assert draft.status == ExecStatus.COMPLETED
    assert not world.packets and world.template_reads == 0
    assert draft.observations["profile_supported"].value is False
    assert draft.observations["source_contract_verified"].value is False
    assert draft.observations["security_violations"].value == []
