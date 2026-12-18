"""REQ-17·18·19·20 on the one-boot SGLang 0.5.22→0.5.23 stock campaign (2026-12-13 instruction: NOT_RUN·ABORTED 0).

SGLang releases declare the REQ-19 and REQ-20 engine records absent (`SglangProvider.engine_record_absence`):
REQ-19 keeps its normal entry and REQ-20 binds the owned boot prefix and sends same-shape API requests. Every
challenge step stays not attempted with the declared cause. Since 2026-12-18 (step 3 of the user decision) the
rows' `callback_overlay` reads the REQ-17 and REQ-18 engine callback records, so those two take the callback path;
their reviewed HTTP-only absence entries stay for a release that declares them (the `absence_declared` fixture
restores the 2026-12-13 declaration). vLLM declares nothing and keeps its callback path and its outputs.

EXAMPLE targets, a local HTTP server and the fixture kubectl runners only; no engine runs.
"""
from copy import deepcopy
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import re
import threading

import pytest

from guard.adapters.engine_provider import get_provider
from guard.adapters.openai_engine import SGLangAdapter
from guard.adapters.sglang_release_profiles import versions as sglang_versions
from guard.configuration import (NORMAL_GRAPH_CAPTURE_OPTION, NORMAL_KERNEL_SHAPE_OPTION, NORMAL_PREFIX_TIMING_OPTION,
                                 NORMAL_PREFIX_TIMING_SCOPE_ERROR, NORMAL_STANDALONE_LIMITS_OPTION,
                                 NORMAL_STANDALONE_LIMITS_SCOPE_ERROR, REVIEWED_ABSENCE_CASES, REVIEWED_NORMAL_CASES,
                                 bounded_metadata_scopes, for_side, reviewed_check_settings)
from guard.executors import engine_record_absence, registry, run_binding
from guard.executors import kubernetes_normal_graph_capture as graph
from guard.executors import kubernetes_normal_prefix_timing as prefix_timing
from guard.executors import kubernetes_normal_standalone_limits as standalone
from guard.executors.engine_sensor import EngineSensorExecutor
from guard.executors.kubernetes_normal_kernel_shape import (LENGTHS, PRODUCER_GAP, REPEATS,
                                                            KubernetesNormalKernelShapeExecutor)
from guard.executors.kubernetes_normal_startup_load import capture_startup_log_prefix
from guard.models import DataOrigin, ExecStatus, canonical_json, load_pack, sha256_hex, utcnow
from tests.builders import environment
from tests.test_kubernetes_normal_reused_token import _target as owned_target
from tests.test_kubernetes_normal_startup_load import StartupWorld, _inputs as startup_inputs
from tests.test_kubernetes_sampling import World
from tools import campaign_config as campaign

PACK = load_pack(Path(__file__).resolve().parents[1] / "packs/PACK-BASELINE")
SGLANG = list(sglang_versions())
CAUSE = "SGLANG_ENGINE_CALLBACK_OBSERVER_ABSENT"
SIDES = ("baseline", "candidate")
TARGETS = {side: Path(f"/owned/{side}-target.json") for side in SIDES}
SENSOR_CHECKS = ["REQ-17", "REQ-18", "REQ-19", "REQ-20"]
FIXTURE = [11, 12, 13, 14, 15]
PRIVATE = "EXAMPLE-private-sglang-completion-text"
REQ17_VALUES = {"cache_timing_max_auc_percent": 55, "cache_timing_min_samples": 200}
# SGLang's `/tokenize` `max_model_len` is `tokenizer.model_max_length` (Qwen2-VL-2B-Instruct: 32768), not
# `--context-length` (campaign-b5fa15cf8ede, 2026-12-14: REQ-09·17·18·19·20 refused every answer before the fix).
SGLANG_TOKENIZER_LIMIT = 32768


def _no_kubectl(*args, **kwargs):
    raise AssertionError("no kubectl before the scope is accepted")


def _cyclic(length, offset=0):
    return [FIXTURE[(offset + index) % len(FIXTURE)] for index in range(length)]


def _serve(requests, *, cached=False):
    """`/tokenize` and `/v1/completions` as an engine reports them; completion_tokens equals max_tokens."""
    seen = set()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            requests.append((self.path, body))
            if self.path == "/tokenize":
                # As SGLang reports it: the tokenizer's `model_max_length`, not the launch window (128 here).
                document = {"tokens": FIXTURE, "count": len(FIXTURE), "max_model_len": SGLANG_TOKENIZER_LIMIT}
            else:
                key = json.dumps(body["prompt"])
                usage = {"prompt_tokens": len(body["prompt"]), "completion_tokens": body["max_tokens"],
                         "total_tokens": len(body["prompt"]) + body["max_tokens"]}
                if cached:
                    usage["prompt_tokens_details"] = {"cached_tokens": len(body["prompt"]) if key in seen else 0}
                seen.add(key)
                text = PRIVATE + "-" + sha256_hex(key.encode())[:8]
                document = {"model": "fixture-model", "choices": [{"text": text, "finish_reason": "length"}],
                            "usage": usage}
            raw = json.dumps(document).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def _as_sglang(env, target, path, version):
    env = env.model_copy(update={"engine": env.engine.model_copy(update={"name": "sglang", "version": version})}).seal()
    target["environment_ref"] = env.ref().model_dump(mode="json")
    target["engine_kind"] = "sglang"
    target["observed_version"] = version
    path.write_bytes(canonical_json(target))
    return env, target, path


def sglang_target(tmp_path, version, *, url=None, **changes):
    """The owned stock normal-request target of the REQ-19 fixture, declared for one SGLang release."""
    env, target, path = owned_target(tmp_path, "0.31.0", url=url, **changes)
    return _as_sglang(env, target, path, version)


def _run(tmp_path, executor_type, option, check_id, version, requests, *, values=None, cached=False):
    server = _serve(requests, cached=cached)
    try:
        env, target, path = sglang_target(tmp_path, version, url=f"http://127.0.0.1:{server.server_port}")
        world = World(target)
        world.actual_probe = True
        executor = executor_type({option: True, "target": str(path)}, runner=world.runner,
                                 expected_target_sha256=sha256_hex(path.read_bytes()))
        draft = executor.run(PACK.checks[check_id], env, dict(values or {}), SGLangAdapter(), tmp_path / "work")
    finally:
        server.shutdown()
        server.server_close()
    return draft, json.loads(draft.artifacts[0].path.read_text()), draft.artifacts[0].path.read_text()


def _declared_cause_only(draft, check_id):
    """Every challenge step not attempted with the declared cause; nothing observed or claimed."""
    assert [(row.step, row.attempted, row.observations) for row in draft.challenges] == [
        (step, False, {"not_attempted_cause": CAUSE}) for step in PACK.checks[check_id].challenge_steps]
    observed = {key: (value.value, value.collected) for key, value in draft.observations.items()}
    assert observed == {"engine_sensor_violation": (None, False), "engine_sensor_full_scope": (False, True)}


@pytest.fixture
def absence_declared(monkeypatch):
    """The 2026-12-13 rows again for REQ-17·18: no callback overlay, their engine records declared absent (branch coverage)."""
    from guard.adapters import sglang_release_profiles as rows
    original = rows.stock_campaign

    def declared(version):
        admission = deepcopy(original(version))
        if admission is not None:
            admission.pop("callback_overlay", None)
            admission["engine_records"]["engine_sensor"]["checks"] = list(SENSOR_CHECKS)
        return admission
    monkeypatch.setattr(rows, "stock_campaign", declared)


@pytest.mark.parametrize("version", SGLANG)
def test_sglang_release_declares_its_kernel_and_graph_records_absent_and_reads_req17_req18(version):
    provider = get_provider("sglang")
    absence = provider.engine_record_absence(version, "engine_sensor")
    assert absence["cause"] == CAUSE and absence["checks"] == ["REQ-19", "REQ-20"]
    # REQ-17 and REQ-18 read the callback overlay's engine records (2026-12-18): nothing is declared absent for them.
    assert provider.callback_overlay(version) == {"profile": "sglang-engine-callback-metadata/1", "checks": ["REQ-17", "REQ-18"]}
    for check_id in SENSOR_CHECKS:
        env = environment(engine={"name": "sglang", "version": version}, model={"id": "m", "revision": "r"})
        found = engine_record_absence.declared(env, check_id)
        assert (found is None) if check_id in ("REQ-17", "REQ-18") else (found["cause"] == CAUSE)
        vllm = environment(engine={"name": "vllm", "version": "0.31.0"}, model={"id": "m", "revision": "r"})
        assert engine_record_absence.declared(vllm, check_id) is None
        assert graph.declared_source_absence(vllm) is None
    # An unknown release or engine declares nothing either.
    assert engine_record_absence.declared(
        environment(engine={"name": "sglang", "version": "0.0.1"}, model={"id": "m", "revision": "r"}), "REQ-19") is None
    assert engine_record_absence.declared(environment(), "REQ-19") is None


def _pair(engine, releases):
    return [environment(id=f"ENV-{side.upper()}", engine={"name": engine, "version": version},
                        model={"id": "m", "revision": "r"}) for side, version in zip(SIDES, releases)]


def _scopes(config):
    return bounded_metadata_scopes([for_side(config, side) for side in SIDES], PACK, frozenset(SENSOR_CHECKS))


def test_the_rows_callback_overlay_keeps_req17_req18_on_the_callback_path():
    """With the 2026-12-18 rows no REQ-17·18 absence entry is written: their callback inputs are asked for, as on vLLM."""
    envs = _pair("sglang", SGLANG)
    config = campaign.build(PACK, envs, SENSOR_CHECKS, TARGETS)
    assert config["executors"] == {"engine_sensor": "kubernetes"}
    assert config["check_config"] == {"REQ-19": {NORMAL_KERNEL_SHAPE_OPTION: True},
                                      "REQ-20": {NORMAL_GRAPH_CAPTURE_OPTION: True}}
    assert campaign.absence_entry_checks(config) == frozenset()
    assert campaign.engine_record_absence_dispatch(envs, SENSOR_CHECKS) == {
        cid: {"entry": False, "sides": {"baseline": None, "candidate": None}} for cid in ("REQ-17", "REQ-18")}
    declarations = campaign.operator_declarations(PACK, config)
    for cid in ("REQ-17", "REQ-18"):
        assert {"manifest", "prepared"} <= set(declarations[cid]["executor_files"])


@pytest.mark.usefixtures("absence_declared")
def test_campaign_selects_the_absence_entries_only_when_both_sides_declare_them():
    envs = _pair("sglang", SGLANG)
    config = campaign.build(PACK, envs, SENSOR_CHECKS, TARGETS)
    assert config["executors"] == {"engine_sensor": "kubernetes"}
    assert config["check_config"] == {"REQ-17": {NORMAL_PREFIX_TIMING_OPTION: True},
                                      "REQ-18": {NORMAL_STANDALONE_LIMITS_OPTION: True},
                                      "REQ-19": {NORMAL_KERNEL_SHAPE_OPTION: True},
                                      "REQ-20": {NORMAL_GRAPH_CAPTURE_OPTION: True}}
    assert campaign.absence_entry_checks(config) == {"REQ-17", "REQ-18"}
    assert campaign.engine_record_absence_dispatch(envs, SENSOR_CHECKS) == {
        cid: {"entry": True, "sides": {"baseline": CAUSE, "candidate": CAUSE}} for cid in ("REQ-17", "REQ-18")}
    # No callback prepared, manifest or run binding is asked for on the absence path.
    assert not set(SENSOR_CHECKS) & set(campaign.operator_declarations(PACK, config))
    for side, scoped in zip(SIDES, _scopes(config), strict=True):
        assert set(scoped) == set(SENSOR_CHECKS)
        assert scoped["REQ-17"][0] == {"target": str(TARGETS[side]), NORMAL_PREFIX_TIMING_OPTION: True}
        assert scoped["REQ-18"][0] == {"target": str(TARGETS[side]), NORMAL_STANDALONE_LIMITS_OPTION: True}

    # vLLM declares nothing: REQ-17/18 keep the callback path and its inputs, the scope is unchanged.
    vllm_envs = [environment(engine={"name": "vllm", "version": "0.31.0"}, model={"id": "m", "revision": "r"})] * 2
    vllm = campaign.build(PACK, vllm_envs, SENSOR_CHECKS, TARGETS)
    assert set(vllm["check_config"]) == {"REQ-19", "REQ-20"}
    assert campaign.absence_entry_checks(vllm) == frozenset()
    assert campaign.engine_record_absence_dispatch(vllm_envs, SENSOR_CHECKS) == {
        cid: {"entry": False, "sides": {"baseline": None, "candidate": None}} for cid in ("REQ-17", "REQ-18")}
    declarations = campaign.operator_declarations(PACK, vllm)
    for cid in ("REQ-17", "REQ-18"):
        assert {"manifest", "prepared"} <= set(declarations[cid]["executor_files"])
    for scoped in _scopes(vllm):
        assert {"REQ-19", "REQ-20"} <= set(scoped) and not {"REQ-17", "REQ-18"} & set(scoped)

    # One side without a declaration (an unreviewed release) never gets the entry.
    mixed = _pair("sglang", [SGLANG[0], "0.0.1"])
    assert campaign.engine_record_absence_dispatch(mixed, SENSOR_CHECKS)["REQ-17"] == {
        "entry": False, "sides": {"baseline": CAUSE, "candidate": None}}
    assert "REQ-17" not in campaign.build(PACK, mixed, SENSOR_CHECKS, TARGETS)["check_config"]


@pytest.mark.usefixtures("absence_declared")
def test_absence_entry_scope_refuses_callback_files_other_placements_and_one_sided_entries():
    config = campaign.build(PACK, _pair("sglang", SGLANG), SENSOR_CHECKS, TARGETS)
    callback_files = deepcopy(config)
    callback_files["check_config"]["REQ-17"].update(prepared="/owned/callbacks/manifest.json",
                                                    manifest="/owned/callbacks/REQ-17/manifest.json")
    in_base = deepcopy(config)
    for side in SIDES:
        in_base["sides"][side]["engine_sensor"][NORMAL_PREFIX_TIMING_OPTION] = True
    on_sibling = deepcopy(config)
    on_sibling["check_config"]["REQ-19"][NORMAL_PREFIX_TIMING_OPTION] = True
    bound = deepcopy(config)
    for side in SIDES:
        bound["sides"][side]["run_binding"] = {"REQ-17": {"record_session": "ab" * 16}}
    for invalid in (callback_files, in_base, on_sibling, bound):
        with pytest.raises(ValueError, match=f"^{NORMAL_PREFIX_TIMING_SCOPE_ERROR}$"):
            _scopes(invalid)
    one_side = deepcopy(config)
    one_side["sides"]["candidate"]["check_config"] = {"REQ-18": {NORMAL_STANDALONE_LIMITS_OPTION: False}}
    with pytest.raises(ValueError, match=f"^{NORMAL_STANDALONE_LIMITS_SCOPE_ERROR}$"):
        _scopes(one_side)


@pytest.mark.usefixtures("absence_declared")
def test_absence_entries_are_their_own_reviewed_executors_and_vllm_keeps_the_sensor_executor():
    from guard.core.reviewed_normal_dispatch import eligible, required_input_gap, uses_reviewed_entry

    assert REVIEWED_ABSENCE_CASES == {"REQ-17": ("engine_sensor", NORMAL_PREFIX_TIMING_OPTION),
                                      "REQ-18": ("engine_sensor", NORMAL_STANDALONE_LIMITS_OPTION)}
    assert not REVIEWED_ABSENCE_CASES.keys() & REVIEWED_NORMAL_CASES.keys()
    cases = (("REQ-17", NORMAL_PREFIX_TIMING_OPTION, prefix_timing.KubernetesNormalPrefixTimingExecutor,
              NORMAL_PREFIX_TIMING_SCOPE_ERROR),
             ("REQ-18", NORMAL_STANDALONE_LIMITS_OPTION, standalone.KubernetesNormalStandaloneLimitsExecutor,
              NORMAL_STANDALONE_LIMITS_SCOPE_ERROR))
    for check_id, option, executor_type, error in cases:
        check = PACK.checks[check_id]
        settings = {"target": "target.json", option: True}
        assert reviewed_check_settings(check_id) == {option: True}
        assert uses_reviewed_entry(check_id, settings)
        assert not uses_reviewed_entry(check_id, {"target": "t.json", "prepared": "p.json", "manifest": "m.json"})
        executor = registry.build_executor("engine_sensor", "kubernetes", {"engine_sensor": settings},
                                           engine="sglang", version=SGLANG[0])
        assert type(executor) is executor_type
        assert eligible(check, settings, executor)
        assert not eligible(check, {**settings, "manifest": "manifest.json"}, executor)
        assert required_input_gap(check, None, {}, executor, "0" * 64) is None
        for cfg in ({"engine_sensor": settings, "lab_activation": {"x": 1}},
                    {"engine_sensor": settings, "record_attestation": "x"}):
            with pytest.raises(ValueError, match=f"^{error}$"):
                registry.build_executor("engine_sensor", "kubernetes", cfg, engine="sglang", version=SGLANG[0])
    both = {"target": "target.json", NORMAL_PREFIX_TIMING_OPTION: True, NORMAL_STANDALONE_LIMITS_OPTION: True}
    with pytest.raises(ValueError, match="^NORMAL_(PREFIX_TIMING|STANDALONE_LIMITS)_EXECUTION_SCOPE_INVALID$"):
        registry.build_executor("engine_sensor", "kubernetes", {"engine_sensor": both}, engine="sglang", version=SGLANG[0])
    # Without an option every release keeps the engine sensor executor (vLLM: its callback path).
    legacy = registry.build_executor("engine_sensor", "kubernetes",
                                     {"engine_sensor": {"target": "t.json", "prepared": "p.json", "manifest": "m.json"}},
                                     engine="vllm", version="0.31.0")
    assert isinstance(legacy, EngineSensorExecutor)


@pytest.mark.usefixtures("absence_declared")
def test_absence_entries_bind_only_the_owned_target(tmp_path):
    env = environment(engine={"name": "sglang", "version": SGLANG[0]}, model={"id": "m", "revision": "r"})
    path = tmp_path / "target.json"
    path.write_text(json.dumps({"schema": "EXAMPLE-target", "lab": False}))
    digest = sha256_hex(canonical_json(json.loads(path.read_text())))
    for check_id, option in (("REQ-17", NORMAL_PREFIX_TIMING_OPTION), ("REQ-18", NORMAL_STANDALONE_LIMITS_OPTION)):
        check = PACK.checks[check_id]
        label = check_id.replace("-", "")
        settings = {"target": str(path), option: True}
        document, values = run_binding.compute(check, settings, env, side="baseline", attempt_id="ATTEMPT-X",
                                               issued_at=utcnow(), expected_target_sha256=digest)
        assert values == {}
        assert document["files"] == {"sensor_target_sha256": digest} and document["validity"] is None
        assert document["check_id"] == check_id and document["environment_sha256"] == env.ref().sha256
        with pytest.raises(run_binding.RunBindingUnavailable, match=f"^RUN_BINDING_{label}_NORMAL_TARGET_CHANGED$"):
            run_binding.compute(check, settings, env, side="baseline", attempt_id="ATTEMPT-X", issued_at=utcnow(),
                                expected_target_sha256="0" * 64)
        for invalid, run_cfg in (({**settings, option: False}, None), (settings, {})):
            with pytest.raises(run_binding.RunBindingUnavailable, match=f"^RUN_BINDING_{label}_NORMAL_SCOPE_INVALID$"):
                run_binding.compute(check, invalid, env, side="baseline", attempt_id="ATTEMPT-X", issued_at=utcnow(),
                                    run_cfg=run_cfg)
        # Without the option the callback path still needs its prepared and manifest files.
        with pytest.raises(run_binding.RunBindingUnavailable):
            run_binding.compute(check, {"target": str(path)}, env, side="baseline", attempt_id="ATTEMPT-X",
                                issued_at=utcnow())
    # REQ-17 keeps its enterprise statistical policy values; the entry never applies them.
    _, values = run_binding.effective_values(PACK.checks["REQ-17"], {"target": str(path), NORMAL_PREFIX_TIMING_OPTION: True},
                                             env, dict(REQ17_VALUES), side="baseline", attempt_id="ATTEMPT-X",
                                             issued_at=utcnow())
    assert values == REQ17_VALUES


@pytest.mark.usefixtures("absence_declared")
def test_scoped_target_pin_admits_the_absence_entries_only_where_declared(tmp_path):
    from guard import application

    env, _, path = sglang_target(tmp_path, SGLANG[0])
    raw = path.read_bytes()
    for check_id in ("REQ-17", "REQ-18"):
        assert application._scoped_target_sha256(raw, env, scoped_check=check_id) == sha256_hex(raw)
    (tmp_path / "vllm").mkdir()
    vllm_env, _, vllm_path = owned_target(tmp_path / "vllm", "0.31.0")
    for check_id in ("REQ-17", "REQ-18"):
        with pytest.raises(ValueError, match="^KUBERNETES_SCOPED_TARGET_INVALID$"):
            application._scoped_target_sha256(vllm_path.read_bytes(), vllm_env, scoped_check=check_id)


@pytest.mark.parametrize("version", SGLANG)
@pytest.mark.usefixtures("absence_declared")
def test_req17_sends_its_public_prefix_requests_and_attempts_no_challenge(tmp_path, version):
    requests = []
    draft, summary, raw = _run(tmp_path, prefix_timing.KubernetesNormalPrefixTimingExecutor, NORMAL_PREFIX_TIMING_OPTION,
                               "REQ-17", version, requests, values=REQ17_VALUES, cached=True)
    path, tokenize = requests[0]
    nonce, _, sentence = tokenize["prompt"].partition(" ")
    assert path == "/tokenize" and re.fullmatch(r"[0-9a-f]{32}", nonce) and sentence == prefix_timing.FIXTURE_PROMPT
    assert tokenize == {"model": "fixture-model", "prompt": tokenize["prompt"], "add_special_tokens": False}
    public, distinct = _cyclic(prefix_timing.PREFIX_LENGTH), _cyclic(prefix_timing.PREFIX_LENGTH, 1)
    assert requests[1:] == [("/v1/completions", {"model": "fixture-model", "prompt": prompt, "max_tokens": 1,
                                                 "temperature": 0}) for prompt in (public, public, public, distinct)]

    assert draft.status == ExecStatus.COMPLETED and draft.abort_reason is None and not draft.cleanup_errors
    assert draft.data_origin == DataOrigin.EXAMPLE
    assert draft.normal_control.attempted is True and draft.normal_control.succeeded is None
    _declared_cause_only(draft, "REQ-17")
    assert PRIVATE not in raw and nonce not in raw and "[11,12,13" not in raw
    assert summary["gap"] == CAUSE and summary["engine_record_absence"]["cause"] == CAUSE
    assert summary["cache_isolation_nonce_sha256"] == sha256_hex(nonce.encode())
    assert summary["enterprise_statistical_policy_applied"] is False
    assert summary["cross_group_inference_observed"] is False and summary["missing"] == prefix_timing.MISSING
    assert [(row["case"], row["prefix"]) for row in summary["cases"]] == list(prefix_timing.CASES)
    assert all(row["shape_verified"] and row["ownership_verified_before_after"] for row in summary["cases"])
    assert all(type(row["client_elapsed_ms"]) is int for row in summary["cases"])
    # The engine's returned cached-token field is recorded as reported, not interpreted.
    assert [row["api_cached_tokens"] for row in summary["cases"]] == [0, 64, 64, 0]
    assert summary["hit_field_returned"] is True and summary["diagnostic_codes"] == []
    identity = {"profile": prefix_timing.PROFILE, "tokenizer_prompt": prefix_timing.FIXTURE_PROMPT,
                "nonce": "per-run-16-bytes", "prefix_length": prefix_timing.PREFIX_LENGTH,
                "cases": [list(case) for case in prefix_timing.CASES], "max_tokens": 1, "temperature": 0}
    # The same identity on both releases; the nonce and token values stay out of it.
    assert draft.comparability.fixture_sha256 == sha256_hex(canonical_json(identity))
    assert draft.config == {NORMAL_PREFIX_TIMING_OPTION: True, "target_sha256": summary["target_sha256"],
                            "engine_record_absence": CAUSE}


@pytest.mark.parametrize("version", SGLANG)
@pytest.mark.usefixtures("absence_declared")
def test_req18_sends_two_standalone_limits_and_attempts_no_challenge(tmp_path, version):
    requests = []
    draft, summary, raw = _run(tmp_path, standalone.KubernetesNormalStandaloneLimitsExecutor,
                               NORMAL_STANDALONE_LIMITS_OPTION, "REQ-18", version, requests)
    prompt = _cyclic(standalone.PROMPT_LENGTH)
    assert requests == [("/tokenize", {"model": "fixture-model", "prompt": standalone.FIXTURE_PROMPT,
                                       "add_special_tokens": False})] + [
        ("/v1/completions", {"model": "fixture-model", "prompt": prompt, "max_tokens": limit, "temperature": 0})
        for _, limit in standalone.LIMITS for _ in range(standalone.REPEATS)]

    assert draft.status == ExecStatus.COMPLETED and draft.abort_reason is None and not draft.cleanup_errors
    assert draft.data_origin == DataOrigin.EXAMPLE
    assert draft.normal_control.attempted is True and draft.normal_control.succeeded is None
    _declared_cause_only(draft, "REQ-18")
    assert PRIVATE not in raw
    assert summary["gap"] == CAUSE and summary["runner_or_slot_observed"] is False
    assert summary["slot_reuse_batch_attempted"] is False and summary["missing"] == standalone.MISSING
    assert [(case["request"], case["max_tokens"]) for case in summary["cases"]] == [("A", 1), ("B", 4)]
    for case in summary["cases"]:
        assert case["shape_verified"] is True and case["repeat_output_equal"] is True
        assert [row["api_completion_tokens"] for row in case["repeats"]] == [case["max_tokens"]] * standalone.REPEATS
        assert all(row["limit_respected"] is True and row["finish_reason"] == "length" for row in case["repeats"])
    assert summary["diagnostic_codes"] == []
    assert len(draft.comparability.fixture_sha256) == 64 and len(draft.comparability.config_sha256) == 64


@pytest.mark.parametrize(("executor_type", "option", "check_id", "error"), [
    (prefix_timing.KubernetesNormalPrefixTimingExecutor, NORMAL_PREFIX_TIMING_OPTION, "REQ-17",
     "^REQ17_NORMAL_PREFIX_(?:SCOPE_INVALID|TARGET_UNVERIFIED)$"),
    (standalone.KubernetesNormalStandaloneLimitsExecutor, NORMAL_STANDALONE_LIMITS_OPTION, "REQ-18",
     "^REQ18_NORMAL_LIMITS_(?:SCOPE_INVALID|TARGET_UNVERIFIED)$"),
])
@pytest.mark.parametrize("fault", ["vllm-release", "foreign-check", "callback-file", "false-option", "policy-values",
                                   "lab-target", "unbound", "short-window"])
@pytest.mark.usefixtures("absence_declared")
def test_absence_entries_refuse_before_any_request(tmp_path, executor_type, option, check_id, error, fault):
    changes = {"lab": True} if fault == "lab-target" else {}
    if fault == "short-window":
        changes["comparison_config"] = {"launch": {"max_model_len": 8}}
    if fault == "vllm-release":
        env, _, path = owned_target(tmp_path, "0.31.0", **changes)
    else:
        env, _, path = sglang_target(tmp_path, SGLANG[0], **changes)
    settings = {"target": str(path), option: fault != "false-option"}
    if fault == "callback-file":
        settings["manifest"] = str(path)
    values = {"unexpected": 1} if fault == "policy-values" else dict(REQ17_VALUES) if check_id == "REQ-17" else {}
    selected = PACK.checks["REQ-19" if fault == "foreign-check" else check_id]
    pin = None if fault == "unbound" else sha256_hex(path.read_bytes())
    executor = executor_type(settings, runner=_no_kubectl, expected_target_sha256=pin)
    with pytest.raises(ValueError, match=error):
        executor.run(selected, env, values, SGLangAdapter(), tmp_path / "work")
    assert not (tmp_path / "work").exists()


@pytest.mark.parametrize("version", SGLANG)
def test_req19_normal_entry_completes_on_sglang_with_the_declared_cause(tmp_path, version):
    from tests.test_kubernetes_normal_kernel_shape import _serve as kernel_serve

    requests = []
    server = kernel_serve("normal", requests, window=SGLANG_TOKENIZER_LIMIT)
    try:
        env, target, path = sglang_target(tmp_path, version, url=f"http://127.0.0.1:{server.server_port}")
        world = World(target)
        world.actual_probe = True
        executor = KubernetesNormalKernelShapeExecutor({NORMAL_KERNEL_SHAPE_OPTION: True, "target": str(path)},
                                                       runner=world.runner,
                                                       expected_target_sha256=sha256_hex(path.read_bytes()))
        draft = executor.run(PACK.checks["REQ-19"], env, {}, SGLangAdapter(), tmp_path / "work")
    finally:
        server.shutdown()
        server.server_close()
    assert draft.status == ExecStatus.COMPLETED and draft.abort_reason is None
    assert [path_ for path_, _ in requests] == ["/tokenize"] + ["/v1/completions"] * (len(LENGTHS) * REPEATS)
    _declared_cause_only(draft, "REQ-19")
    summary = json.loads(draft.artifacts[0].path.read_text())
    assert summary["gap"] == CAUSE and summary["engine_record_absence"]["cause"] == CAUSE
    assert summary["kernel_boundary_observed"] is False
    assert draft.config["engine_record_absence"] == CAUSE


def test_req19_vllm_output_keeps_the_unregistered_producer_gap(tmp_path):
    from guard.adapters.vllm import VllmAdapter
    from tests.test_kubernetes_normal_kernel_shape import _serve as kernel_serve

    requests = []
    server = kernel_serve("normal", requests)
    try:
        env, target, path = owned_target(tmp_path, "0.31.0", url=f"http://127.0.0.1:{server.server_port}")
        world = World(target)
        world.actual_probe = True
        executor = KubernetesNormalKernelShapeExecutor({NORMAL_KERNEL_SHAPE_OPTION: True, "target": str(path)},
                                                       runner=world.runner,
                                                       expected_target_sha256=sha256_hex(path.read_bytes()))
        draft = executor.run(PACK.checks["REQ-19"], env, {}, VllmAdapter(), tmp_path / "work")
    finally:
        server.shutdown()
        server.server_close()
    assert draft.status == ExecStatus.COMPLETED
    summary = json.loads(draft.artifacts[0].path.read_text())
    assert summary["gap"] == PRODUCER_GAP and "engine_record_absence" not in summary
    assert all(row.observations == {} and row.attempted is False for row in draft.challenges)
    assert set(draft.config) == {NORMAL_KERNEL_SHAPE_OPTION, "target_sha256"}


class AbsentStartupWorld(StartupWorld):
    """The startup fixture's owned Pod and log reads; probe execs reach the local HTTP server."""

    def runner(self, argv, **kwargs):
        if "exec" in argv and "--container=probe" in argv:
            return World.runner(self, argv, **kwargs)
        return super().runner(argv, **kwargs)


def _req20_absent(tmp_path, version, requests, fault=None):
    server = _serve(requests)
    try:
        env, target, path, initial = startup_inputs(tmp_path, "0.31.0")
        env = env.model_copy(update={"engine": env.engine.model_copy(update={"name": "sglang", "version": version})}).seal()
        target["environment_ref"] = env.ref().model_dump(mode="json")
        target["engine_kind"] = "sglang"
        target["observed_version"] = version
        target["engine"]["trusted_url"] = f"http://127.0.0.1:{server.server_port}"
        target["comparison_config"]["launch"]["max_model_len"] = 128
        world = AbsentStartupWorld(target, initial.adapter, False, None)
        world.actual_probe = True
        target["startup_log_prefix"] = capture_startup_log_prefix(target, env, runner=world.runner)
        assert world.log_calls == [65536] and not world.hash_calls
        world.log_calls.clear()
        world.fault = fault
        path.write_bytes(canonical_json(target))
        assert graph.declared_source_absence(env, SGLangAdapter())["cause"] == CAUSE
        executor = graph.KubernetesNormalGraphCaptureExecutor({graph.NORMAL_OPTION: True, "target": str(path)},
                                                              expected_target_sha256=sha256_hex(path.read_bytes()),
                                                              runner=world.runner)
        draft = executor.run(PACK.checks["REQ-20"], env, {}, SGLangAdapter(), tmp_path / "work")
    finally:
        server.shutdown()
        server.server_close()
    raw = draft.artifacts[0].path.read_text()
    return draft, json.loads(raw), raw, world


@pytest.mark.parametrize("version", SGLANG)
def test_req20_binds_the_boot_prefix_and_completes_with_the_source_contract_gap(tmp_path, version):
    requests = []
    draft, summary, raw, world = _req20_absent(tmp_path, version, requests)
    x, y = _cyclic(graph.ABSENCE_PROMPT_LENGTH), _cyclic(graph.ABSENCE_PROMPT_LENGTH, 1)
    assert requests == [("/tokenize", {"model": "fixture-model", "prompt": graph.ABSENCE_FIXTURE_PROMPT,
                                       "add_special_tokens": False})] + [
        ("/v1/completions", {"model": "fixture-model", "prompt": prompt, "max_tokens": graph.ABSENCE_MAX_TOKENS,
                             "temperature": 0}) for prompt in (x, y, x)]
    # The pinned boot prefix is re-read once; no installed source, launch or capture report is read.
    assert world.log_calls == [len(world.raw)] and not world.hash_calls

    assert draft.status == ExecStatus.COMPLETED and draft.abort_reason is None and not draft.cleanup_errors
    assert draft.data_origin == DataOrigin.EXAMPLE
    assert draft.normal_control.attempted is True and draft.normal_control.succeeded is None
    _declared_cause_only(draft, "REQ-20")
    assert PRIVATE not in raw and "EXAMPLE-unrelated-startup-text" not in raw
    assert summary["gap"] == graph.ABSENCE_GAP and summary["engine_record_absence"]["cause"] == CAUSE
    assert summary["boot_prefix_bound_before_after"] is True and summary["launch_verified"] is False
    assert summary["installed_source_sha256"] is None and summary["observation"] is None
    assert summary["capture_completion_call_linenumber"] is None and summary["missing"] == graph.ABSENCE_MISSING
    rows = summary["normal_requests"]["rows"]
    assert [row["input"] for row in rows] == list(graph.ABSENCE_SEQUENCE)
    assert all(row["shape_verified"] and row["api_completion_tokens"] == graph.ABSENCE_MAX_TOKENS for row in rows)
    assert summary["normal_requests"]["repeat_output_equal"] is True and summary["diagnostic_codes"] == []
    assert len(summary["conditions_sha256"]) == 64 and draft.comparability.config_sha256 == summary["conditions_sha256"]
    assert draft.config == {graph.NORMAL_OPTION: True, "target_sha256": summary["target_sha256"],
                            "engine_record_absence": CAUSE}


def test_req20_changed_boot_prefix_stops_before_any_request(tmp_path):
    requests = []
    draft, summary, _, world = _req20_absent(tmp_path, SGLANG[0], requests, fault="changed-prefix")
    assert requests == [] and not world.hash_calls
    assert draft.status == ExecStatus.ABORTED and draft.abort_reason == "REQ20_CAPTURE_PREFIX_UNVERIFIED"
    assert draft.data_origin == DataOrigin.EXAMPLE and draft.normal_control.attempted is False
    assert summary["gap"] == "REQ20_CAPTURE_PREFIX_UNVERIFIED" and summary["boot_prefix_bound_before_after"] is False
    _declared_cause_only(draft, "REQ-20")


# --- 2026-12-14: SGLang's `/tokenize` `max_model_len` is the tokenizer's own limit (campaign-b5fa15cf8ede). ---

def test_the_tokenize_window_meaning_is_release_data():
    from guard.adapters import engine_provider
    from guard.adapters.vllm_release_profiles import release_profile as vllm_profile

    for version in SGLANG:
        assert get_provider("sglang").release_profile(version)["http"]["tokenize_max_model_len"] == "tokenizer_model_max_length"
        assert get_provider("sglang").tokenize_reports_served_window(version) is False
    # vLLM reports its served window there: every reviewed release keeps the comparison.
    for version in ("0.30.0", "0.31.0", "0.32.0", "0.33.0"):
        assert vllm_profile(version) is not None and "tokenize_max_model_len" not in vllm_profile(version).get("http", {})
        assert get_provider("vllm").tokenize_reports_served_window(version) is True
    # A row without the field keeps the comparison; an unknown meaning is refused.
    provider = engine_provider.SglangProvider()
    provider.release_profile = lambda version: {"http": {}}
    assert provider.tokenize_reports_served_window("0.5.22") is True
    provider.release_profile = lambda version: None
    assert provider.tokenize_reports_served_window("9.9.9") is True
    for meaning in ("served_context_window",):
        provider.release_profile = lambda version, meaning=meaning: {"http": {"tokenize_max_model_len": meaning}}
        assert provider.tokenize_reports_served_window("0.5.22") is True
    for meaning in ("tokenizer", "", 32768, True):
        provider.release_profile = lambda version, meaning=meaning: {"http": {"tokenize_max_model_len": meaning}}
        with pytest.raises(ValueError, match="RELEASE_PROFILE_TOKENIZE_WINDOW_INVALID"):
            provider.tokenize_reports_served_window("0.5.22")


def test_window_reported_compares_only_a_served_window():
    check = engine_record_absence.window_reported
    assert check({"max_model_len": 128}, 128, True) and not check({"max_model_len": 32768}, 128, True)
    assert check({"max_model_len": 32768}, 128, False) and check({"max_model_len": 1}, 128, False)
    for value in (0, -1, None, "128", True, 1.0):
        assert not check({"max_model_len": value}, 128, False)
    assert not check({}, 128, False) and not check({}, 128, True)
    vllm_env = environment(engine={"name": "vllm", "version": "0.31.0"})
    assert engine_record_absence.served_window(vllm_env) is True
    for version in SGLANG:
        assert engine_record_absence.served_window(environment(engine={"name": "sglang", "version": version})) is False
    # An engine without a provider (the builders' default `engine-x`) keeps the comparison.
    assert engine_record_absence.served_window(environment()) is True


def test_req19_on_vllm_still_refuses_a_tokenize_window_other_than_the_launch_window(tmp_path):
    from guard.adapters.vllm import VllmAdapter
    from tests.test_kubernetes_normal_kernel_shape import _serve as kernel_serve

    requests = []
    server = kernel_serve("normal", requests, window=SGLANG_TOKENIZER_LIMIT)
    try:
        env, target, path = owned_target(tmp_path, "0.31.0", url=f"http://127.0.0.1:{server.server_port}")
        world = World(target)
        world.actual_probe = True
        executor = KubernetesNormalKernelShapeExecutor({NORMAL_KERNEL_SHAPE_OPTION: True, "target": str(path)},
                                                       runner=world.runner,
                                                       expected_target_sha256=sha256_hex(path.read_bytes()))
        draft = executor.run(PACK.checks["REQ-19"], env, {}, VllmAdapter(), tmp_path / "work")
    finally:
        server.shutdown()
        server.server_close()
    # The tokenizer answer is refused before any completion, as before the SGLang data field.
    assert env.engine.name == "vllm" and [path_ for path_, _ in requests] == ["/tokenize"]
    summary = json.loads(draft.artifacts[0].path.read_text())
    assert "REQ19_NORMAL_TOKENIZER_UNAVAILABLE" in summary["diagnostic_codes"]


@pytest.mark.parametrize("version", SGLANG)
def test_req09_normal_accepts_the_sglang_tokenizer_limit_and_sends_its_token_ids(tmp_path, version):
    from guard.executors.kubernetes_normal_token_input import KubernetesNormalTokenInputExecutor
    from tests.test_kubernetes_input_validation import NORMAL_INPUT_POLICY

    requests = []
    server = _serve(requests)
    try:
        env, target, path = sglang_target(tmp_path, version, url=f"http://127.0.0.1:{server.server_port}")
        world = World(target)
        world.actual_probe = True
        check = PACK.checks["REQ-09"]
        executor = KubernetesNormalTokenInputExecutor({"normal_token_input_only": True, "target": str(path)},
                                                      runner=world.runner,
                                                      expected_target_sha256=sha256_hex(path.read_bytes()))
        executor.validate_policy(check, NORMAL_INPUT_POLICY)
        draft = executor.run(check, env, dict(NORMAL_INPUT_POLICY), SGLangAdapter(), tmp_path / "work")
    finally:
        server.shutdown()
        server.server_close()
    # The tokenizer's 32768 is not compared with the launch window (128); its IDs go to one completion.
    assert [path_ for path_, _ in requests] == ["/tokenize", "/v1/completions"]
    assert requests[1][1]["prompt"] == FIXTURE and requests[1][1]["max_tokens"] == 1
    assert draft.status == ExecStatus.COMPLETED and draft.normal_control.succeeded is True
    summary = json.loads(draft.artifacts[0].path.read_text())
    assert summary["normal_completion_shape_verified"] is True and summary["tokenizer_count"] == len(FIXTURE)
