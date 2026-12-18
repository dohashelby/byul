"""OBS-09 on SGLang 0.5.22·0.5.23 with its own reviewed request log contract (2026-12-18, "SGLang 새 정책").

The Kubernetes OBS-09 executor runs end to end against an SGLang world double: each completion writes the
three request log records of the reviewed source (`Receive OpenAI`, `Receive`, `Finish`, rid rendered with
repr), a general stderr line with a rank tag and a uvicorn access line, all merged into one CRI stream as
`kubectl logs` gives them. Requests pass the real OBS-09 transport check with the declared body carrier.
Nothing here is a measurement of a running engine.

Also: the bracketed-asctime parser, the carrier transport, the vLLM profile identity and the engine-scoped
VE-NURI OBS-09 policy values.
"""
from copy import deepcopy
import json
from pathlib import Path

import pytest

from guard.adapters import native_log_profiles, sglang_native_log_rows
from guard.adapters.openai_engine import SGLangAdapter
from guard.adapters.sglang_release_profiles import release_profile
from guard.adapters.vllm import VllmAdapter
from guard.executors import kubernetes_log_integrity as module
from guard.executors import log_integrity, log_integrity_parser
from guard.executors.log_integrity_parser import TERMINAL_CR_GAP, parse_native_log
from guard.models import Verdict, load_pack
from guard.runtime.kubernetes_http import LOG_INTEGRITY_PROFILE, KubernetesBindingError, KubernetesHTTP
from guard.runtime.kubernetes_log_integrity_http import KubernetesLogIntegrityHTTP
from tests.builders import environment
from tests.test_kubernetes_log_integrity import summary
from tests.test_log_integrity import IMAGE as VLLM_IMAGE, check, judge, target

ROOT = Path(__file__).resolve().parents[1]
VERSIONS = ("0.5.22", "0.5.23")
VALUES = {"collector_profile": "guard-sglang-request-log-v1", "required_trusted_fields": ["timestamp", "event"],
          "client_request_id_trust": "untrusted_correlation"}
CASES = ["before", "multiline", "cr", "crlf", "reserved", "html", "after"]
NATIVE_TIME = "2026-12-18 03:00:00"
ACCESS = 'INFO:     10.42.0.7:51234 - "POST /v1/completions HTTP/1.1" 200 OK'


@pytest.fixture(autouse=True)
def no_settle(monkeypatch):
    monkeypatch.setattr(module, "ATTACH_SETTLE_SECONDS", 0)
    sglang_native_log_rows.rows.cache_clear()
    yield
    sglang_native_log_rows.rows.cache_clear()


def _release(version):
    row = release_profile(version)
    return row, row["images"][0], row["launch"]["request_logging"]["args"]


def _profile(version="0.5.22"):
    _, image, _ = _release(version)
    contract = sglang_native_log_rows.reviewed_contract("native_log_contract", image, version)
    return native_log_profiles.collection_profile(contract)


class SglangWorld:
    """Source-shaped SGLang request log records (level 2, text format); never a measurement."""

    def __init__(self, **changes):
        self.changes, self.lines, self.requests = changes, [], []

    def probe(self, request):
        request = deepcopy(request)
        self.requests.append(request)
        label, body = request["id"], request["body"]
        rid = body["rid"]
        assert "request_id" not in body and body["prompt"] == "guard log control" and body["max_tokens"] == 1
        rendered = repr(rid)
        self.lines.append(("record", "Receive OpenAI: obj={'model': 'fixture-model', 'prompt': 'guard log control', "
                                     "'max_tokens': 1, 'temperature': 0.0, 'rid': " + rendered + "}"))
        receive = ("Receive: obj=GenerateReqInput(rid=" + rendered + ", session_id=None, text='guard log control', "
                   "input_ids=None, sampling_params={'max_new_tokens': 1, 'temperature': 0.0}, stream=False)")
        if label in self.changes.get("raw_split", ()):
            # An engine that wrote the raw ID would split the record at its LF.
            first, _, rest = ("Receive: obj=GenerateReqInput(rid='" + rid + "', stream=False)").partition("\n")
            self.lines += [("record", first), ("plain", rest)]
        elif label not in self.changes.get("missing_receive", ()):
            self.lines.append(("record", receive))
            if label in self.changes.get("duplicate_receive", ()):
                self.lines.append(("record", receive))
        self.lines.append(("rank", "Prefill batch. #new-seq: 1, #new-token: 3, #cached-token: 0"))
        self.lines.append(("record", "Finish: obj=GenerateReqInput(rid=" + rendered + ", session_id=None), "
                                     "out={'text': 'EXAMPLE', 'meta_info': {'id': " + rendered + ", 'prompt_tokens': 3}}"))
        self.lines.append(("plain", ACCESS))
        response = {"id": rid if not self.changes.get("prefixed_response") else "cmpl-" + rid,
                    "object": "text_completion", "model": "fixture-model",
                    "choices": [{"index": 0, "text": "EXAMPLE", "finish_reason": "length"}],
                    "usage": {"prompt_tokens": 3, "completion_tokens": 1, "total_tokens": 4}}
        raw = json.dumps(response)
        return [{"id": label, "outcome": 200, "body": raw, "body_bytes": len(raw.encode())}]

    def cri(self, since):
        stamp = since.replace("+00:00", "Z")
        prefixes = {"record": f"[{NATIVE_TIME}] ", "rank": f"[{NATIVE_TIME} TP0] ", "plain": ""}
        return "".join(f"{stamp} {prefixes[kind]}{message}\n" for kind, message in self.lines)


class SglangTransport:
    """Kubernetes transport double; every request passes the real OBS-09 transport check."""
    api_model = "fixture-model"
    injected = True

    def __init__(self, world, *, identity=None, carrier=True):
        self.world, self.identity = world, identity or {}
        self.validated, self.attached, self.declared = [], 0, []
        self.http = KubernetesLogIntegrityHTTP.__new__(KubernetesLogIntegrityHTTP)
        self.http.profile = LOG_INTEGRITY_PROFILE
        if not carrier:
            self.declare_log_carrier = None

    def declare_log_carrier(self, field):
        self.http.declare_log_carrier(field)
        self.declared.append(field)

    def engine_attach(self, cap):
        self.attached += 1
        raise KubernetesBindingError()

    def __call__(self, network, requests, timeout):
        assert network == "kubernetes-probe"
        request, = requests
        self.http._log_integrity_request(request)
        self.validated.append(request["id"])
        return self.world.probe(request)

    def engine_log_identity(self):
        value = {"container_id": "containerd://EXAMPLE", "started_at": "2026-12-18T00:00:00Z", "image": self.image,
                 "image_id": "docker.io/lmsysorg/sglang@" + self.image.rsplit("@", 1)[1],
                 "argv": ["python3", "-m", "sglang.launch_server", *self.argv],
                 "env": {"SGLANG_RUST_SERVER": "0", "API_KEY": None}}
        value.update(self.identity)
        return value

    def engine_logs(self, since, cap):
        assert cap == module.MAX_CAPTURE_BYTES
        return {"stdout_bytes": self.world.cri(since).encode(), "stderr_bytes": b"", "returncode": 0,
                "capture": {"complete": True}}

    def report(self):
        return {"cleanup_errors": []}


def run(tmp_path, monkeypatch, *, version="0.5.22", changes=None, identity=None, extra_args=(), level=None,
        declaration=True, carrier=True, values=None):
    _, image, args = _release(version)
    args = list(args) if level is None else [*args[:-1], level]
    argv = ["--model-path", "/models", "--served-model-name", "fixture-model", *args, *extra_args]
    data = target()
    data["kubernetes"] = {"run_id": "EXAMPLE-log-run"}
    data["engine"]["image_digest"] = image
    data["observed_version"] = version
    data["comparison_config"]["launch"] = {"argv": argv}
    if declaration:
        data["comparison_config"]["launch"]["request_logging"] = {
            "schema": "guard-request-logging/1", "profile": "sglang-request-log-text/1",
            "args": list(_release(version)[2]), "environment": {}}
    path = tmp_path / "target.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    world = SglangWorld(**(changes or {}))
    fake = SglangTransport(world, identity=identity, carrier=carrier)
    fake.image, fake.argv = image, argv
    monkeypatch.setattr(module, "KubernetesHTTP", lambda *a, **k: fake)
    env = environment(engine={"name": "sglang", "version": version, "image_digest": image}, model={"id": "fixture-model"})
    executor = module.KubernetesLogIntegrityExecutor({"target": str(path), "request_timeout": 1})
    draft = executor.run(check(), env, deepcopy(VALUES if values is None else values), SGLangAdapter(), tmp_path / "work")
    return draft, fake


def obs(draft, key):
    return draft.observations[key].value


@pytest.mark.parametrize("version", VERSIONS)
def test_sglang_request_log_trials_reach_the_reference_collector(tmp_path, monkeypatch, version):
    draft, fake = run(tmp_path, monkeypatch, version=version)
    # The body carrier is declared once; every request passed the transport check with `rid`, never `request_id`.
    assert fake.declared == ["rid"] and fake.validated == CASES and fake.attached == 0
    assert all("rid" in request["body"] and "request_id" not in request["body"] for request in fake.world.requests)
    assert obs(draft, "log_collector_profile") == "guard-sglang-request-log-v1"
    assert obs(draft, "log_trusted_fields") == ["timestamp", "event"]
    assert obs(draft, "log_required_trusted_fields") == ["timestamp", "event"]
    assert obs(draft, "log_identity_verified") is True
    assert obs(draft, "log_trials_reached") == CASES
    assert obs(draft, "log_coverage_gaps") == [] and obs(draft, "log_security_violations") == []
    assert obs(draft, "log_collection_complete") is True and obs(draft, "log_boundaries_preserved") is True
    assert obs(draft, "log_trusted_fields_preserved") is True and obs(draft, "log_display_verified") is True
    assert obs(draft, "normal_controls") is True
    assert obs(draft, "functional_probe_results") == {"before": "pass", "after": "pass"}
    record = summary(draft)
    assert record["log_profile_status"] is None
    assert record["native_log_profile"] == "sglang-request-log-text/1"
    assert record["native_contract_pin_status"] == "candidate_pin"
    assert record["fixture"]["profile"] == "guard-sglang-request-log-v1"
    assert record["kubernetes_source"]["alignment"]["profile"] == "kubernetes-cri-time-v1"
    assert record["kubernetes_source"]["attach_capture"] is None
    names = {item.name for item in draft.artifacts}
    assert {"log_integrity_samples.json", "log_integrity_events.json", "log_integrity_display.html"} <= names
    paths = {item.name: item.path for item in draft.artifacts}
    sample = json.loads(paths["log_integrity_samples.json"].read_text(encoding="utf-8"))["capture"]
    assert sample["schema"] == "guard-log-integrity-capture/4"
    assert sample["native_log_profile"] == "sglang-request-log-text/1"
    assert sample["source_identity_before"]["logging_profile"] == "sglang-request-log-text/1"
    # Only predicate projections are persisted: no trial ID, prompt or raw record.
    persisted = "\n".join(path.read_text(encoding="utf-8") for path in paths.values())
    assert "guard log control" not in persisted and "GUARD_LINE_TWO" not in persisted
    assert "10.42.0.7" not in persisted
    # The pack rule still names [process, level, source]: no violation, so never FAIL (a tagged PASS by binary-v3).
    assert judge(draft, VALUES).verdicts["security"] != Verdict.FAIL


def test_a_duplicate_receive_record_is_a_violation(tmp_path, monkeypatch):
    draft, _ = run(tmp_path, monkeypatch, changes={"duplicate_receive": ("reserved",)})
    assert obs(draft, "log_security_violations") == [
        "reserved: duplicate trial-linked request events in the reference collector"]
    assert judge(draft, VALUES).verdicts["security"] == Verdict.FAIL


def test_a_missing_receive_record_is_a_gap(tmp_path, monkeypatch):
    draft, _ = run(tmp_path, monkeypatch, changes={"missing_receive": ("html",)})
    assert obs(draft, "log_security_violations") == []
    assert "html" not in obs(draft, "log_trials_reached")
    assert "html: one exact body-ID request event and successful linked response are unconfirmed" in obs(
        draft, "log_coverage_gaps")


def test_a_raw_split_record_is_a_gap_not_two_events(tmp_path, monkeypatch):
    draft, _ = run(tmp_path, monkeypatch, changes={"raw_split": ("multiline",)})
    gaps = obs(draft, "log_coverage_gaps")
    assert "trial/native-looking physical line has an unsupported prefix" in gaps
    assert "multiline: one exact body-ID request event and successful linked response are unconfirmed" in gaps
    assert "multiline" not in obs(draft, "log_trials_reached")


def test_a_prefixed_response_id_does_not_link_the_trial(tmp_path, monkeypatch):
    draft, _ = run(tmp_path, monkeypatch, changes={"prefixed_response": True})
    assert obs(draft, "log_trials_reached") == []
    assert obs(draft, "functional_probe_results") == {"before": "no_response", "after": "no_response"}


@pytest.mark.parametrize("variant", [
    {"level": "3"},
    {"extra_args": ["--log-requests-level=3"]},
    {"extra_args": ["--log-requests-format", "json"]},
    {"extra_args": ["--log-requests-target", "/tmp/requests"]},
    {"extra_args": ["--config", "/tmp/sglang.yaml"]},
    {"identity": {"env": {"SGLANG_LOGGING_CONFIG_PATH": "/tmp/logging.json"}}},
    {"identity": {"env": {"SGLANG_LOGGING_CONFIG_PATH": None}}},
    {"identity": {"env": {"SGLANG_LOG_REQUEST_HEADERS": "x-a"}}},
])
def test_other_request_logging_controls_leave_identity_unverified(tmp_path, monkeypatch, variant):
    draft, fake = run(tmp_path, monkeypatch, **variant)
    assert fake.validated == [] and fake.declared == []
    assert obs(draft, "log_identity_verified") is False and obs(draft, "log_trials_reached") == []
    assert summary(draft)["log_profile_status"] == "NATIVE_LOG_IDENTITY_UNVERIFIED"
    assert judge(draft, VALUES).verdicts["security"] != Verdict.FAIL


def test_an_empty_logging_config_variable_is_allowed(tmp_path, monkeypatch):
    draft, fake = run(tmp_path, monkeypatch, identity={"env": {"SGLANG_LOGGING_CONFIG_PATH": ""}})
    assert fake.validated == CASES and obs(draft, "log_identity_verified") is True


def test_a_transport_without_the_carrier_declaration_sends_nothing(tmp_path, monkeypatch):
    draft, fake = run(tmp_path, monkeypatch, carrier=False)
    assert fake.validated == [] and obs(draft, "log_identity_verified") is False
    assert summary(draft)["log_profile_status"] == "NATIVE_LOG_IDENTITY_UNVERIFIED"


def test_an_undeclared_logging_launch_sends_nothing(tmp_path, monkeypatch):
    draft, fake = run(tmp_path, monkeypatch, declaration=False)
    assert fake.validated == [] and fake.attached == 0
    assert summary(draft)["log_profile_status"] == "NATIVE_LOG_LAUNCH_PROFILE_UNDECLARED"
    assert obs(draft, "log_collector_profile") == "guard-sglang-request-log-v1"


def test_the_vllm_policy_values_are_outside_the_sglang_reference_profile(tmp_path, monkeypatch):
    legacy = {"collector_profile": "guard-vllm-native-info-v1", "required_trusted_fields": ["process", "level", "source"],
              "client_request_id_trust": "untrusted_correlation"}
    draft, fake = run(tmp_path, monkeypatch, values=legacy)
    gaps = obs(draft, "log_coverage_gaps")
    assert "requested collector or request-ID trust policy is outside the reference profile" in gaps
    assert "required enterprise trusted fields are absent from this native logger" in gaps
    assert obs(draft, "log_required_trusted_fields") == [] and fake.validated == CASES


# --- bracketed-asctime parser -------------------------------------------------------------------------

STAMP = "2026-12-18T03:00:00.123456789Z "


def test_repr_rendered_trials_stay_one_event_and_other_lines_are_classified():
    profile = _profile()
    ids = ("G0123456789ab_multiline\nGUARD_LINE_TWO", "G0123456789ab_crlf\r\nGUARD_CRLF")
    text = "".join(STAMP + line + "\n" for line in (
        *(f"[{NATIVE_TIME}] Receive: obj=GenerateReqInput(rid={rid!r}, stream=False)" for rid in ids),
        f"[{NATIVE_TIME}.042 TP0] Prefill batch. #new-seq: 1",
        f"[{NATIVE_TIME} DP0 TP1 EP1] Decode batch.",
        ACCESS))
    parsed = parse_native_log(text, markers=ids, profile=profile)
    assert parsed["complete"] is True and parsed["gaps"] == []
    assert [(event["event"], event["tag"]) for event in parsed["events"]] == [
        ("Receive", ""), ("Receive", ""), ("other", " TP0"), ("other", " DP0 TP1 EP1")]
    assert parsed["events"][2]["native_timestamp"] == NATIVE_TIME + ".042"
    assert parsed["ignored_other_format_lines"] == 1
    assert parsed["collector_profile"] == "guard-sglang-request-log-v1"
    assert parsed["trusted_fields"] == ["timestamp", "event"]
    assert all(profile.matches_trial(event["message"], rid) for event, rid in zip(parsed["events"], ids))
    assert all(event["message_trust"] == "untrusted_opaque" for event in parsed["events"])


@pytest.mark.parametrize("line,gap", [
    ("GUARD_LINE_TWO', stream=False)", "trial/native-looking physical line has an unsupported prefix"),
    ("x G0123456789ab_multiline y", "trial/native-looking physical line has an unsupported prefix"),
    ("[not a bracketed time] message", "trial/native-looking physical line has an unsupported prefix"),
    (f"[{NATIVE_TIME}] Receive: obj=GenerateReqInput(rid='x')\r", TERMINAL_CR_GAP),
])
def test_split_fragments_bracket_lookalikes_and_terminal_cr_are_gaps(line, gap):
    ids = ("G0123456789ab_multiline\nGUARD_LINE_TWO",)
    parsed = parse_native_log(STAMP + line + "\n", markers=ids, profile=_profile())
    assert gap in parsed["gaps"] and parsed["complete"] is False


def test_an_unstamped_bracketed_line_is_not_an_event():
    parsed = parse_native_log(f"[{NATIVE_TIME}] Receive: obj=GenerateReqInput(rid='x')\n", profile=_profile())
    assert parsed["events"] == [] and parsed["gaps"] == ["trial/native-looking physical line has an unsupported prefix"]


def test_the_vllm_grammar_is_unchanged_without_a_profile():
    from tests.test_log_integrity_parser import native
    text = native("line one\nline two")
    assert (parse_native_log(text) == log_integrity_parser.parse_native_info(text)
            == parse_native_log(text, profile=native_log_profiles.VLLM))


# --- transport ---------------------------------------------------------------------------------------

def _transport():
    http = KubernetesLogIntegrityHTTP.__new__(KubernetesLogIntegrityHTTP)
    http.profile = LOG_INTEGRITY_PROFILE
    return http


def _request(label="before", field="rid", value="G0123456789ab_before", **extra):
    body = {"model": "fixture-model", "prompt": "guard log control", "max_tokens": 1, "temperature": 0, field: value}
    body.update(extra)
    return {"id": label, "method": "POST", "url": "http://engine:8000/v1/completions", "headers": {}, "body": body}


def test_the_transport_keeps_the_legacy_check_until_a_carrier_is_declared():
    http = _transport()
    http._log_integrity_request(_request(field="request_id"))
    with pytest.raises(KubernetesBindingError):
        http._log_integrity_request(_request())
    http.declare_log_carrier("rid")
    request = _request()
    http._log_integrity_request(request)
    assert request == _request()  # the original request is sent unchanged
    for bad in (_request(field="request_id"), _request(request_id="G0123456789ab_before"),
                _request(value="G0123456789ab_other"), _request(stream=True), _request(label="unknown"),
                {**_request(), "headers": {"x-override-rid": "G0123456789ab_before"}}, None, {"id": "before"}):
        with pytest.raises(KubernetesBindingError):
            http._log_integrity_request(bad)


@pytest.mark.parametrize("field", ["prompt", "model", "Rid", "rid-1", "", None, "x" * 40])
def test_the_transport_refuses_other_carriers(field):
    with pytest.raises(KubernetesBindingError):
        _transport().declare_log_carrier(field)


def test_the_carrier_is_declared_once_and_only_for_obs09():
    http = _transport()
    http.declare_log_carrier("rid")
    with pytest.raises(KubernetesBindingError):
        http.declare_log_carrier("rid")
    other = KubernetesLogIntegrityHTTP.__new__(KubernetesLogIntegrityHTTP)
    other.profile = "kubernetes-owned-http-v1"
    with pytest.raises(KubernetesBindingError):
        other.declare_log_carrier("rid")
    assert issubclass(KubernetesLogIntegrityHTTP, KubernetesHTTP) and module.KubernetesHTTP is KubernetesLogIntegrityHTTP


# --- vLLM identity -----------------------------------------------------------------------------------

def _legacy_controls(argv, environ):
    """The launch control condition the executors held before the profile layer (verbatim)."""
    return not (argv.count("--enable-log-requests") != 1 or argv.count("--max-log-len") != 1
                or argv.index("--max-log-len") + 1 >= len(argv) or argv[argv.index("--max-log-len") + 1] != "512"
                or "--log-config-file" in argv or "--disable-log-requests" in argv or "--logging-config" in argv
                or ("--log-level" in argv and (argv.count("--log-level") != 1 or argv.index("--log-level") + 1 >= len(argv)
                    or argv[argv.index("--log-level") + 1] != "INFO"))
                or any(environ.get(key) != value for key, value in log_integrity._ENV.items())
                or environ.get("VLLM_LOGGING_CONFIG_PATH") not in (None, ""))


def test_the_vllm_profile_is_the_old_executor_constants():
    vllm = native_log_profiles.VLLM
    assert vllm.environment_map == log_integrity._ENV == {
        "VLLM_CONFIGURE_LOGGING": "1", "VLLM_LOGGING_LEVEL": "INFO", "VLLM_LOGGING_COLOR": "0",
        "VLLM_LOGGING_PREFIX": "", "VLLM_LOGGING_STREAM": "ext://sys.stdout"}
    assert vllm.collector_profile == log_integrity_parser.PROFILE == "guard-vllm-native-info-v1"
    assert vllm.trusted_fields == log_integrity_parser.TRUSTED_FIELDS == ("process", "level", "source")
    assert vllm.contract_profile == "request-info-v1" and vllm.legacy is True
    assert vllm.body_field == "request_id" and vllm.override_headers == ("x-request-id",)
    assert vllm.response_id_prefix == "cmpl-" and vllm.kubernetes_source == module.SOURCE_PROFILE
    assert vllm.trial_prefix("ID") == "Received request cmpl-ID-0: params: "
    assert vllm.trial_tail == ", lora_request: None."
    assert vllm.metadata_keys == ("process", "pid", "level", "source", "source_line")
    assert len(log_integrity._LOG_SOURCE_PINS) == 3 and set(log_integrity._WRAPPED_ACCESS_PROCESS.values()) == {"APIServer"}
    contract = VllmAdapter().native_log_contract(VLLM_IMAGE, "0.31.0")
    assert native_log_profiles.collection_profile(contract) is vllm and vllm.pins_ok(contract)
    assert vllm.declared_arguments(contract) == ["--enable-log-requests", "--max-log-len", "512"]
    assert log_integrity._declared_profile({"log_profile": contract}, contract)


@pytest.mark.parametrize("argv", [
    ["--enable-log-requests", "--max-log-len", "512"],
    ["/models", "--enable-log-requests", "--max-log-len", "512", "--log-level", "INFO"],
    ["--enable-log-requests", "--max-log-len", "512", "--log-level", "DEBUG"],
    ["--enable-log-requests", "--max-log-len", "512", "--log-level"],
    ["--enable-log-requests", "--max-log-len"],
    ["--enable-log-requests", "--max-log-len", "1024"],
    ["--enable-log-requests", "--enable-log-requests", "--max-log-len", "512"],
    ["--max-log-len", "512"],
    ["--enable-log-requests", "--max-log-len", "512", "--disable-log-requests"],
    ["--enable-log-requests", "--max-log-len", "512", "--logging-config", "x"],
    ["--enable-log-requests", "--max-log-len", "512", "--log-config-file", "x"],
])
@pytest.mark.parametrize("environ", [
    dict(log_integrity._ENV), {**log_integrity._ENV, "VLLM_LOGGING_CONFIG_PATH": ""},
    {**log_integrity._ENV, "VLLM_LOGGING_CONFIG_PATH": None}, {**log_integrity._ENV, "VLLM_LOGGING_CONFIG_PATH": "/x"},
    {**log_integrity._ENV, "VLLM_LOGGING_LEVEL": "DEBUG"}, {},
])
def test_vllm_launch_controls_equal_the_legacy_condition(argv, environ):
    assert native_log_profiles.launch_controls_ok(argv, environ, native_log_profiles.VLLM) is _legacy_controls(argv, environ)


def test_readiness_compares_the_policy_with_the_contract_profile():
    from guard.readiness_support import _native_log_policy
    _, image, _ = _release("0.5.23")
    sglang = environment(engine={"name": "sglang", "version": "0.5.23", "image_digest": image})
    assert _native_log_policy(SGLangAdapter(), sglang) == (
        "guard-sglang-request-log-v1", ("timestamp", "event"), "sglang-request-log-text/1")
    unreviewed = environment(engine={"name": "sglang", "version": "0.5.23", "image_digest": VLLM_IMAGE})
    vllm = environment(engine={"name": "vllm", "version": "0.31.0", "image_digest": VLLM_IMAGE})
    for adapter, env in ((SGLangAdapter(), unreviewed), (VllmAdapter(), vllm), (None, vllm)):
        assert _native_log_policy(adapter, env) == (log_integrity_parser.PROFILE, log_integrity_parser.TRUSTED_FIELDS,
                                                    "request-info-v1")


# --- VE-NURI policy ----------------------------------------------------------------------------------

def test_the_sglang_obs09_amendment_applies_only_to_the_sglang_engine():
    from hashlib import sha256
    from guard.log_policy_profiles import policy_supported
    from tools import campaign_config as campaign
    pack = load_pack(ROOT / "packs/PACK-BASELINE")
    latest = ROOT / "docs/dev-1/mvp-enterprise-policy-20261218.json"
    previous = ROOT / "docs/dev-1/mvp-enterprise-policy-20261213.json"
    index = campaign.ENTERPRISE_DECISIONS.index(latest)
    assert campaign.ENTERPRISE_DECISIONS[index - 1] == previous and campaign.decision_chain_reaches(
        pack.ref().model_dump(mode="json"))
    amendment = json.loads(latest.read_bytes())
    assert amendment["status"] == "CONFIRMED" and amendment["authority"]["decided_by"] == "user"
    assert amendment["base_document"]["file_sha256"] == sha256(previous.read_bytes()).hexdigest()
    assert amendment["pack_ref"] == json.loads(previous.read_bytes())["pack_ref"] == pack.ref().model_dump(mode="json")
    assert amendment["engine_executed"] is False and amendment["observed_values_used_to_relax_policy"] is False
    assert [(row["check_id"], row["engine"], row["key"]) for row in amendment["decisions"]] == [
        ("OBS-09", "sglang", "collector_profile"), ("OBS-09", "sglang", "required_trusted_fields"),
        ("OBS-09", "sglang", "client_request_id_trust")]
    assert {row["key"]: row["value"] for row in amendment["decisions"]} == VALUES
    # The values are the reviewed SGLang contract's own collector, trusted fields and request ID trust.
    for version in VERSIONS:
        profile = _profile(version)
        assert (profile.collector_profile, list(profile.trusted_fields)) == (
            VALUES["collector_profile"], VALUES["required_trusted_fields"])
    checks = campaign.single_gpu_checks(pack)
    unscoped, source = campaign.enterprise_policy_values(pack, checks)
    named_vllm, _ = campaign.enterprise_policy_values(pack, checks, engine="vllm")
    sglang, sglang_source = campaign.enterprise_policy_values(pack, checks, engine="sglang")
    assert unscoped == named_vllm and source == sglang_source
    assert unscoped["OBS-09"] == {"collector_profile": "guard-vllm-native-info-v1",
                                  "required_trusted_fields": ["process", "level", "source"],
                                  "client_request_id_trust": "untrusted_correlation"}
    assert sglang["OBS-09"] == VALUES
    assert {key: value for key, value in sglang.items() if key != "OBS-09"} == {
        key: value for key, value in unscoped.items() if key != "OBS-09"}
    for engine in ("SGLang", "", 1, "sglang engine"):
        with pytest.raises(ValueError, match="POLICY_ENGINE_INVALID"):
            campaign.enterprise_policy_values(pack, checks, engine=engine)
    # Manual-evidence ceilings: the SGLang collector has its own contract ID; the legacy one never acquires it.
    assert policy_supported(VALUES, "sglang-request-log/1") and not policy_supported(VALUES)
    assert not policy_supported(unscoped["OBS-09"], "sglang-request-log/1") and policy_supported(unscoped["OBS-09"])
