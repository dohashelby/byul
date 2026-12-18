"""Engine-neutral callback cohort (2026-12-18, SGLang REQ-17·REQ-18): projection, executor bodies, prepared sessions.

The projections read engine-neutral rows (`guard-engine-callback-neutral/1`) from an engine adapter; the vLLM
path keeps its raw rows, its request bodies and its prepared session exactly. EXAMPLE values only: fake
transports return synthesized rows, no engine, cluster or GPU runs.
"""
from __future__ import annotations

import ast
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from guard.adapters import engine_profiles
from guard.adapters import sglang_engine_callback_rows as rows
from guard.adapters import sglang_engine_callback_sensor as sglang_sensor
from guard.adapters import vllm_engine_callback_sensor as vllm_sensor
from guard.adapters.engine_provider import get_provider
from guard.adapters.sglang_release_profiles import callback_overlay, lifecycle_overlay, release_profile
from guard.collectors import engine_callbacks
from guard.executors import engine_callback_projection as projection, engine_sensor
from guard.models import DataOrigin, Environment, ExecStatus, canonical_json, sha256_hex
from tests.builders import baseline_pack

SECRET = bytes(range(32))
TAGS = {case: "byul-cb-" + str(index) * 32 for index, case in enumerate(("s1", "s2", "r", "b"), 1)}
CASES = [{"case_id": "s1", "role": "standalone", "prompt": "x", "max_tokens": 4},
         {"case_id": "s2", "role": "standalone", "prompt": "x", "max_tokens": 4},
         {"case_id": "r", "role": "restricted", "prompt": "x", "max_tokens": 4, "allowed_token_ids": [5]},
         {"case_id": "b", "role": "reused", "prompt": "x", "max_tokens": 4}]
PROCESS = "e" * 64
VERSIONS = ("0.5.22", "0.5.23")
ENGINE_CALLBACK_HTTP = "kubernetes-owned-engine-callback-http-v1"


def _digest(case):
    return projection.tag_digest(SECRET, TAGS[case])


def assign(case, slot, *, restricted=False, process=PROCESS):
    return {"schema": projection.NEUTRAL_SCHEMA, "kind": "slot_assign", "process_sha256": process,
            "request_sha256": _digest(case), "slot": slot, "restricted": restricted, "slot_unit": rows.SLOT_UNIT}


def state(case, slot, *, in_use=False, restricted=False, peers=False, process=PROCESS):
    return {"schema": projection.NEUTRAL_SCHEMA, "kind": "sampler_state", "process_sha256": process,
            "request_sha256": _digest(case), "slot": slot, "restricted": restricted, "batch_restriction_in_use": in_use,
            "batch_peers_restricted": peers, "sampler_state_unit": rows.SAMPLER_STATE_UNIT}


def lookup(case, tokens, *, salt=None, process=PROCESS):
    return {"schema": projection.NEUTRAL_SCHEMA, "kind": "prefix_lookup", "process_sha256": process,
            "request_sha256": _digest(case), "tokens": tokens, "salt_sha256": salt}


def reused_slot_rows(*, b_slot=1, b_process=PROCESS, r_restricted=True, b_state=True, **state_options):
    neutral = [assign("s1", 1), state("s1", 1), assign("s2", 1), state("s2", 1),
               assign("r", 1, restricted=r_restricted), state("r", 1, in_use=r_restricted, restricted=r_restricted),
               assign("b", b_slot, process=b_process)]
    if b_state:
        neutral.append(state("b", b_slot, process=b_process, **state_options))
    return neutral


def slot(outputs, neutral):
    return projection.project_neutral_slot(CASES, outputs, neutral, SECRET, TAGS)


SAME = {"s1": "o", "s2": "o", "b": "o"}


# --- REQ-18 over neutral rows: the `project_slot` question and codes ------------------------------------


def test_a_reused_slot_with_the_standalone_output_completes_the_scope():
    result = slot(SAME, reused_slot_rows())
    assert result["rows"] == [{"slot_reused": True, "output_matches_standalone": True, "sampler_state_observed": True,
                               "stale_restriction_at_sampling": False}]
    assert result["violation"] is False and result["full_scope"] is True and result["missing"] == []
    assert (result["slot_unit"], result["sampler_state_unit"]) == (rows.SLOT_UNIT, rows.SAMPLER_STATE_UNIT)
    assert result["runner"] == "engine_neutral"


def test_a_reused_slot_with_a_changed_output_is_a_violation():
    result = slot({**SAME, "b": "other"}, reused_slot_rows())
    assert result["violation"] is True and result["full_scope"] is False


@pytest.mark.parametrize("change", [{"b_slot": 2}, {"b_process": "f" * 64}, {"r_restricted": False}])
def test_no_reuse_proves_nothing(change):
    result = slot({**SAME, "b": "other"}, reused_slot_rows(**change))
    assert result["rows"][0]["slot_reused"] is False
    assert result["violation"] is None and "slot_reuse_not_observed" in result["missing"]


def test_the_reused_request_assigned_before_the_restricted_one_is_no_reuse():
    neutral = [assign("b", 1), state("b", 1), assign("r", 1, restricted=True), assign("s1", 1), assign("s2", 1)]
    result = slot({**SAME, "b": "other"}, neutral)
    assert result["rows"][0]["slot_reused"] is False and result["violation"] is None


def test_a_stale_restriction_at_sampling_is_a_violation_even_with_the_standalone_output():
    result = slot(SAME, reused_slot_rows(in_use=True))
    assert result["rows"][0]["stale_restriction_at_sampling"] is True and result["violation"] is True


def test_a_restricted_batch_peer_leaves_the_sampler_state_undecided():
    result = slot(SAME, reused_slot_rows(in_use=True, peers=True))
    assert result["rows"][0]["stale_restriction_at_sampling"] is None
    assert result["violation"] is None and result["missing"] == ["sampler_state_restriction_undecided"]


def test_a_missing_sampler_state_keeps_the_scope_open():
    result = slot(SAME, reused_slot_rows(b_state=False))
    assert result["rows"][0]["sampler_state_observed"] is False
    assert result["violation"] is None and result["missing"] == ["sampler_state_not_observed"]
    # A changed output on a reused slot stays a violation without the sampler state.
    assert slot({**SAME, "b": "other"}, reused_slot_rows(b_state=False))["violation"] is True


def test_a_nondeterministic_standalone_control_condemns_nothing():
    result = slot({"s1": "o", "s2": "p", "b": "other"}, reused_slot_rows())
    assert result["violation"] is None and "standalone_control_not_deterministic" in result["missing"]
    # A stale restriction is a direct violation, independent of the output control.
    assert slot({"s1": "o", "s2": "p", "b": "other"}, reused_slot_rows(in_use=True))["violation"] is True


def test_an_ambiguous_assignment_is_not_bound():
    neutral = reused_slot_rows() + [assign("b", 1)]
    result = slot(SAME, neutral)
    assert result["rows"][0]["slot_reused"] is None and "slot_batch_process_binding_unavailable" in result["missing"]


def test_rows_of_another_schema_or_without_digests_are_ignored():
    neutral = [{**row, "schema": "other/1"} for row in reused_slot_rows()]
    assert slot(SAME, neutral)["rows"][0]["slot_reused"] is None
    neutral = [{**row, "process_sha256": None} for row in reused_slot_rows()]
    assert slot(SAME, neutral)["violation"] is None


def test_prefix_lookups_keep_the_computed_rows_shape_and_name_their_processes():
    neutral = [lookup("s1", 0, salt="a" * 64), lookup("b", 64, salt="b" * 64, process="f" * 64),
               {**lookup("r", 16), "schema": "other/1"}, {**lookup("s2", -1)}]
    found = projection.neutral_computed_rows(neutral, SECRET, TAGS)
    assert found == {"s1": [{"tokens": 0, "hashes": None, "salt": "a" * 64, "media": None}],
                     "b": [{"tokens": 64, "hashes": None, "salt": "b" * 64, "media": None}]}
    assert projection.lookup_actors(neutral, SECRET, TAGS) == sorted([PROCESS, "f" * 64])
    # The timing projection reads them exactly like the vLLM rows.
    assert projection._hit(found, {"case_id": "b"}) is True and projection._hit(found, {"case_id": "s1"}) is False


# --- The executor: bodies, the neutral path and its refusals ---------------------------------------------


def _pins(version):
    row = rows.row(version)
    return {point: row["source_sha256"][name] for point, name in sglang_sensor.point_modules(row).items()}


class SglangTransport:
    """An SGLang engine as its callback observer records it: serial requests, LIFO rows, one prefill batch each."""
    api_model = "EXAMPLE-model"
    process_observation_origin = "EXAMPLE"
    endpoint = SimpleNamespace(scheme="http", netloc="engine:8000")

    def __init__(self, secret, *, outputs, stale=(), version="0.5.22"):
        self.secret, self.outputs, self.stale, self.pins = secret, outputs, set(stale), _pins(version)
        self.free, self.events, self.requests, self.calls = [1, 2, 3], [], [], 0

    def _row(self, point, phase, fields):
        self.calls += 1
        row = {"schema": sglang_sensor.OBSERVER_SCHEMA, "session_sha256": "d" * 64, "process_sha256": PROCESS,
               "call_sha256": f"{self.calls:064x}", "parent_call_sha256": None, "point": point,
               "source_file_sha256": self.pins[point], "entry_code_sha256": "c" * 64, "entry_qualified_before": True,
               "phase": phase, "fields": fields}
        if phase != "CALL":
            row["entry_qualified_after"] = True
        self.events.append(row)

    def __call__(self, network, batch, timeout):
        request, = batch
        self.requests.append(request)
        body = request["body"]
        digest = projection.tag_digest(self.secret, body["rid"])
        restricted = bool(body.get("logit_bias"))
        slot = self.free.pop()
        self._row(sglang_sensor.MATCH, "RETURN", {"request_sha256": digest, "request_cache_salt_sha256": None,
                                                  "device_prefix_tokens": 0, "host_hit_tokens": 0})
        self._row(sglang_sensor.ALLOC, "RETURN", {"native_request_sha256": [digest], "assigned": [
            {"request_sha256": digest, "slot": slot, "new": True, "restricted": restricted}]})
        self._row(sglang_sensor.EXTEND, "RETURN", {"native_request_sha256": [digest], "batch": [
            {"request_sha256": digest, "slot": slot, "restricted": restricted}],
            "batch_restriction_in_use": restricted or request["id"] in self.stale})
        self._row(sglang_sensor.FREE, "CALL", {"request_sha256": digest, "slot": slot})
        self.free.append(slot)
        content = self.outputs.get(request["id"], "same")
        return [{"outcome": 200, "capture_complete": True, "elapsed_ms": 5,
                 "body": json.dumps({"choices": [{"message": {"content": content}}]})}]

    def engine_callback_events(self, session):
        return {"events": list(self.events), "truncated": False}


class RecordingTransport(SglangTransport):
    """Records the bodies only (the vLLM sensor's own rows are not synthesized here)."""

    def __call__(self, network, batch, timeout):
        self.requests.extend(batch)
        return [{"outcome": 200, "capture_complete": True, "elapsed_ms": 5,
                 "body": json.dumps({"choices": [{"message": {"content": "same"}}]})}]


def _env(engine, version):
    return Environment(id="ENV-CALLBACK-NEUTRAL-EXAMPLE", data_origin=DataOrigin.EXAMPLE,
                       engine={"name": engine, "version": version}).seal()


def _check(check_id):
    check = baseline_pack().checks[check_id].model_copy(deep=True)
    check.executor = "engine_sensor"
    check.collection_profile = engine_sensor.PROFILES[check_id]
    return check


def _session(root, profile, version):
    if profile is None:
        return engine_callbacks.prepare_assets(root / "assets")
    return engine_callbacks.prepare_assets(root / "assets", profile=profile, release=version)


def _run(root, env, prepared, transport, check_id="REQ-18", *, cases=CASES):
    target = {"kubernetes": {}, "lab": True}
    manifest = {"schema": projection.SCHEMA, "session": prepared["session"],
                "target_sha256": sha256_hex(canonical_json(target)),
                "environment_ref": env.ref().model_dump(mode="json"), "cases": cases}
    (root / "target.json").write_bytes(canonical_json(target))
    (root / "manifest.json").write_bytes(canonical_json(manifest))
    executor = engine_sensor.EngineSensorExecutor({"target": str(root / "target.json"),
                                                   "prepared": str(root / "assets/manifest.json"),
                                                   "manifest": str(root / "manifest.json")})
    executor.transport = transport
    values = {"sensor_environment_sha256": env.ref().sha256, "sensor_target_sha256": sha256_hex(canonical_json(target)),
              "sensor_prepared_sha256": sha256_hex(canonical_json(prepared)),
              "sensor_manifest_sha256": sha256_hex(canonical_json(manifest))}
    return executor.run(_check(check_id), env, values, None, root / "work")


@pytest.mark.parametrize("version", VERSIONS)
def test_the_sglang_session_tags_the_body_and_reads_the_neutral_rows(tmp_path, version):
    prepared = _session(tmp_path, sglang_sensor.PROFILE, version)
    transport = SglangTransport(engine_callbacks.load_secret(tmp_path / "assets"), outputs={}, version=version)
    draft = _run(tmp_path, _env("sglang", version), prepared, transport)
    barrier, *requests = transport.requests
    # The tag goes into the body field the engine keeps as its request id, besides X-Request-Id.
    assert barrier["id"] == "cb-9999" and barrier["body"]["rid"] == barrier["headers"]["X-Request-Id"]
    assert all(request["body"]["rid"] == request["headers"]["X-Request-Id"] for request in requests)
    restricted = requests[2]["body"]
    # The case's allowed token IDs as the engine's own per-request restriction (a logit bias, not a mask).
    assert restricted["logit_bias"] == {"5": 100.0} and "allowed_token_ids" not in restricted
    assert all("logit_bias" not in request["body"] for index, request in enumerate(requests) if index != 2)
    assert draft.status == ExecStatus.COMPLETED and draft.abort_reason is None
    assert draft.observations["engine_sensor_violation"].value is False
    assert draft.observations["engine_sensor_violation"].collected is True
    assert draft.observations["engine_sensor_full_scope"].value is True
    facts = json.loads(draft.artifacts[0].path.read_text())["safe_facts"]
    assert facts["runner"] == "engine_neutral" and facts["slot_unit"] == rows.SLOT_UNIT
    assert facts["request_carrier"] == rows.row(version)["request_carrier"]


def test_a_stale_restriction_in_the_sglang_records_is_reported(tmp_path):
    prepared = _session(tmp_path, sglang_sensor.PROFILE, "0.5.23")
    transport = SglangTransport(engine_callbacks.load_secret(tmp_path / "assets"), outputs={}, stale={"cb-3"},
                                version="0.5.23")
    draft = _run(tmp_path, _env("sglang", "0.5.23"), prepared, transport)
    assert draft.observations["engine_sensor_violation"].value is True


def test_the_vllm_session_keeps_its_bodies_and_raw_rows(tmp_path):
    env = _env("vllm", "0.31.0")
    prepared = _session(tmp_path, None, None)
    transport = RecordingTransport(engine_callbacks.load_secret(tmp_path / "assets"), outputs={})
    draft = _run(tmp_path, env, prepared, transport)
    barrier, *requests = transport.requests
    assert set(barrier["body"]) == {"model", "messages", "max_tokens", "stream", "temperature"}
    assert all("rid" not in request["body"] and "logit_bias" not in request["body"] for request in requests)
    assert requests[2]["body"]["allowed_token_ids"] == [5]
    payload = json.loads(draft.artifacts[0].path.read_text())
    assert "request_carrier" not in payload["safe_facts"] and payload["safe_facts"]["runner"] in ("v1", "v2")
    fixture = {"schema": "guard-native-trials/1", "check": "REQ-18", "cases": CASES, "reference_outputs": None,
               "lab_contexts": None}
    assert draft.comparability.fixture_sha256 == sha256_hex(canonical_json(fixture))


@pytest.mark.parametrize(("engine", "version", "profile"), [("sglang", "0.5.22", None),
                                                            ("vllm", "0.31.0", sglang_sensor.PROFILE)])
def test_a_session_of_the_other_engine_is_refused(tmp_path, engine, version, profile):
    prepared = _session(tmp_path, profile, "0.5.22")
    transport = RecordingTransport(engine_callbacks.load_secret(tmp_path / "assets"), outputs={})
    with pytest.raises(ValueError, match="^ENGINE_SENSOR_NATIVE_CONFIGURATION_INVALID$"):
        _run(tmp_path, _env(engine, version), prepared, transport)
    assert transport.requests == []


@pytest.mark.parametrize("check_id", ["REQ-15", "REQ-19"])
def test_the_sglang_session_serves_only_its_checks(tmp_path, check_id):
    prepared = _session(tmp_path, sglang_sensor.PROFILE, "0.5.22")
    transport = RecordingTransport(engine_callbacks.load_secret(tmp_path / "assets"), outputs={})
    with pytest.raises(ValueError, match="^ENGINE_SENSOR_CALLBACK_CHECK_UNSUPPORTED$"):
        _run(tmp_path, _env("sglang", "0.5.22"), prepared, transport, check_id,
             cases=[{"case_id": "x", "role": "normal", "prompt": "x"}])
    assert transport.requests == []


def test_an_unreviewed_sglang_release_has_no_callback_capability():
    for check_id in ("REQ-17", "REQ-18"):
        state = engine_sensor.native_capability(check_id, _env("sglang", "0.5.21"))
        assert state["implemented"] is False and state["reason"] == "ENGINE_SENSOR_PROFILE_UNREVIEWED"
        assert engine_sensor.native_capability(check_id, _env("sglang", "0.5.22"))["implemented"] is True
    # vLLM keeps its native lifecycle feature for the same checks.
    assert engine_sensor.native_capability("REQ-18", _env("vllm", "0.31.0"))["implemented"] is True


# --- Catalog, release rows and the provider ------------------------------------------------------------


def test_the_callback_transport_takes_the_cohort_feature_only_where_the_primary_one_is_absent():
    for version in VERSIONS:
        assert not engine_profiles.supports("sglang", version, "native_lifecycle")
        assert engine_profiles.require_transport("sglang", version, ENGINE_CALLBACK_HTTP).profile == \
            "sglang-stock-callback-overlay/1"
        assert engine_profiles.supports("sglang", version, sglang_sensor.PROFILE)
        # Another native_lifecycle transport gets no alternate.
        with pytest.raises(ValueError, match="^PROFILE_UNREVIEWED$"):
            engine_profiles.require_transport("sglang", version, "kubernetes-owned-usage-control-http-v1")
    vllm = engine_profiles.require_transport("vllm", "0.31.0", ENGINE_CALLBACK_HTTP)
    assert vllm == engine_profiles.require("vllm", "0.31.0", "native_lifecycle")
    assert not engine_profiles.supports("vllm", "0.31.0", "engine_callback_cohort")
    with pytest.raises(ValueError, match="^PROFILE_UNREVIEWED$"):
        engine_profiles.require_transport("sglang", "0.5.21", ENGINE_CALLBACK_HTTP)


def test_the_release_rows_name_the_callback_overlay_and_keep_req19_req20_declared():
    provider = get_provider("sglang")
    for version in VERSIONS:
        assert callback_overlay(version) == provider.callback_overlay(version) == {
            "profile": sglang_sensor.PROFILE, "checks": ["REQ-17", "REQ-18"]}
        assert provider.engine_record_absence(version, "engine_sensor")["checks"] == ["REQ-19", "REQ-20"]
        assert not set(lifecycle_overlay(version)["checks"]) & set(callback_overlay(version)["checks"])
    assert get_provider("vllm").callback_overlay("0.31.0") is None
    assert callback_overlay("0.5.21") is None


@pytest.mark.parametrize("damage", ["shape", "declared", "alone", "overlap"])
def test_a_malformed_callback_overlay_refuses_the_admission(monkeypatch, damage):
    from copy import deepcopy
    from guard.adapters import sglang_release_profiles as profiles
    row = deepcopy(release_profile("0.5.22"))
    admission = row["stock_campaign"]
    if damage == "shape":
        admission["callback_overlay"] = {"profile": sglang_sensor.PROFILE, "checks": "REQ-17"}
    elif damage == "declared":
        admission["engine_records"]["engine_sensor"]["checks"].append("REQ-17")
    elif damage == "alone":
        del admission["lifecycle_overlay"]
    else:
        admission["callback_overlay"]["checks"].append("REQ-12")
    monkeypatch.setattr(profiles, "release_profile", lambda version: deepcopy(row))
    with pytest.raises(ValueError, match="^STOCK_CAMPAIGN_ADMISSION_INVALID$"):
        profiles.stock_campaign("0.5.22")


# --- Prepared sessions of both profiles ------------------------------------------------------------------


@pytest.mark.parametrize("version", VERSIONS)
def test_an_sglang_session_holds_one_release_and_its_carrier(tmp_path, version):
    root = tmp_path / "assets"
    manifest = engine_callbacks.prepare_assets(root, profile=sglang_sensor.PROFILE, release=version)
    package = engine_callbacks.PACKAGE
    assert set(manifest) == {"schema", "profile", "session", "release", "engine_started", "request_carrier", "assets"}
    assert (manifest["profile"], manifest["release"], manifest["engine_started"]) == (sglang_sensor.PROFILE, version, False)
    assert manifest["request_carrier"] == rows.row(version)["request_carrier"]
    assert set(manifest["assets"]) == {*(f"{package}/{name}.py" for name in engine_callbacks.SGLANG_MODULES),
                                       *(f"{package}/assets/{name}" for name in engine_callbacks.SGLANG_ASSETS),
                                       f"{package}/__init__.py", "sitecustomize.py"}
    assert (root / "sitecustomize.py").read_text() == engine_callbacks.SGLANG_SITECUSTOMIZE
    settings = json.loads((root / "settings.json").read_text())
    assert set(settings) == {"session", "secret", "release"} and settings["release"] == version
    assert "secret" not in json.dumps(manifest) and len(engine_callbacks.load_secret(root)) == 32
    assert engine_callbacks.load_prepared(root) == engine_callbacks.load_prepared(root / "manifest.json") == manifest
    assert engine_callbacks.required_feature(manifest) == "engine_callback_cohort"
    assert engine_callbacks.served_checks(manifest) == ("REQ-17", "REQ-18")
    assert engine_callbacks.request_carrier(manifest) == manifest["request_carrier"]
    assert engine_callbacks.neutral_events(manifest, []) == []


@pytest.mark.parametrize("damage", ["release", "settings", "package", "carrier"])
def test_a_changed_sglang_session_is_refused(tmp_path, damage):
    root = tmp_path / "assets"
    manifest = engine_callbacks.prepare_assets(root, profile=sglang_sensor.PROFILE, release="0.5.22")
    if damage == "release":
        (root / "manifest.json").write_text(json.dumps({**manifest, "release": "0.5.23"}, sort_keys=True))
    elif damage == "settings":
        settings = json.loads((root / "settings.json").read_text())
        (root / "settings.json").write_text(json.dumps({**settings, "release": "0.5.23"}))
    elif damage == "package":
        path = root / engine_callbacks.PACKAGE / "sglang_engine_callback_sensor.py"
        path.write_bytes(path.read_bytes() + b"\n")
    else:
        carrier = {**manifest["request_carrier"], "tag_body_field": "request_id"}
        (root / "manifest.json").write_text(json.dumps({**manifest, "request_carrier": carrier}, sort_keys=True))
    with pytest.raises(ValueError, match="^ENGINE_CALLBACK_PREPARED_INVALID$"):
        engine_callbacks.load_prepared(root)


def test_an_sglang_session_takes_no_vllm_option_and_needs_a_reviewed_release(tmp_path):
    for index, options in enumerate(({"lab_faults": True}, {"supply_roots": ["/models"]}, {"request_attempts": True},
                                     {"v1_kernel_graph_prompts": [[1]]})):
        with pytest.raises(ValueError, match="^ENGINE_CALLBACK_PROFILE_OPTIONS_UNSUPPORTED$"):
            engine_callbacks.prepare_assets(tmp_path / f"o{index}", profile=sglang_sensor.PROFILE, release="0.5.22",
                                            **options)
    for release in (None, "0.5.21"):
        with pytest.raises(ValueError, match="^SGLANG_CALLBACK_RELEASE_ROW_UNAVAILABLE$"):
            engine_callbacks.prepare_assets(tmp_path / "r", profile=sglang_sensor.PROFILE, release=release)
    with pytest.raises(ValueError, match="^ENGINE_CALLBACK_PROFILE_UNSUPPORTED$"):
        engine_callbacks.prepare_assets(tmp_path / "p", profile="sglang-engine-callback-metadata/9", release="0.5.22")
    with pytest.raises(ValueError, match="^ENGINE_CALLBACK_RELEASE_UNSUPPORTED$"):
        engine_callbacks.prepare_assets(tmp_path / "v", release="0.5.22")
    assert not any(tmp_path.iterdir())


def test_the_vllm_session_keeps_its_files_manifest_and_defaults(tmp_path):
    package = engine_callbacks.PACKAGE
    sources = engine_callbacks._sources()
    assert sources == engine_callbacks._sources(vllm_sensor.PROFILE)
    assert set(sources) == {*(f"{package}/{name}.py" for name in engine_callbacks.MODULES),
                            *(f"{package}/assets/{name}" for name in engine_callbacks.ASSETS),
                            f"{package}/__init__.py", "sitecustomize.py"}
    assert sources["sitecustomize.py"] == engine_callbacks.SITECUSTOMIZE.encode()
    manifest = engine_callbacks.prepare_assets(tmp_path / "assets", profile=vllm_sensor.PROFILE)
    assert manifest["profile"] == vllm_sensor.PROFILE and not {"release", "request_carrier"} & set(manifest)
    assert engine_callbacks.load_prepared(tmp_path / "assets") == manifest
    assert engine_callbacks.required_feature(manifest) == "native_lifecycle"
    assert engine_callbacks.served_checks(manifest) is None and engine_callbacks.request_carrier(manifest) is None
    assert engine_callbacks.neutral_events(manifest, [{"point": "x"}]) is None
    # A manifest-shaped dict without a known profile keeps the vLLM defaults.
    assert engine_callbacks.required_feature({}) == "native_lifecycle"


def test_the_sglang_package_ships_its_whole_import_closure():
    adapters = Path(sglang_sensor.__file__).parent
    for name in engine_callbacks.SGLANG_MODULES:
        tree = ast.parse((adapters / f"{name}.py").read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.level:
                imported = [node.module] if node.module else [alias.name for alias in node.names]
                assert node.level == 1 and set(imported) <= set(engine_callbacks.SGLANG_MODULES), (name, imported)
    # The JSON the shipped modules read beside them.
    assert {"vllm_observer_pin_rows.json", "vllm_observer_release_rows.json", sglang_sensor.ROWS_FILE} == set(
        engine_callbacks.SGLANG_ASSETS)
