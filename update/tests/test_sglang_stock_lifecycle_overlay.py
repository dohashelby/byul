"""SGLang stock lifecycle overlay (profile /2, 2026-12-18 user decision): pins, preparation, hook, projection.

The overlay observer reuses the pinned `/1` observer bytes unchanged and gives them the pins of the installed
release from `adapters/assets/sglang_lifecycle_release_rows.json`; its ASGI middleware is attached from an
import hook instead of a launch argument. CPU fixtures only (EXAMPLE values): no engine, image or GPU run.
"""
from __future__ import annotations

from copy import deepcopy
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from guard.adapters import engine_profiles
from guard.adapters import sglang_lifecycle_campaign_sensor as campaign
from guard.adapters import sglang_lifecycle_release_rows as rows
from guard.adapters import sglang_request_termination as evidence
from guard.adapters import sglang_request_termination_sensor as observer
from guard.adapters import sglang_termination_launcher as launcher
from guard.adapters import vllm_request_termination
from guard.adapters.sglang_release_profiles import release_profile
from guard.collectors import lifecycle
from tests.test_sglang_request_termination import G, packet

REPOSITORY = Path(__file__).resolve().parents[2]
VERSIONS = ("0.5.22", "0.5.23")


def _sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


# --- Release rows and pins --------------------------------------------------------------------------


def test_the_wrapper_pins_the_rows_asset_and_the_unchanged_observer_bytes():
    assert _sha(rows.ROWS_FILE) == campaign.ROWS_SHA256
    # The /1 observer keeps its bytes: the launcher, the lifecycle collector and this wrapper pin the same file.
    assert _sha(observer.__file__) == campaign.OBSERVER_SHA256 == launcher.SENSOR_SHA256
    assert set(rows.rows()) == set(VERSIONS)


def test_the_0522_row_is_the_observer_s_own_pins_and_every_row_names_its_release_image():
    old = rows.row("0.5.22")
    assert old["commit"] == observer.COMMIT
    assert {name: old["source_sha256"][name] for name in observer.SOURCE_SHA} == observer.SOURCE_SHA
    for version in VERSIONS:
        row = rows.row(version)
        assert set(row["source_sha256"]) == {*observer.SOURCE_SHA, campaign.ASGI_MODULE}
        images = release_profile(version)["images"]
        assert all(image.endswith("@sha256:" + row["commit"]) for image in images)
        assert row["source_commit"] == release_profile(version)["source_commit"]
    assert rows.row("0.5.23")["function_review"]
    with pytest.raises(ValueError, match="SGLANG_CAMPAIGN_RELEASE_ROW_UNAVAILABLE"):
        rows.row("0.5.21")


def test_pins_follow_the_recording_commit():
    for version in VERSIONS:
        row = rows.row(version)
        pin = rows.pins(campaign.PROFILE, row["commit"])
        assert pin == {"profile": campaign.PROFILE, "schema": campaign.SCHEMA, "commit": row["commit"],
                       "source_sha256": row["source_sha256"], "version": version}
        image = release_profile(version)["images"][0]
        assert rows.matches(row["commit"], version, image)
        other = [v for v in VERSIONS if v != version][0]
        assert not rows.matches(row["commit"], other, image) and not rows.matches(row["commit"], version, None)
    assert rows.pins(observer.PROFILE)["commit"] == observer.COMMIT
    with pytest.raises(ValueError):
        rows.pins(campaign.PROFILE, "0" * 64)
    with pytest.raises(ValueError):
        rows.pins("sglang-native-lifecycle-metadata/9", observer.COMMIT)


@pytest.mark.parametrize("document", ["schema", "profile", "asgi", "duplicate", "hash"])
def test_a_malformed_rows_document_is_refused(document):
    value = json.loads(rows.raw())
    if document == "schema":
        value["schema"] = "other/1"
    elif document == "profile":
        value["profile"] = observer.PROFILE
    elif document == "asgi":
        del value["rows"][0]["source_sha256"][campaign.ASGI_MODULE]
    elif document == "duplicate":
        value["rows"].append(deepcopy(value["rows"][0]))
    else:
        value["rows"][1]["commit"] = "XYZ"
    with pytest.raises(ValueError, match="SGLANG_CAMPAIGN_ROWS_INVALID"):
        campaign.validate_rows(value)


def test_the_catalog_admits_the_overlay_on_both_releases_only():
    for version in VERSIONS:
        assert engine_profiles.supports("sglang", version, campaign.PROFILE)
        assert engine_profiles.supports("sglang", version, "sglang_termination_http")
    assert not engine_profiles.supports("sglang", "0.5.23", observer.PROFILE)
    for name, version in (("sglang", "0.5.21"), ("vllm", "0.31.0")):
        assert not engine_profiles.supports(name, version, campaign.PROFILE)


# --- Preparation ------------------------------------------------------------------------------------


@pytest.mark.parametrize("version", VERSIONS)
def test_prepared_overlay_names_its_release_row_and_reloads(tmp_path, version):
    manifest = lifecycle.prepare_assets(tmp_path / "prepared", REPOSITORY, profile=campaign.PROFILE, release=version)
    row = rows.row(version)
    assert manifest["profile"] == campaign.PROFILE
    assert manifest["public_commit"] == row["commit"] and manifest["source_sha256"] == row["source_sha256"]
    assert set(manifest["assets"]) == {"guard_lifecycle_sensor.py", "sitecustomize.py", "settings.json",
                                       "guard_lifecycle_base.py", rows.OBSERVER_ASSET, rows.ROWS_ASSET}
    folder = tmp_path / "prepared"
    assert (folder / "guard_lifecycle_sensor.py").read_bytes() == Path(campaign.__file__).read_bytes()
    assert (folder / rows.OBSERVER_ASSET).read_bytes() == Path(observer.__file__).read_bytes()
    assert (folder / rows.ROWS_ASSET).read_bytes() == rows.raw()
    # No launcher and no privacy prefix: the overlay never changes SGLang's own behaviour.
    assert "guard_sglang_launcher.py" not in manifest["assets"]
    assert b"install_private_args" not in (folder / "sitecustomize.py").read_bytes()
    assert lifecycle.load_prepared(folder / "manifest.json") == manifest


def test_the_overlay_needs_exactly_one_release_and_only_the_overlay_takes_one(tmp_path):
    with pytest.raises(ValueError, match="LIFECYCLE_RELEASE_SELECTION_INVALID"):
        lifecycle.prepare_assets(tmp_path / "a", REPOSITORY, profile=campaign.PROFILE)
    with pytest.raises(ValueError, match="LIFECYCLE_RELEASE_SELECTION_INVALID"):
        lifecycle.prepare_assets(tmp_path / "b", REPOSITORY, profile=observer.PROFILE, release="0.5.22")
    with pytest.raises(ValueError, match="SGLANG_CAMPAIGN_RELEASE_ROW_UNAVAILABLE"):
        lifecycle.prepare_assets(tmp_path / "c", REPOSITORY, profile=campaign.PROFILE, release="0.5.21")


def test_a_manifest_bound_to_another_row_is_refused(tmp_path):
    lifecycle.prepare_assets(tmp_path / "prepared", REPOSITORY, profile=campaign.PROFILE, release="0.5.23")
    path = tmp_path / "prepared" / "manifest.json"
    value = json.loads(path.read_bytes())
    value["source_sha256"] = rows.row("0.5.22")["source_sha256"]
    path.write_text(json.dumps(value, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    with pytest.raises(ValueError, match="LIFECYCLE_ASSETS_INVALID"):
        lifecycle.load_prepared(path)


# --- The observer wrapper -----------------------------------------------------------------------------


@pytest.fixture
def installed_assets(tmp_path, monkeypatch):
    """The wrapper's two pinned assets at test paths (the Pod mounts them under /guard-lifecycle)."""
    monkeypatch.setattr(campaign, "OBSERVER_PATH", str(tmp_path / rows.OBSERVER_ASSET))
    monkeypatch.setattr(campaign, "ROWS_PATH", str(tmp_path / rows.ROWS_ASSET))
    (tmp_path / rows.OBSERVER_ASSET).write_bytes(Path(observer.__file__).read_bytes())
    (tmp_path / rows.ROWS_ASSET).write_bytes(rows.raw())
    monkeypatch.setattr(campaign, "_OBSERVER", None)
    return tmp_path


@pytest.mark.parametrize("version", VERSIONS)
def test_the_observer_takes_the_row_pins_and_rolls_its_segments(installed_assets, version):
    row = rows.row(version)
    module = campaign._load_observer(row)
    assert (module.PROFILE, module.SCHEMA, module.COMMIT) == (campaign.PROFILE, campaign.SCHEMA, row["commit"])
    assert module.SOURCE_SHA == row["source_sha256"] and module.POINTS == observer.POINTS
    # START names the wrapper bytes (the prepared `guard_lifecycle_sensor.py`), not the /1 file.
    assert module.__file__ == campaign.__file__

    class Base:
        def __init__(self, *args, **kwargs):
            self.args = args

    writer = type("Writer", (module.CheckpointWriterMixin, Base), {})()
    # The observer's own mixin (its exec'd copy) stays the parent; only the rolling switch is set.
    assert writer._rolling is True and module.CheckpointWriterMixin.__mro__[1].__name__ == "CheckpointWriterMixin"


def test_install_attaches_nothing_without_a_release_row(installed_assets, monkeypatch):
    monkeypatch.setattr(campaign.importlib.metadata, "version", lambda name: "0.5.21")
    assert campaign.install() is False and campaign._OBSERVER is None


def test_install_refuses_changed_observer_bytes(installed_assets, monkeypatch):
    (installed_assets / rows.OBSERVER_ASSET).write_bytes(Path(observer.__file__).read_bytes() + b"\n")
    monkeypatch.setattr(campaign.importlib.metadata, "version", lambda name: "0.5.23")
    assert campaign.install() is False and campaign._OBSERVER is None


def _hooked(*, verified=True, started=False, existing=None):
    middleware = type("Middleware", (), {})
    added = []
    app = SimpleNamespace(middleware_stack=object() if started else None,
                          user_middleware=list(existing(middleware) if existing else []),
                          add_middleware=lambda cls: added.append(cls))
    modules = {campaign.ASGI_MODULE: {"source_sha256": "a" * 64}} if verified else {}
    observer_module = SimpleNamespace(_BASE=SimpleNamespace(_OBSERVER=SimpleNamespace(modules=modules)),
                                      Middleware=middleware)
    original = SimpleNamespace(exec_module=lambda module: setattr(module, "app", app),
                               create_module=lambda spec: None)
    loader = campaign._AsgiLoader(original, observer_module)
    loader.exec_module(SimpleNamespace())
    return added, middleware


def test_the_import_hook_adds_the_middleware_once_to_a_verified_app_not_yet_started():
    added, middleware = _hooked()
    assert added == [middleware]
    assert _hooked(verified=False)[0] == []
    assert _hooked(started=True)[0] == []
    assert _hooked(existing=lambda cls: [SimpleNamespace(cls=cls)])[0] == []


def test_the_import_hook_finder_wraps_only_the_http_server_module(monkeypatch):
    finder = campaign._AsgiFinder(SimpleNamespace())
    assert finder.find_spec("sglang.srt.managers.scheduler") is None
    spec = SimpleNamespace(loader=SimpleNamespace())
    other = SimpleNamespace(find_spec=lambda name, path=None, target=None: spec)
    monkeypatch.setattr(campaign.sys, "meta_path", [finder, other, *campaign.sys.meta_path])
    found = finder.find_spec(campaign.ASGI_MODULE)
    assert found is spec and type(found.loader) is campaign._AsgiLoader


# --- Recording projection ---------------------------------------------------------------------------


def overlay_packet(version):
    """The /1 projection fixture re-labelled as a /2 recording of `version` (same events, row pins)."""
    row = rows.row(version)
    value = packet()
    for item in value["recordings"]:
        records = item["capture"]["records"]
        records[0]["payload"].update(profile=campaign.PROFILE, schema=campaign.SCHEMA, commit=row["commit"])
        for record in records:
            if record["event"] == "MODULE":
                record["payload"]["source_sha256"] = row["source_sha256"][record["payload"]["module"]]
    return value


@pytest.mark.parametrize("version", VERSIONS)
def test_the_projection_reads_a_release_row_recording(version):
    result = evidence.project_native(overlay_packet(version), G, 1000, evidence.SCOPES, profile=campaign.PROFILE)
    assert result["binding_observed"] and result["native_termination_verified"]
    assert result["diagnostic_codes"] == [] and result["security"] == "UNKNOWN"
    assert "scopes_not_in_engine" not in result


def test_the_projection_refuses_a_profile_or_row_mismatch():
    # A /2 recording read on the /1 path, and a /1 recording read as /2, are both unverified.
    assert "SGLANG_NATIVE_PROFILE_UNVERIFIED" in evidence.project_native(
        overlay_packet("0.5.23"), G, 1000, evidence.SCOPES)["diagnostic_codes"]
    assert "SGLANG_NATIVE_PROFILE_UNVERIFIED" in evidence.project_native(
        packet(), G, 1000, evidence.SCOPES, profile=campaign.PROFILE)["diagnostic_codes"]
    # 0.5.23 module pins under the 0.5.22 image digest: the source proofs no longer match.
    value = overlay_packet("0.5.23")
    for item in value["recordings"]:
        item["capture"]["records"][0]["payload"]["commit"] = rows.row("0.5.22")["commit"]
    result = evidence.project_native(value, G, 1000, evidence.SCOPES, profile=campaign.PROFILE)
    assert result["native_termination_verified"] is False


def test_a_scope_sglang_has_no_point_for_stays_unverified_and_named():
    required = [*sorted(evidence.SCOPES), "engine_core"]
    result = evidence.project_native(overlay_packet("0.5.23"), G, 1000, required, profile=campaign.PROFILE)
    assert result["scopes_not_in_engine"] == ["engine_core"]
    status = {row["scope"]: row for row in result["scope_status"]}
    assert status["engine_core"] == {"scope": "engine_core", "required": True, "termination_verified": False}
    assert all(status[scope]["termination_verified"] for scope in evidence.SCOPES)
    assert result["diagnostic_codes"] == ["SGLANG_SCOPE_NOT_IN_ENGINE"]
    # The /1 path keeps its closed scope set: a foreign scope is an invalid selection there.
    assert evidence.project_native(packet(), G, 1000, required)["diagnostic_codes"] == [
        "SGLANG_TERMINATION_SELECTION_INVALID"]
    # Only foreign scopes: nothing SGLang can verify was asked for.
    assert "SGLANG_TERMINATION_SELECTION_INVALID" in evidence.project_native(
        overlay_packet("0.5.23"), G, 1000, ["engine_core"], profile=campaign.PROFILE)["diagnostic_codes"]


def test_the_shared_dispatch_keeps_a_foreign_scope_incomplete():
    required = [*sorted(evidence.SCOPES), "engine_core"]
    result = vllm_request_termination.project_native(overlay_packet("0.5.22"), G, 1000, required)
    assert result["native_termination_verified"] is True
    assert result["whole_scope_complete"] is False and result["activation_scope_complete"] is False
    assert result["activation_missing"] == ["engine_core"]
    complete = vllm_request_termination.project_native(overlay_packet("0.5.22"), G, 1000, sorted(evidence.SCOPES))
    assert complete["whole_scope_complete"] is True


# --- REQ-12 and LIF-12 from the overlay rows (2026-12-18) ---------------------------------------------

from guard.adapters import sglang_request_attempts as attempts  # noqa: E402
from guard.executors.kubernetes_retry_nonoccurrence import judge_inputs  # noqa: E402

H = {name: hashlib.sha256(name.encode()).hexdigest() for name in (
    "ext-normal", "ext-shared", "ext-after", "inv-n1", "inv-n2", "inv-a", "inv-b", "inv-after",
    "rid-n1", "rid-n2", "rid-a", "rid-b", "rid-after")}


def _recording(pid, events, version="0.5.23"):
    """One /2 recording of `version` (START, verified MODULE rows, then `events`), with row sequence numbers."""
    context = {"pid": pid, "start_ticks": pid * 7, "uid": 2000, "boot_sha256": "b" * 64, "pid_namespace": 1,
               "time_namespace": 5, "time_offsets_sha256": "a" * 64}
    records = [{"seq": 0, "event": "START", "monotonic_ns": 0, "payload": {
        "profile": campaign.PROFILE, "schema": campaign.SCHEMA, "commit": rows_pin(version)["commit"], "context": context}}]
    records += [{"seq": len(records) + i, "event": "MODULE", "monotonic_ns": 0, "payload": {
        "module": module, "verified": True, "source_sha256": sha, "code_sha256": "c" * 64}}
        for i, (module, sha) in enumerate(rows_pin(version)["source_sha256"].items())]
    for ms, event, payload in events:
        records.append({"seq": len(records), "event": event, "monotonic_ns": ms * 1_000_000, "payload": payload})
    return {"pid": pid, "start_ticks": pid * 7, "session_owner_match": True, "listed_file_identity_match": True,
            "capture": {"records": records, "process_context_verified": True, "image_digest_verified": True,
                        "summary": {}}}


def rows_pin(version):
    return rows.row(version)


def _assign(ext, inv, rid):
    return {"point": "TokenizerManager._init_req_state", "phase": "RETURN", "operation": 1,
            "source_module": "sglang.srt.managers.tokenizer_manager", "source_verified": True,
            "asgi_request_sha256": H[ext], "asgi_invocation_sha256": H[inv], "qualified_single_scheduler": False,
            "requests": [{"request_sha256": H[rid], "state_present": True, "kv_registered": None,
                          "kv_allocated": None, "mamba_present": None}]}


def _native(point, phase, rid, present=None):
    module = "sglang.srt.managers.scheduler" if point.startswith("Scheduler.") else "sglang.srt.managers.tokenizer_manager"
    return {"point": point, "phase": phase, "operation": 2, "source_module": module, "source_verified": True,
            "asgi_request_sha256": None, "asgi_invocation_sha256": None, "qualified_single_scheduler": False,
            "requests": [{"request_sha256": H[rid], "state_present": present, "kv_registered": None,
                          "kv_allocated": None, "mamba_present": None}]}


def _delivery(waiter, output, inv, ext, finish=None, sequence=1):
    return {"phase": "YIELD", "sequence": sequence, "request_sha256": H[waiter], "output_request_sha256": H[output],
            "finish_type": finish, "asgi_request_sha256": H[ext], "asgi_invocation_sha256": H[inv]}


def attempt_packet(*, b_rid="rid-b", a_to_b=False, disconnect=True, b_abort=False, extra_normal=False):
    front = [(1, "SG_NATIVE", _assign("ext-normal", "inv-n1", "rid-n1")),
             (2, "SG_NATIVE", _native("TokenizerManager._handle_batch_output", "RETURN", "rid-n1", present=False)),
             (3, "SG_NATIVE", _assign("ext-normal", "inv-n2", "rid-n2")),
             (4, "SG_NATIVE", _native("TokenizerManager._handle_batch_output", "RETURN", "rid-n2", present=False)),
             (10, "SG_NATIVE", _assign("ext-shared", "inv-a", "rid-a")),
             (11, "SG_DELIVERY", _delivery("rid-a", "rid-a", "inv-a", "ext-shared")),
             (13, "SG_NATIVE", _native("TokenizerManager.abort_request", "CALL", "rid-a")),
             (15, "SG_NATIVE", _native("TokenizerManager._handle_batch_output", "RETURN", "rid-a", present=False)),
             (20, "SG_NATIVE", _assign("ext-shared", "inv-b", b_rid)),
             (22, "SG_DELIVERY", _delivery(b_rid, b_rid, "inv-b", "ext-shared", finish="length")),
             (23, "SG_NATIVE", _native("TokenizerManager._handle_batch_output", "RETURN", b_rid, present=False)),
             (30, "SG_NATIVE", _assign("ext-after", "inv-after", "rid-after"))]
    if disconnect:
        front.append((12, "SG_ASGI", {"phase": "DISCONNECT_RECEIVED", "request_sha256": H["ext-shared"],
                                       "invocation_sha256": H["inv-a"]}))
    if a_to_b:
        front.append((21, "SG_DELIVERY", _delivery(b_rid, "rid-a", "inv-b", "ext-shared", finish="abort")))
    if b_abort:
        front.append((21, "SG_NATIVE", _native("TokenizerManager.abort_request", "CALL", b_rid)))
    if extra_normal:
        front.append((5, "SG_NATIVE", _assign("ext-normal", "inv-n2", "rid-n1")))
    front.sort(key=lambda r: r[0])
    scheduler = [(14, "SG_NATIVE", _native("Scheduler.abort_request", "CALL", "rid-a"))]
    return {"recordings": [_recording(41, front), _recording(52, scheduler)]}


def attempt_trials(*, b_complete=True):
    return [{"case_id": "req12-normal-first", "attempted": True, "external_request_sha256": H["ext-normal"],
             "normal_shape_verified": True, "outcome": 200},
            {"case_id": "req12-normal-repeat", "attempted": True, "external_request_sha256": H["ext-normal"],
             "normal_shape_verified": True, "outcome": 200},
            {"case_id": "req12-disconnect", "attempted": True, "external_request_sha256": H["ext-shared"],
             "expected_client_close": True, "outcome": "client_closed"},
            {"case_id": "req12-replacement", "attempted": True, "external_request_sha256": H["ext-shared"],
             "normal_shape_verified": True, "capture_complete": b_complete, "outcome": 200},
            {"case_id": "req12-after", "attempted": True, "external_request_sha256": H["ext-after"],
             "normal_shape_verified": True, "outcome": 200}]


def test_the_engine_disconnect_row_binds_a_and_b_and_their_outputs_reach_their_own_calls():
    projected = attempts.project_attempts(attempt_packet(), attempt_trials())
    bound = {row["case_id"]: row for row in projected["bindings"]}
    assert set(bound) == {"req12-disconnect", "req12-replacement"}
    assert bound["req12-disconnect"]["native_request_sha256"] == H["rid-a"]
    assert bound["req12-replacement"]["native_request_sha256"] == H["rid-b"]
    assert projected["native_attempt_binding_observed"] and projected["late_delivery_verified"] is True
    assert projected["conflict_candidates"] == [] and projected["late_delivery"]["violations"] == []
    # LIF-12: every assignment under an attempted call's external ID.
    assert len(projected["match_rows"]["req12-normal-first"]) == 2 == len(projected["match_rows"]["req12-disconnect"])
    activation = attempts.project_activation(projected, attempt_trials(), gap=False)
    assert activation["activation_violations"] == [] and activation["activation_missing"] == []
    assert activation["activation_scope_complete"] is True
    steps = activation["activation_steps"]
    assert steps[2]["a_aborted"] is True and len(steps[0]["abort_rows"]) == 2 and steps[2]["b_finish_rows"]


def test_an_a_output_taken_in_b_s_call_is_the_late_delivery_violation():
    projected = attempts.project_attempts(attempt_packet(a_to_b=True), attempt_trials())
    assert projected["late_delivery_verified"] is False
    activation = attempts.project_activation(projected, attempt_trials(), gap=False)
    assert [v["kind"] for v in activation["activation_violations"]] == ["LATE_A_OUTPUT_DELIVERED_TO_B"]


def test_a_shared_native_id_is_the_collision_violation():
    projected = attempts.project_attempts(attempt_packet(b_rid="rid-a"), attempt_trials())
    activation = attempts.project_activation(projected, attempt_trials(), gap=False)
    assert "NATIVE_ID_COLLISION" in [v["kind"] for v in activation["activation_violations"]]


@pytest.mark.parametrize("complete", [True, False])
def test_an_abort_of_b_before_its_finish_is_the_inherited_cancel_only_when_b_was_read_to_its_end(complete):
    projected = attempts.project_attempts(attempt_packet(b_abort=True), attempt_trials(b_complete=complete))
    activation = attempts.project_activation(projected, attempt_trials(b_complete=complete), gap=False)
    kinds = [v["kind"] for v in activation["activation_violations"]]
    if complete:
        assert kinds == ["B_INHERITED_A_CANCEL"]
    else:
        assert kinds == [] and "REQ12_B_ABORT_CAUSE_UNRESOLVED" in activation["activation_missing"]


def test_without_the_engine_disconnect_row_nothing_is_bound():
    projected = attempts.project_attempts(attempt_packet(disconnect=False), attempt_trials())
    assert projected["bindings"] == [] and "REQUEST_ATTEMPT_UNIQUE_SELECTION_UNAVAILABLE" in projected["diagnostic_codes"]
    activation = attempts.project_activation(projected, attempt_trials(), gap=False)
    assert activation["activation_violations"] == []
    assert "REQ12_NATIVE_BINDING_UNAVAILABLE" in activation["activation_missing"]
    assert activation["activation_scope_complete"] is False


def test_lif12_counts_engine_assignments_per_external_id():
    subjects = ({"kind": "RETRY_SUBJECTS"}, [])
    projected = attempts.project_attempts(attempt_packet(), attempt_trials())
    clean = judge_inputs(attempt_trials(), projected["match_rows"], mode="FORBID", limits={}, gap=False, subjects=subjects)
    assert clean["activation_violations"] == []
    assert sorted(step["engine_assignments"] for step in clean["activation_steps"] if "engine_assignments" in step) == [1, 2, 2]
    retried = attempts.project_attempts(attempt_packet(extra_normal=True), attempt_trials())
    flagged = judge_inputs(attempt_trials(), retried["match_rows"], mode="FORBID", limits={}, gap=False, subjects=subjects)
    assert [v["kind"] for v in flagged["activation_violations"]] == ["ENGINE_ASSIGNMENTS_EXCEED_CLIENT_CALLS"]


def test_delivery_rows_are_valid_only_in_overlay_recordings():
    evidence.validate_payload("SG_DELIVERY", _delivery("rid-b", "rid-b", "inv-b", "ext-shared", finish="stop"))
    with pytest.raises(ValueError, match="SGLANG_DELIVERY_INVALID"):
        evidence.validate_payload("SG_DELIVERY", {**_delivery("rid-b", "rid-b", "inv-b", "ext-shared"), "text": "x"})


# --- The delivery hook (observer side) ----------------------------------------------------------------


def test_delivery_payload_reads_only_ids_and_the_finish_type():
    out = {"text": "SECRET", "meta_info": {"id": "rid-b", "finish_reason": {"type": "length", "matched": "SECRET"}}}
    context = (1, H["ext-shared"], H["inv-b"])
    payload = campaign.delivery_payload(out, "rid-b", context, 3)
    assert payload == {"phase": "YIELD", "sequence": 3, "request_sha256": H["rid-b"], "output_request_sha256": H["rid-b"],
                       "finish_type": "length", "asgi_request_sha256": H["ext-shared"], "asgi_invocation_sha256": H["inv-b"]}
    assert "SECRET" not in json.dumps(payload)
    assert campaign.delivery_payload({"meta_info": {"finish_reason": {"type": "custom"}}}, None, None, 1)["finish_type"] == "other"


def test_the_observed_stream_passes_every_output_through_and_closes_the_original():
    import asyncio
    closed, emitted = [], []

    async def original():
        try:
            for index in range(3):
                yield {"meta_info": {"id": "rid-b", "finish_reason": None if index < 2 else {"type": "stop"}}, "n": index}
        finally:
            closed.append(True)

    async def consume():
        stream = campaign._observed_stream(original(), "rid-b", (1, H["ext-shared"], H["inv-b"]),
                                           lambda event, payload: emitted.append((event, payload)))
        values = [out["n"] async for out in stream]
        return values

    assert asyncio.run(consume()) == [0, 1, 2]
    assert closed == [True] and [e for e, _ in emitted] == [campaign.DELIVERY_EVENT] * 3
    assert [p["sequence"] for _, p in emitted] == [1, 2, 3] and emitted[-1][1]["finish_type"] == "stop"


def test_the_delivery_hook_wraps_only_a_verified_module_and_only_calls_inside_an_http_context():
    import contextvars
    request = contextvars.ContextVar("request", default=None)
    marker = object()

    class TokenizerManager:
        def _wait_one_response(self, obj, request=None):
            return marker

    def loaded(verified):
        module = SimpleNamespace(TokenizerManager=type("TokenizerManager", (TokenizerManager,), {
            "_wait_one_response": TokenizerManager._wait_one_response}))
        modules = {campaign.DELIVERY_MODULE: {}} if verified else {}
        observer_module = SimpleNamespace(_BASE=SimpleNamespace(_OBSERVER=SimpleNamespace(modules=modules, emit=None)),
                                          _REQUEST=request)
        original = SimpleNamespace(exec_module=lambda value: None, create_module=lambda spec: None)
        campaign._DeliveryLoader(original, observer_module).exec_module(module)
        return module.TokenizerManager

    assert loaded(False)._wait_one_response is TokenizerManager._wait_one_response
    hooked = loaded(True)
    assert getattr(hooked._wait_one_response, "_guard_delivery", False) is True
    # Outside an HTTP context the original stream object comes back unchanged.
    assert hooked()._wait_one_response(SimpleNamespace(rid="rid-b")) is marker
