"""Original two-release Guard report with protected target selection."""

import base64
from contextlib import contextmanager
import json
from pathlib import Path
import stat
import time
from uuid import uuid4

import pytest

from guard.adapters.engine_provider import get_provider
from guard.models import Ref, canonical_json, load_pack, sha256_hex
from guard.store import Store
from guard_sglang.catalog import RELEASES
from guard_sglang.native_c.gateway_auth import prepare_gateway_auth
from guard_sglang.native_c.native_handler_verdict import normal_inputs
from guard_sglang.native_c import native_role_launch_agent
from guard_sglang.req03_campaign import open_req03_current_target
from tests.builders import policy
from test_native_c_role_execution import example


ATTEMPT = "ATTEMPT-REQ03-EXAMPLE-PAIR"
SUBJECTS = {name: {"principal_sha256": sha256_hex(name.encode()), "roles": [name]} for name in ("general", "admin")}


@pytest.mark.parametrize("native_source", [None, "verified_fixture", "foreign_process"])
def test_selected_campaign_reaches_original_guard_evidence_and_missing_source_judgment(tmp_path, native_source):
    pack_path = Path(__file__).resolve().parents[2] / "packs" / "PACK-BASELINE"
    baseline = load_pack(pack_path)
    original = policy(baseline.ref(), scope={"include": ["REQ-03"]}, values={"REQ-03": {"general_allowed_kinds": ["inference"]}})
    store = Store(tmp_path / "store")
    fixtures = {}
    for side, version in RELEASES.items():
        directory = tmp_path / side
        directory.mkdir()
        env, _, _, world, keys, cfg = example(directory, version)
        env = env.model_copy(update={"id": "ENV-REQ03-" + side.upper()}).seal()
        selected = json.loads(Path(cfg["upstream"]["target"]).read_bytes())
        selected["environment_ref"] = env.ref().model_dump(mode="json")
        world.t = selected
        fixtures[side] = (env, world, keys, selected, {key: v for key, v in cfg["upstream"].items() if key != "target"})
    provider = get_provider("sglang")
    logical = normal_inputs(baseline.checks["REQ-03"])[0]["logical_id_sha256"] if native_source else None
    prepared = provider.evidence_contract("sglang_owned_req03_study_preparation", store.root, pack_path, original,
                                          [f[0] for f in fixtures.values()], native_logical_id=logical)
    plan_ref = Ref.model_validate(prepared["plan"])
    plan = store.resolve(plan_ref)
    scoped = store.resolve(plan.inputs.policy)
    opened = []

    @contextmanager
    def open_target(side, expected_plan, attempt):
        assert (expected_plan, attempt) == (plan_ref, ATTEMPT)
        env, world, keys, selected, role_inputs = fixtures[side.value]
        now = time.monotonic_ns()
        context = {"pid": 43, "start_ticks": 40, "uid": 10000, "pid_namespace": 1, "time_namespace": 1,
                   "boot_sha256": "a" * 64, "time_offsets_sha256": "b" * 64}
        _, receipt = prepare_gateway_auth(
            env=env, policy=scoped, session=uuid4().hex, plan_sha256=plan_ref.sha256,
            target_sha256=sha256_hex(canonical_json(selected)), attempt_sha256=sha256_hex(ATTEMPT.encode()),
            context=context, approved_auth_config_sha256="c" * 64, subjects=SUBJECTS,
            window_ns={"start_ns": now, "end_ns": now + 10_000_000_000},
        )
        native = None
        if native_source:
            argv = ["--host", "127.0.0.1"]
            assets, launch = provider.evidence_contract(
                "sglang_owned_req03_native_engine_preparation", store.root, plan_ref, side.value, selected,
                attempt_id=attempt, launch_arguments=argv,
            )
            native = launch["preparation"]
            assert launch["logical_id_sha256"] == logical
            assert launch["inputs"]["target_sha256"] == sha256_hex(canonical_json(selected))
            assert launch["inputs"]["plan_ref"] == plan_ref.model_dump(mode="json")
            assert launch["inputs"]["launch_request_sha256"] == native["request_sha256"]
            assert launch["argv_sha256"] == sha256_hex(canonical_json(argv))
            assert launch["assets"] == {name: sha256_hex(raw) for name, raw in assets.items()}
            assert not launch["actual_process_verified"]
            compile(assets["launch-req03-native.py"], "req03-launch", "exec")
            packet, live_raw = current_native_packet(native, foreign=native_source == "foreign_process")

        def runner(argv, **kwargs):
            if "exec" in argv and "-i" not in argv:
                source = argv[-1]
                if "_req03_reader" in source:
                    return world.result({"preparation": base64.b64encode(canonical_json(receipt)).decode()})
                if "_owned_native_role_current_preparation" in source:
                    assert native is not None
                    return world.result(packet)
                # Operator has no current original after the authorized role probe.
                return world.result({})
            return world.runner(argv, **kwargs)

        opened.append(side.value)
        captures = tmp_path / "captures" / side.value
        try:
            target = open_req03_current_target(
                plan, scoped, env, selected, attempt_id=ATTEMPT, approved_auth_config_sha256="c" * 64,
                subjects=SUBJECTS, directory=captures, role_inputs=role_inputs, runner=runner, environ=keys,
                native_preparation=native, native_logical_id=logical,
            )
        except ValueError as error:
            if str(error) == "SGLANG_REQ03_NATIVE_SOURCE_NOT_READY":
                assert (captures / "native-live-preparation.json").read_bytes() == live_raw
            raise
        if native_source:
            assert (captures / "native-live-preparation.json").read_bytes() == live_raw
            assert target.role_route["normal_handler"]["logical_id_sha256"] == logical
        yield target

    (tmp_path / "captures").mkdir()
    if native_source == "foreign_process":
        with pytest.raises(ValueError, match="NATIVE_SOURCE_NOT_READY"):
            provider.evidence_contract("sglang_owned_req03_run", store.root, plan_ref,
                                       attempt_id=ATTEMPT, open_target=open_target)
        assert opened == ["candidate"]
        review = json.loads((tmp_path / "captures" / "candidate" / "native-current-preparation-review.json").read_bytes())
        assert not review["ready_before_owned_trial"]
        assert store.verify() == []
        return
    report = provider.evidence_contract("sglang_owned_req03_run", store.root, plan_ref,
                                        attempt_id=ATTEMPT, open_target=open_target)
    assert opened == ["candidate", "baseline"]
    assert len(report["evidence"]) == len(report["results"]) == 2
    output = store.resolve(Ref.model_validate(report["report"]))
    for refs in (report["evidence"], report["results"]):
        assert all(Ref.model_validate(ref) in output.inputs_manifest for ref in refs)
    evds = [store.resolve(Ref.model_validate(ref)) for ref in report["evidence"]]
    assert all(evd.execution.attempt_id == ATTEMPT and evd.data_origin == "EXAMPLE" for evd in evds)
    if native_source is None:
        assert all(any(artifact.name == "sglang-role-response-receipts.json" for artifact in evd.artifacts) for evd in evds)
    results = [store.resolve(Ref.model_validate(ref)) for ref in report["results"]]
    assert all(result.verdicts.security.value == "FAIL" for result in results)
    assert all("CONFIRMED_VIOLATION" not in result.security_failure_tags for result in results)
    assert store.verify() == []
    with pytest.raises(FileExistsError):
        provider.evidence_contract("sglang_owned_req03_run", store.root, plan_ref, attempt_id=ATTEMPT, open_target=open_target)


def current_native_packet(prepared, *, foreign):
    context = {"pid": 100, "start_ticks": 1, "uid": 0, "pid_namespace": 2, "time_namespace": 3,
               "boot_sha256": "4" * 64, "time_offsets_sha256": "5" * 64}
    http = native_role_launch_agent.live_http_preparation(prepared["request"], context, 100)
    live = {"schema": "guard-sglang-native-role-live-preparation/1", "request_sha256": prepared["request_sha256"],
            "context": context, "started_ns": 100, "http_preparation": http,
            "handler_preparation": native_role_launch_agent.live_recording_preparation(prepared["request"], http),
            "auth_setup_count": 1, "producer_authenticated": False, "whole_check_verified": False}
    raw = canonical_json(live)
    native_hash = sha256_hex(raw)
    preflight = {"schema": "guard-sglang-native-role-metadata/1", "mode": "preflight",
                 "request_sha256": prepared["request_sha256"], "live_preparation_sha256": native_hash,
                 "started_ns": 110, "finished_ns": 120, "reader_context": {**context, "pid": 101},
                 "source_context_before": context,
                 "source_context_after": {**context, "start_ticks": 2} if foreign else context,
                 "same_executable_before": True, "same_executable_after": True, "closed_original_present": False,
                 "http_original": None, "auth_original": None,
                 "window_state": "SOURCE_CONTEXT_UNVERIFIED" if foreign else "CURRENT_WINDOW",
                 "admission": None, "trial_preparation": None, "producer_authenticated": False,
                 "whole_check_verified": False}
    return {"schema": "guard-sglang-native-role-current-preparation/1",
            "request_sha256": prepared["request_sha256"],
            "live_preparation": {
                "name": "native-role-live-preparation-" + prepared["request"]["native_preparation"]["session"] + ".json",
                "sha256": native_hash, "bytes": len(raw), "identity": [1, 2, 0, stat.S_IFREG | 0o600, len(raw), 1, 1],
                "wire_b64": base64.b64encode(raw).decode(),
            }, "preflight": preflight, "producer_authenticated": False, "whole_check_verified": False}, raw
