"""Original two-release Guard report with protected target selection."""

import base64
from contextlib import contextmanager
import json
from pathlib import Path
import time
from uuid import uuid4

import pytest

from guard.adapters.engine_provider import get_provider
from guard.models import Ref, canonical_json, load_pack, sha256_hex
from guard.store import Store
from guard_sglang.catalog import RELEASES
from guard_sglang.native_c.gateway_auth import prepare_gateway_auth
from guard_sglang.req03_campaign import open_req03_current_target
from tests.builders import policy
from test_native_c_role_execution import example


ATTEMPT = "ATTEMPT-REQ03-EXAMPLE-PAIR"
SUBJECTS = {name: {"principal_sha256": sha256_hex(name.encode()), "roles": [name]} for name in ("general", "admin")}


def test_selected_campaign_reaches_original_guard_evidence_and_missing_source_judgment(tmp_path):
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
    prepared = provider.evidence_contract("sglang_owned_req03_study_preparation", store.root, pack_path, original,
                                          [f[0] for f in fixtures.values()])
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

        def runner(argv, **kwargs):
            if "exec" in argv and "-i" not in argv:
                source = argv[-1]
                if "_req03_reader" in source:
                    return world.result({"preparation": base64.b64encode(canonical_json(receipt)).decode()})
                # Operator has no current original after the authorized role probe.
                return world.result({})
            return world.runner(argv, **kwargs)

        opened.append(side.value)
        yield open_req03_current_target(
            plan, scoped, env, selected, attempt_id=ATTEMPT, approved_auth_config_sha256="c" * 64,
            subjects=SUBJECTS, directory=tmp_path / "captures" / side.value,
            role_inputs=role_inputs, runner=runner, environ=keys,
        )

    (tmp_path / "captures").mkdir()
    report = provider.evidence_contract("sglang_owned_req03_run", store.root, plan_ref,
                                        attempt_id=ATTEMPT, open_target=open_target)
    assert opened == ["candidate", "baseline"]
    assert len(report["evidence"]) == len(report["results"]) == 2
    output = store.resolve(Ref.model_validate(report["report"]))
    for refs in (report["evidence"], report["results"]):
        assert all(Ref.model_validate(ref) in output.inputs_manifest for ref in refs)
    evds = [store.resolve(Ref.model_validate(ref)) for ref in report["evidence"]]
    assert all(evd.execution.attempt_id == ATTEMPT and evd.data_origin == "EXAMPLE" for evd in evds)
    assert all(any(artifact.name == "sglang-role-response-receipts.json" for artifact in evd.artifacts) for evd in evds)
    results = [store.resolve(Ref.model_validate(ref)) for ref in report["results"]]
    assert all(result.verdicts.security.value == "FAIL" for result in results)
    assert all("CONFIRMED_VIOLATION" not in result.security_failure_tags for result in results)
    assert store.verify() == []
    with pytest.raises(FileExistsError):
        provider.evidence_contract("sglang_owned_req03_run", store.root, plan_ref, attempt_id=ATTEMPT, open_target=open_target)
