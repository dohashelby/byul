"""Exact candidate identity arrives after baseline stops; no future IDs or mutation."""
from copy import deepcopy
import json
from pathlib import Path
import socket
import subprocess
from types import SimpleNamespace

import pytest
from typer.testing import CliRunner

from guard import application
from guard.adapters.vllm import VllmAdapter
from guard.cli import app
from guard.configuration import REVIEW_ALL_SELECTED, REVIEWED_NORMAL_OPTION, for_side, reviewed_check_settings
from guard.core.select import select
from guard.executors import registry
from guard.executors.kubernetes_request_binding import KubernetesRequestBindingExecutor
from guard.models import DataOrigin, ExecStatus, Mode, Side, canonical_json, load_pack, sha256_hex
from guard.runtime.kubernetes_transition import KubernetesTransition
from guard.store import Store
from tests.builders import baseline_pack, policy, T0
from tests.test_kubernetes_transition import Pair, Clock
from tests.test_kubernetes_request_binding import env, target, VALUES


def late_inputs(tmp_path,pair):
    cfg=pair.configs(tmp_path)
    path=tmp_path/"late-candidate.json"
    cfg["candidate"]["request_binding"]["target"]=str(path)
    return cfg,path


@pytest.mark.parametrize("damage",[None,"missing","malformed","foreign-env","same-pod","wrong-context"])
def test_waits_for_real_candidate_binding_after_stop_and_bounds_failure(tmp_path,damage):
    pair=Pair();clock=Clock();cfg,path=late_inputs(tmp_path,pair)
    target_=deepcopy(pair.worlds[1].target)
    if damage=="foreign-env":target_["environment_ref"]["sha256"]="0"*64
    if damage=="same-pod":target_["kubernetes"]["engine"]["pod_uid"]=pair.worlds[0].target["kubernetes"]["engine"]["pod_uid"]
    if damage=="wrong-context":target_["kubernetes"]["context"]="other-context"
    def sleep(delay):
        clock.sleep(delay)
        if damage!="missing" and not path.exists():
            path.write_bytes(b"{" if damage=="malformed" else canonical_json(target_))
    gate=KubernetesTransition(pair.envs,cfg,runner=pair.runner,clock=clock,sleep=sleep,
        timeout=.04,poll_interval=.01,candidate_binding="after_baseline")
    assert set(gate.transports)=={"baseline"} and not path.exists()
    gate.prepare_baseline()
    clock.value+=100  # Baseline request duration is outside the transition wait budget.
    if damage is None:
        gate.candidate_ready()
        assert gate.report()["events"][-1]=="CANDIDATE_READY_OBSERVED"
        assert gate.report()["binding_sha256"]["candidate"]
    else:
        with pytest.raises(ValueError,match="KUBERNETES_TRANSITION_"):gate.candidate_ready()
        assert gate.report()["events"][-1]=="RECOVERY_REQUIRED" and pair.candidate_polls==0
    assert gate.report()["events"].index("BASELINE_API_TERMINATION_OBSERVED") < gate.report()["events"].index("WAITING_CANDIDATE_BINDING")
    assert not gate.report()["gpu_release_verified"] and all("get" in call for call in pair.calls)


def test_explicit_late_mode_rejects_stale_file_before_any_query(tmp_path):
    pair=Pair();cfg=pair.configs(tmp_path)
    with pytest.raises(ValueError,match="MUST_BE_FRESH"):
        KubernetesTransition(pair.envs,cfg,runner=pair.runner,candidate_binding="after_baseline")
    assert not pair.calls
    with pytest.raises(ValueError,match="MODE_INVALID"):
        KubernetesTransition(pair.envs,cfg,runner=pair.runner,candidate_binding="automatic-discovery")
    assert not pair.calls


def test_input_validation_uses_same_read_only_transition_gate(tmp_path):
    pair=Pair();clock=Clock();cfg,path=late_inputs(tmp_path,pair)
    for side in cfg:
        cfg[side]["executors"]={"input_validation":"kubernetes"}
        cfg[side]["input_validation"]=cfg[side].pop("request_binding")
    def sleep(delay):
        clock.sleep(delay)
        if not path.exists():path.write_bytes(canonical_json(pair.worlds[1].target))
    gate=KubernetesTransition(pair.envs,cfg,runner=pair.runner,clock=clock,sleep=sleep,
        timeout=.04,poll_interval=.01,candidate_binding="after_baseline")
    gate.prepare_baseline();gate.candidate_ready()
    assert gate.report()["events"][-1]=="CANDIDATE_READY_OBSERVED"
    assert all("get" in call for call in pair.calls)


def test_mixed_late_binding_waits_for_both_http_targets_and_rejects_stale_second_file(tmp_path):
    pair=Pair();clock=Clock();cfg,path=late_inputs(tmp_path,pair)
    second=tmp_path/'late-input-validation.json'
    for side in cfg:
        cfg[side]['executors'].update(input_validation='kubernetes',container_config='kubernetes')
        cfg[side]['input_validation']=dict(cfg[side]['request_binding'])
    cfg['candidate']['input_validation']['target']=str(second)
    second.write_bytes(canonical_json(pair.worlds[1].target))
    with pytest.raises(ValueError,match='MUST_BE_FRESH'):
        KubernetesTransition(pair.envs,cfg,runner=pair.runner,candidate_binding='after_baseline')
    assert not pair.calls
    second.unlink()
    def sleep(delay):
        clock.sleep(delay)
        if not path.exists():path.write_bytes(canonical_json(pair.worlds[1].target))
        elif not second.exists():second.write_bytes(canonical_json(pair.worlds[1].target))
    gate=KubernetesTransition(pair.envs,cfg,runner=pair.runner,clock=clock,sleep=sleep,
        timeout=.04,poll_interval=.01,candidate_binding='after_baseline')
    gate.prepare_baseline();gate.candidate_ready()
    assert second.exists() and clock.value>=.02
    assert gate.report()['events'][-1]=='CANDIDATE_READY_OBSERVED'
    assert all('get' in call and 'exec' not in call for call in pair.calls)


def test_baseline_transition_allows_unimplemented_checks_but_requires_completed_probe():
    rows=lambda *states:[SimpleNamespace(execution=SimpleNamespace(status=state)) for state in states]
    assert application._baseline_ran_without_abort(rows(ExecStatus.COMPLETED,ExecStatus.NOT_RUN))
    assert not application._baseline_ran_without_abort(rows(ExecStatus.NOT_RUN))
    assert not application._baseline_ran_without_abort(rows(ExecStatus.COMPLETED,ExecStatus.ABORTED))


@pytest.mark.parametrize("case", ["collection-gap", "unexpected-abort", "cleanup-error", "no-measurement", "still-running"])
def test_reviewed_collection_failures_do_not_skip_an_independently_bound_candidate(tmp_path, monkeypatch, case):
    pair = Pair(stop=case != "still-running")
    clock = Clock()
    pack = load_pack(Path(__file__).resolve().parents[1] / "packs/PACK-BASELINE")
    failures = {
        "LIF-10": "TERMINATION_OBSERVATION_INCOMPLETE",
        "OBS-11": "COLLECTION_STATUS_UNAVAILABLE",
        "OBS-03": "EXECUTOR_FAILURE",
    }
    if case == "unexpected-abort":
        failures["LIF-10"] = failures["OBS-11"] = "EXECUTOR_FAILURE"
    checks = [*failures, "PLT-01"]
    implementations = {pack.checks[check].executor: "kubernetes" for check in checks}
    pol = policy(pack.ref(), scope={"include": checks})
    plan = select(pack, pair.envs, pol, mode=Mode.update)
    targets = {side: tmp_path / f"{side}.json" for side in ("baseline", "candidate")}
    targets["baseline"].write_bytes(canonical_json(pair.worlds[0].target))
    config = {
        "update": {"mode": "external", "kubernetes_candidate_binding": "after_baseline", "allowed_checks": checks,
                   REVIEWED_NORMAL_OPTION: True, REVIEW_ALL_SELECTED: True},
        "executors": implementations,
        "check_config": {check: selectors for check in checks if (selectors := reviewed_check_settings(check))},
        "sides": {},
    }
    for i, (side, path) in enumerate(targets.items(), 1):
        sections = {name: {"target": str(path)} for name in implementations}
        sections["request_termination"]["prepared"] = str(tmp_path / f"{side}-recording.json")
        sections["run_binding"] = {"OBS-11": {"record_session": f"{i:032x}"}}
        config["sides"][side] = sections

    def publish_candidate(delay):
        clock.sleep(delay)
        if not targets["candidate"].exists():
            targets["candidate"].write_bytes(canonical_json(pair.worlds[1].target))

    def transition(environments, side_configs, options):
        return KubernetesTransition(environments, side_configs, runner=pair.runner, clock=clock,
                                    sleep=publish_candidate, timeout=.04, poll_interval=.01,
                                    candidate_binding=options["kubernetes_candidate_binding"])

    monkeypatch.setattr(application, "_kubernetes_transition", transition)

    def row(cfg, side, check, reason, origin=DataOrigin.EXAMPLE, *, cleanup_errors=()):
        status = ExecStatus.ABORTED if reason is not None else ExecStatus.COMPLETED
        return SimpleNamespace(check_id=check, side=side, data_origin=origin, execution=SimpleNamespace(
            status=status, abort_reason=reason, attempt_id=cfg.attempt_id, cleanup_errors=cleanup_errors))

    def fake_dispatch(store, pack, plan, cfg, *, only_side):
        current = cfg.side_configs[only_side.value]
        if only_side == Side.baseline:
            # Stand-ins used solely for the gate. No measured fixture is persisted as EVD.
            origin = DataOrigin.EXAMPLE if case == "no-measurement" else DataOrigin.MEASURED
            cleanup = ("FIXTURE_CLEANUP_UNVERIFIED",) if case == "cleanup-error" else ()
            return [row(cfg, only_side, check, reason, cleanup_errors=cleanup if check == "OBS-11" else ())
                    for check, reason in failures.items()] + [row(cfg, only_side, "PLT-01", None, origin)]
        if current.abort_reason is None:
            assert pair.candidate_polls > 0
            assert current.kubernetes_target_pins == dict.fromkeys(
                implementations, sha256_hex(canonical_json(pair.worlds[1].target)))
        return [row(cfg, only_side, check, current.abort_reason or current.check_abort_reasons.get(check))
                for check in checks]

    monkeypatch.setattr(application, "run_plan_locked", fake_dispatch)
    side_inputs = {side: for_side(config, side) for side in targets}
    store = Store(tmp_path / "store")
    rows, _, errors, _, _ = application._run_update_sides(
        store, pack, plan, pair.envs, config, tmp_path, ("external", side_inputs, {}), [],
        False, {}, {}, None)
    original = {entry.check_id: entry.execution.abort_reason for entry in rows if entry.side == Side.baseline}
    candidate = {entry.check_id: entry.execution.abort_reason for entry in rows if entry.side == Side.candidate}
    assert original == {**failures, "PLT-01": None}
    if case in {"collection-gap", "unexpected-abort"}:
        blocked = "REVIEWED_NORMAL_BASELINE_CHECK_ABORTED"
        independent = None if case == "collection-gap" else blocked
        assert candidate == {"LIF-10": independent, "OBS-11": independent, "OBS-03": blocked, "PLT-01": None}
        assert not errors
    else:
        reason = "BASELINE_EXECUTION_FAILED" if case == "cleanup-error" else "KUBERNETES_TRANSITION_UNVERIFIED"
        assert candidate == dict.fromkeys(checks, reason)
        assert pair.candidate_polls == 0
    assert pair.calls and all("get" in call for call in pair.calls)


def test_selected_target_hash_is_consumed_by_real_registry_before_any_io(tmp_path,monkeypatch):
    environment_=env();target_=target(environment_);path=tmp_path/"target.json"
    expected=sha256_hex(canonical_json(target_))
    path.write_bytes(canonical_json(target_))
    factory=registry.resolve_executor("request_binding","kubernetes")
    executor=factory({"request_binding":{"target":str(path)},"_kubernetes_target_sha256":expected})
    assert executor._expected_target_sha256==expected
    target_["model_mapping"]["api_model"]="replaced-api-name";path.write_bytes(canonical_json(target_))
    def forbidden(*a,**k):raise AssertionError("changed target must fail before process/network")
    monkeypatch.setattr(subprocess,"Popen",forbidden);monkeypatch.setattr(socket,"socket",forbidden)
    with pytest.raises(ValueError,match="KUBERNETES_REQUEST_BINDING_CONFIGURATION_INVALID"):
        executor.run(baseline_pack().checks["REQ-11"],environment_,deepcopy(VALUES),VllmAdapter(),tmp_path/"work")


@pytest.mark.parametrize("mode",["normal","missing","swapped"])
def test_existing_update_cli_delayed_identity_or_abort_retains_baseline(tmp_path,monkeypatch,mode):
    pair=Pair();clock=Clock();cfg,path=late_inputs(tmp_path,pair)
    def sleep(delay):
        clock.sleep(delay)
        if mode!="missing" and not path.exists():path.write_bytes(canonical_json(pair.worlds[1].target))
    original=application.KubernetesTransition
    def gate(*args,**kwargs):
        result=original(*args,**kwargs,runner=pair.runner,clock=clock,sleep=sleep)
        ready=result.candidate_ready
        def selected():
            ready()
            if mode=="swapped":
                changed=deepcopy(pair.worlds[1].target);changed["model_mapping"]["api_model"]="swapped"
                path.write_bytes(canonical_json(changed))
        result.candidate_ready=selected
        return result
    monkeypatch.setattr(application,"KubernetesTransition",gate)
    monkeypatch.setitem(registry.EXECUTORS,"request_binding:kubernetes",lambda raw:KubernetesRequestBindingExecutor(
        raw["request_binding"],runner=pair.runner,expected_target_sha256=raw.get("_kubernetes_target_sha256")))
    def forbidden(*a,**k):raise AssertionError("no actual infrastructure")
    monkeypatch.setattr(subprocess,"Popen",forbidden);monkeypatch.setattr(socket,"socket",forbidden)
    pack=baseline_pack();pol=policy(pack.ref(),scope={"include":["REQ-11"]},values={"REQ-11":VALUES})
    env_paths=[]
    for index,environment_ in enumerate(pair.envs):
        p=tmp_path/(str(index)+"-env.json");p.write_bytes(canonical_json(environment_.to_dict()));env_paths.append(p)
    policy_path=tmp_path/"policy.json";policy_path.write_bytes(canonical_json(pol.to_dict()))
    config=tmp_path/"guard.toml"
    config.write_text('[executors]\nrequest_binding="kubernetes"\n[adapter]\nname="vllm"\n[update]\nmode="external"\nkubernetes_candidate_binding="after_baseline"\ntransition_timeout=0.04\ntransition_poll_interval=0.01\n'+
        ''.join('[sides.'+side+'.request_binding]\ntarget='+json.dumps(cfg[side]["request_binding"]["target"].replace('\\','/'))+'\n' for side in cfg))
    store_path=tmp_path/"store"
    result=CliRunner().invoke(app,["update","--pack",str(pack.path),"--baseline",str(env_paths[0]),"--candidate",str(env_paths[1]),
        "--policy",str(policy_path),"--config",str(config),"--store",str(store_path),"--output",str(tmp_path/"updates"),"--as-of",T0.isoformat()])
    assert result.exit_code==(0 if mode=="normal" else 1),(result.output,repr(result.exception))
    store=Store(store_path);evds=list(store.find_latest("EVD",lambda e:True));rpt,=store.find_latest("RPT",lambda e:True)
    base=next(e for e in evds if e.side.value=="baseline");candidate=next(e for e in evds if e.side.value=="candidate")
    assert base.execution.status.value=="COMPLETED" and base.artifacts and base.ref() in rpt.inputs_manifest
    assert candidate.execution.status.value==("COMPLETED" if mode=="normal" else "ABORTED")
    assert candidate.ref() in rpt.inputs_manifest and len(list(store.iter_kind("RES")))==2
    if mode!="normal":assert not pair.worlds[1].packets
