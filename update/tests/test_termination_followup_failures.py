"""LIF-10/OBS-02: a failing final transport/reader report keeps the facts already projected.

The final `cprobe.report()` and `reader.report()` run after the requests were sent and the
native session was captured. Before 2026-12-08 they were unguarded, so a failure there became
an executor exception and dropped the deadline/state conflict candidates. Now each failure is a
recorded collection gap (diagnostic + cleanup code), and the reviewed collection abort reason
(`application._REVIEWED_COLLECTION_ABORTS`) stays exactly `TERMINATION_OBSERVATION_INCOMPLETE`.
Same pattern as `test_stream_buffer_followup_failures.py`.
"""
import json
import socket
import subprocess
import pytest
from typer.testing import CliRunner
from guard.cli import app
from guard.executors import kubernetes_observation_state as state
from guard.executors import kubernetes_request_termination as termination
from guard.executors.kubernetes_lifecycle_capture import KubernetesLifecycleReader
from guard.models import canonical_json
from guard.runtime import kubernetes_http as http
from guard.runtime.kubernetes_http import KubernetesHTTP
from guard.store import Store
from tests.builders import assert_security_only,assert_unconfirmed_security_failure,policy,T0
from tests.test_lifecycle_capture import case,external,revised  # noqa: F401  (fixtures of `group`)
from tests.test_lifecycle_sensor import writer_factory  # noqa: F401
from tests.test_kubernetes_lifecycle import group,target as native_target
from tests.test_a1_kubernetes_request_termination_product import inputs as termination_inputs
from tests.test_a1_observation_state_product import inputs as state_inputs

PRIVATE='EXAMPLE_FINAL_REPORT_PRIVATE_ERROR'
REVIEWED_ABORT='TERMINATION_OBSERVATION_INCOMPLETE'


def test_reviewed_collection_abort_reason_is_the_executor_abort_reason():
    from guard.application import _REVIEWED_COLLECTION_ABORTS
    assert _REVIEWED_COLLECTION_ABORTS['LIF-10']==REVIEWED_ABORT


def fail_final_reports(monkeypatch,module,cls):
    """`cls.report` raises only after the native session capture returned (the final boundary)."""
    captured=[]
    original_capture=module.capture_session
    def capture(*args,**kwargs):
        packet=original_capture(*args,**kwargs);captured.append(True);return packet
    monkeypatch.setattr(module,'capture_session',capture)
    original=cls.report
    def report(self):
        value=original(self)
        if captured:raise OSError(PRIVATE)
        return value
    monkeypatch.setattr(cls,'report',report)
    return captured


def run_cli(tmp_path,world,values,pack,monkeypatch,check_id,section):
    monkeypatch.setattr(http,'capture_pipes',world.runner)
    monkeypatch.setattr('guard.executors.kubernetes_lifecycle_capture.capture_pipes',world.runner)
    def forbidden(*a,**kw):raise AssertionError('unexpected runtime')
    monkeypatch.setattr(subprocess,'Popen',forbidden);monkeypatch.setattr(socket,'socket',forbidden)
    pol=policy(pack.ref(),scope={'include':[check_id]},values={check_id:values})
    for name,value in [('environment',world.group.env.to_dict()),('policy',pol.to_dict()),('target',world.target)]:
        (tmp_path/(name+'.json')).write_bytes(canonical_json(value))
    cfg=tmp_path/'guard.toml';cfg.write_text('[executors]\n'+section+'="kubernetes"\n[adapter]\nname="vllm"\n['+section+']\ntarget='
        +json.dumps(str(tmp_path/'target.json'))+'\nprepared='+json.dumps(str(tmp_path/'prepared/manifest.json'))+'\n',encoding='utf-8')
    runner=CliRunner();common=['--store',tmp_path/'store','--config',cfg]
    def cli(args,expected=0):
        result=runner.invoke(app,list(map(str,args)));assert result.exit_code==expected,(args,result.output,result.exception)
        assert PRIVATE not in result.output
    cli(['select','--pack',pack.path,'--env',tmp_path/'environment.json','--policy',tmp_path/'policy.json',*common])
    plan,=Store.read_only(tmp_path/'store').iter_kind('PLAN')
    assert next(i for i in plan.items if i.check_id==check_id).selected
    # The failed final report is a cleanup code, so `run` reports incomplete cleanup (exit 1).
    cli(['run','--plan',plan.id,'--pack',pack.path,*common],1)
    cli(['judge','--plan',plan.id,'--as-of',T0.isoformat(),*common]);cli(['verify',*common])
    store=Store.read_only(tmp_path/'store');e,=store.iter_kind('EVD');res,=store.iter_kind('RES')
    assert_unconfirmed_security_failure(res);assert_security_only(res)
    assert PRIVATE not in canonical_json(e.to_dict()).decode()
    logs=[(tmp_path/'store'/a.path).read_bytes() for a in e.artifacts]
    assert logs and all(PRIVATE.encode() not in body for body in logs)
    return e,logs


@pytest.mark.parametrize('boundary',['http','reader'])
def test_lif10_final_report_failure_keeps_deadline_candidates(tmp_path,group,native_target,monkeypatch,boundary):
    world,values,pack,_=termination_inputs(tmp_path,group,native_target,'normal')
    captured=fail_final_reports(monkeypatch,termination,KubernetesHTTP if boundary=='http' else KubernetesLifecycleReader)
    code=termination.HTTP_REPORT_UNAVAILABLE if boundary=='http' else termination.READER_REPORT_UNAVAILABLE
    e,logs=run_cli(tmp_path,world,values,pack,monkeypatch,'LIF-10','request_termination')
    assert captured
    assert e.execution.status.value=='ABORTED'
    assert e.execution.abort_reason==REVIEWED_ABORT
    assert code in e.execution.cleanup_errors
    assert any(code.encode() in body for body in logs)
    # The candidates projected before the final report remain in the evidence.
    assert e.observations['termination_binding_observed'].value
    candidates=e.observations['termination_deadline_conflict_candidates'].value
    assert candidates and all(c['confirmed_violation'] is False for c in candidates)
    assert all(c['scope']=='worker_batch' and c['declared_elapsed_ns']>20_000_000 for c in candidates)
    assert e.observations['termination_scope_complete'].value is False
    assert e.observations['worker_gpu_release_verified'].value is False


@pytest.mark.parametrize('boundary',['http','reader'])
def test_obs02_final_report_failure_keeps_state_conflict_candidates(tmp_path,group,native_target,monkeypatch,boundary):
    # `before-shape`: the selected normal control fails its shape, projecting one state conflict candidate.
    world,values,pack,_=state_inputs(tmp_path,group,native_target,monkeypatch,'before-shape')
    captured=fail_final_reports(monkeypatch,state,KubernetesHTTP if boundary=='http' else KubernetesLifecycleReader)
    code=state.HTTP_REPORT_UNAVAILABLE if boundary=='http' else state.READER_REPORT_UNAVAILABLE
    e,logs=run_cli(tmp_path,world,values,pack,monkeypatch,'OBS-02','observation_state')
    assert captured
    assert e.execution.status.value=='ABORTED'
    assert e.execution.abort_reason==REVIEWED_ABORT
    assert code in e.execution.cleanup_errors
    assert any(code.encode() in body for body in logs)
    candidates=e.observations['state_conflict_candidates'].value
    assert len(candidates)==1 and candidates[0]['confirmed_violation'] is False
    for k in ('state_scope_complete','independent_worker_state_verified','state_semantics_verified'):assert e.observations[k].value is False
