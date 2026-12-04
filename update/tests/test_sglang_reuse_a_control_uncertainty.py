"""EXAMPLE runner regression: no live HTTP, engine, replay or GPU execution."""
from copy import deepcopy
import json

import pytest

from guard.adapters.engine_provider import get_provider
from guard.executors.registry import build_executor
from guard.executors.run_binding import effective_values
from guard.models import utcnow
from guard.executors import kubernetes_candidate_request_control as implementation
from guard.adapters import sglang_request_identity_control as control
from tests.test_sglang_request_identity_control import world,PACK


PRIVATE='EXAMPLE-private-transport-error'


def run(tmp_path,monkeypatch,version='0.5.23',*,fail=None,check='LIF-10',key_failure=False,unbound_assignment=False):
    env,_,_,cfg,policy,_,runner,calls,_=world(tmp_path,monkeypatch,version,check,
        include_request_flow=True,include_scheduler_flow=True)
    dispatched=[];collect_calls=[]
    def wrapped_runner(argv,**kwargs):
        if 'exec' in argv and 'input_bytes' in kwargs:
            request,=json.loads(kwargs['input_bytes'])['requests']
            dispatched.append(request['id'])
            if request['id']==fail:
                return {'returncode':1,'stdout_bytes':b'','stderr_bytes':PRIVATE.encode(),'capture':{'complete':True}}
        return runner(argv,**kwargs)
    if key_failure:
        original_key=control.read_key;reads=[]
        def read_key(path):
            reads.append(path)
            if len(reads)==2:raise OSError(PRIVATE)
            return original_key(path)
        monkeypatch.setattr(control,'read_key',read_key)
    original_collect=implementation.collect
    def collect(*args,**kwargs):
        collect_calls.append(True)
        native=original_collect(*args,**kwargs)
        if unbound_assignment:
            summary=native['projection']['recordings'][0]['summary']
            row=deepcopy(summary['assignments'][0]);row.update(asgi_request_hmac_sha256=None,
                asgi_invocation_hmac_sha256=None,scope_identity_matched=False)
            summary['assignments'].append(row)
        return native
    monkeypatch.setattr(implementation,'collect',collect)
    monkeypatch.setattr(implementation,'sleep',lambda duration:None)
    executor=build_executor('request_termination','kubernetes',{'request_termination':cfg},engine='sglang',version=version)
    executor.runner=wrapped_runner
    # Issue this execution's binding after fixture/import setup. Keep the
    # existing expiration checks and every policy value; setup's activation
    # is not reused for the executor invocation.
    _,values=effective_values(PACK.checks[check],cfg,env,policy,side='baseline',
        attempt_id='EXAMPLE-candidate-request',issued_at=utcnow())
    draft=executor.run(PACK.checks[check],env,values,get_provider('sglang').adapter(),tmp_path/'work')
    result=json.loads(draft.artifacts[0].path.read_bytes())
    assert PRIVATE not in json.dumps(result)
    return result,dispatched,collect_calls,calls


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_successful_fixed_sequence_still_runs_once_without_deadline_promotion(tmp_path,monkeypatch,version):
    result,dispatched,collects,_=run(tmp_path,monkeypatch,version)
    assert dispatched==['lif10-before','lif10-disconnect','lif10-after'] and len(collects)==1
    for trial in result['trials']:
        trace=trial['execution_trace']
        assert trace['stage']=='complete' and trace['transport_call_state']=='returned'
        assert trace['error_category'] is None and trace['executor_transport_call_elapsed_ns']>=0
        assert trial['skip_reason'] is trial['skipped_after_case'] is None
    assert result['whole_scope_complete'] is result['worker_gpu_release_verified'] is False


@pytest.mark.parametrize('failed_case',['before','disconnect'])
def test_transport_exception_preserves_identity_and_halts_lif10_without_a_replay(tmp_path,monkeypatch,failed_case):
    ticks=iter([10,20,30,38_000_000_030])
    monkeypatch.setattr(implementation,'monotonic_ns',lambda:next(ticks))
    result,dispatched,collects,_=run(tmp_path,monkeypatch,fail='lif10-'+failed_case)
    assert dispatched==(['lif10-before'] if failed_case=='before' else ['lif10-before','lif10-disconnect'])
    trials={t['case_id']:t for t in result['trials']};failed=trials[failed_case]
    assert failed['attempted'] and failed['external_request_hmac_sha256']
    trace=failed['execution_trace']
    assert trace['stage']=='transport_call' and trace['transport_call_state']=='raised'
    assert trace['error_category']=='kubernetes_binding_error'
    if failed_case=='disconnect':
        assert trace['executor_transport_call_elapsed_ns']==38_000_000_000
        assert failed['expected_http_request_sha256'] and 'outcome' not in failed
    for case in (['disconnect','after'] if failed_case=='before' else ['after']):
        skipped=trials[case]
        assert skipped['attempted'] is False and skipped['execution_trace']['transport_call_state']=='not_called'
        assert skipped['skip_reason']=='prior_transport_outcome_unverified' and skipped['skipped_after_case']==failed_case
        assert skipped['external_request_hmac_sha256'] is None
        assert skipped['observed_assignment_count_for_external_id']==0 and skipped['observed_invocation_hmac_sha256']==[]
    assert len(collects)==1  # One ordinary guarded collection attempt; no repair/reset.
    assert failed['expected_client_close'] is False and result['transport']['collection_gap'] is True
    assert result['worker_gpu_release_verified'] is result['whole_scope_complete'] is False


def test_setup_failure_is_not_a_submitted_attempt_or_an_unbound_assignment(tmp_path,monkeypatch):
    result,dispatched,collects,_=run(tmp_path,monkeypatch,key_failure=True,unbound_assignment=True)
    assert dispatched==['lif10-before'] and len(collects)==1
    trials={t['case_id']:t for t in result['trials']};disconnect=trials['disconnect'];after=trials['after']
    assert disconnect['attempted'] is False
    trace=disconnect['execution_trace']
    assert trace['stage']=='request_identity' and trace['transport_call_state']=='not_called'
    assert trace['error_category']=='os_error' and trace['executor_transport_call_elapsed_ns'] is None
    assert after['skip_reason']=='prior_control_setup_unverified' and after['skipped_after_case']=='disconnect'
    for t in (disconnect,after):
        assert t['observed_assignment_count_for_external_id']==0 and t['observed_invocation_hmac_sha256']==[]
        assert t['native_flow_candidates']==[]


def test_other_check_sequence_gate_is_unchanged(tmp_path,monkeypatch):
    result,dispatched,collects,_=run(tmp_path,monkeypatch,fail='lif10-disconnect',check='REQ-12')
    trials={t['case_id']:t for t in result['trials']}
    assert dispatched==['lif10-before','lif10-repeat','lif10-disconnect'] and len(collects)==1
    assert trials['replacement']['skip_reason']=='prior_disconnect_control_unverified'
    assert trials['after']['attempted'] is True and trials['after']['execution_trace']['transport_call_state']=='raised'
    assert not any(g.startswith('CANDIDATE_REQUEST_SEQUENCE_HALTED:') for g in result['missing'])
