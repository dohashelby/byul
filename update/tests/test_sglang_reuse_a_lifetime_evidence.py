"""Closed source-reference preservation; synthetic runners are not GPU proof."""
import json

import pytest

from guard.adapters.sglang_scheduler_flow_analysis import _source_reference,_request_lifetime_evidence
from guard.models import canonical_json,sha256_hex,utcnow


def sample():
    context=dict(pid=1,start_ticks=2,uid=1000,boot_sha256='a'*64,pid_namespace=3,
        time_namespace=4,time_offsets_sha256='b'*64)
    assignment=dict(asgi_request_hmac_sha256='c'*64,asgi_invocation_hmac_sha256='d'*64,
        native_request_hmac_sha256='e'*64,source_verified=True,scope_identity_matched=True,
        operation=1,call_seq=3,return_seq=4)
    record=dict(name='pid-1-2.jsonl',sha256='f'*64,bytes=1000,summary=dict(context=context,
        physical_process_binding_verified=True,recording_closed=True,assignments=[assignment],
        asgi=[dict(asgi_request_hmac_sha256='c'*64,asgi_invocation_hmac_sha256='d'*64,
                   phase='APP_ENTER',monotonic_ns=10,seq=2)]))
    trial=dict(case_id='before',attempted=True,external_request_hmac_sha256='c'*64)
    rows=[dict(point='ModelRunner.forward',operation=8,parent_operation=7,process_context=context,
        phase='RETURN',source_pair_verified=True,native_request_hmac_sha256='e'*64,
        assignment_invocation_hmac_sha256=['d'*64],
        state_after=dict(request_object_hmac_sha256='1'*64,kv_object_hmac_sha256='2'*64),
        source_reference=_source_reference(record,call_seq=5,return_seq=6))]
    return [record],trial,rows


def test_request_identity_and_sealed_wire_positions_are_retained_without_a_verdict():
    args=sample();result=_request_lifetime_evidence(*args)
    assert result['assignment']['source_reference']['recording_sha256']=='f'*64
    assert result['assignment']['source_reference']['call_seq']==3
    assert result['asgi_events'][0]['source_reference']['seq']==2
    assert result['scheduler_events'][0]['source_reference']['return_seq']==6
    assert not result['gaps']
    digest=result.pop('evidence_sha256')
    assert digest==sha256_hex(canonical_json(result))
    assert result['producer_authenticated'] is result['device_completion_verified'] is False
    assert result['allocator_return_verified'] is result['termination_deadline_verified'] is False


@pytest.mark.parametrize('fault',['not-attempted','duplicate-assignment','unphysical','unsealed',
    'missing-file-ref','missing-attempt','duplicate-header','nonreturn-worker'])
def test_unknown_or_ambiguous_evidence_stays_explicit(fault):
    records,trial,rows=sample();kwargs={}
    if fault=='not-attempted':trial.update(attempted=False,external_request_hmac_sha256=None)
    if fault=='duplicate-assignment':records[0]['summary']['assignments']*=2
    if fault=='unphysical':records[0]['summary']['physical_process_binding_verified']=False
    if fault=='unsealed':records[0]['summary']['recording_closed']=False
    if fault=='missing-file-ref':records[0].pop('sha256')
    if fault=='missing-attempt':trial['expected_attempt_hmac_sha256']='3'*64
    if fault=='duplicate-header':kwargs['external_unique']=False
    if fault=='nonreturn-worker':rows[0]['phase']='RAISE'
    result=_request_lifetime_evidence(records,trial,rows,**kwargs)
    assert result['gaps'] and result['device_completion_verified'] is False
    if fault in {'unsealed','missing-file-ref'}:
        assert result['assignment']['source_reference'] is None
    elif fault=='nonreturn-worker':assert not result['scheduler_events']
    else:assert result['assignment'] is None and not result['scheduler_events']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_existing_executor_preserves_each_normal_request_reference(tmp_path,monkeypatch,version):
    from guard.executors.registry import build_executor
    from guard.executors.run_binding import effective_values
    from guard.adapters.engine_provider import get_provider
    from guard.executors import kubernetes_candidate_request_control as implementation
    from tests.test_sglang_request_identity_control import world,PACK,PRIVATE
    env,_,_,cfg,policy,_,runner,calls,_=world(tmp_path,monkeypatch,version,'LIF-10',
        include_request_flow=True,include_scheduler_flow=True)
    monkeypatch.setattr(implementation,'sleep',lambda duration:None)
    executor=build_executor('request_termination','kubernetes',{'request_termination':cfg},engine='sglang',version=version)
    executor.runner=runner
    _,values=effective_values(PACK.checks['LIF-10'],cfg,env,policy,side='baseline',
        attempt_id='EXAMPLE-lifetime-reference',issued_at=utcnow())
    draft=executor.run(PACK.checks['LIF-10'],env,values,get_provider('sglang').adapter(),tmp_path/'work')
    artifact=json.loads(draft.artifacts[0].path.read_bytes())
    available={r['name']:r['sha256'] for r in artifact['native']['projection']['recordings']}
    assert calls['http']==['before','disconnect','after']
    for trial in artifact['trials']:
        evidence=trial['request_lifetime_evidence']
        assert evidence['external_request_hmac_sha256']==trial['external_request_hmac_sha256']
        assert evidence['assignment'] and evidence['scheduler_events']
        for ref in [evidence['assignment']['source_reference'],
                    *[e['source_reference'] for e in evidence['asgi_events']],
                    *[e['source_reference'] for e in evidence['scheduler_events']]]:
            assert ref is not None and available[ref['recording_name']]==ref['recording_sha256']
        assert evidence['allocator_return_verified'] is evidence['device_completion_verified'] is False
    assert PRIVATE not in json.dumps(artifact)
