"""Provider interval CPU examples and preserved HTTP receipts, never GPU proof."""
from copy import deepcopy
import json
import os
from pathlib import Path

import pytest

from guard.adapters.sglang_scheduler_flow_analysis import (
    SglangReuseATerminationCapture, sglang_reuse_a_close_receipt_anchor,
    sglang_reuse_a_review_termination_provider_receipts as review,
    sglang_reuse_a_termination_elapsed_bounds as elapsed,
)
from guard.models import canonical_json, sha256_hex


@pytest.mark.parametrize('lower,upper,error,expected',[
    (500,600,0,True),(None,600,0,True),(1100,None,0,False),
    (None,1100,0,None),(999,1001,0,None),(999,999,None,None),
])
def test_completion_bounds_never_treat_a_late_upper_bound_or_missing_error_as_late(lower,upper,error,expected):
    anchor={'lower_ns':1_000_000_000,'upper_ns':1_000_000_000}
    end={'lower_ns':None if lower is None else 1_000_000_000+lower*1_000_000,
         'upper_ns':None if upper is None else 1_000_000_000+upper*1_000_000}
    assert elapsed(anchor,end,error,0,1000)['within_delay'] is expected


def example(version,mode):
    context=dict(pid=95,start_ticks=123,uid=2000,boot_sha256='a'*64,pid_namespace=100,
                 time_namespace=200,time_offsets_sha256='b'*64)
    scopes=['asgi_transport','engine_core','frontend_request','gpu_transfers','kv_references','scheduler_state','worker_batch']
    scope={'schema':'guard-sglang-owned-termination-scope/1','cycle_id':'R47-scope-dev-EXAMPLE','version':version,
        **{k:{'kind':kind,'id':kind+'-EXAMPLE','revision':1,'sha256':h*64}
           for k,kind,h in [('plan_ref','PLAN','1'),('policy_ref','POL','2'),('environment_ref','ENV','3')]},
        'attempt_id':'EXAMPLE-only','case_id':'disconnect','event_kind':'disconnect','protocol':'sse',
        **{k:h*64 for k,h in [('target_sha256','4'),('binding_sha256','5'),('source_manifest_sha256','6'),
            ('native_packet_sha256','7'),('external_request_hmac_sha256','8'),('asgi_invocation_hmac_sha256','9'),
            ('native_request_hmac_sha256','a'),('device_uuid_sha256','c')]},
        'attempt_hmac_sha256':None,'worker_context':context,'termination_max_delay_ms':1000,'termination_required_scopes':scopes}
    if mode=='within': scope.update(event_kind='normal',protocol='plain',case_id='normal')
    scope_sha=sha256_hex(canonical_json(scope))
    anchor={'schema':'guard-sglang-termination-anchor/1','scope_sha256':scope_sha,
        'kind':'client_response_eof' if mode=='within' else 'client_disconnect',
        'context':{**context,'pid':999,'start_ticks':321,'uid':1000,'pid_namespace':999},
        'interval_ns':{'lower_ns':1_000_000_000,'upper_ns':1_010_000_000},
        'uncertainty_ns':1_000_000,'source_original_sha256':'d'*64,'source_receipt_sha256':'e'*64}
    interval={'lower_ns':1_500_000_000,'upper_ns':1_600_000_000}
    if mode=='upper-only-late': interval={'lower_ns':None,'upper_ns':3_000_000_000}
    if mode=='late': interval={'lower_ns':3_000_000_000,'upper_ns':3_100_000_000}
    leases=[{'kind':kind,'lease_hmac_sha256':sha256_hex(kind.encode()),'ownership':'request_exclusive',
        'disposition':'returned','return_interval_ns':{'lower_ns':1_600_000_000,'upper_ns':1_650_000_000},
        'references_remaining':0,'deferred_flush_pending':False,'source_event_sha256':sha256_hex((kind+'-event').encode())}
        for kind in ('kv','transfer','output')]
    leases.append({**deepcopy(leases[0]),'lease_hmac_sha256':'f'*64,'ownership':'shared',
        'disposition':'retained','return_interval_ns':None,'references_remaining':5,'deferred_flush_pending':None})
    provider={'schema':'guard-sglang-request-termination-provider/1','scope_sha256':scope_sha,
        'context':context,'device_uuid_sha256':scope['device_uuid_sha256'],'uncertainty_ns':2_000_000,
        'completion':{'basis':'independent_request_device_completion','interval_ns':interval,
            'coverage':{'all_request_work':True,'all_transfers':True,'all_output_work':True},'generation_sha256':'0'*64},
        'resource_inventory_sha256':'1'*64,'resource_inventory_complete':True,
        'expected_exclusive_counts':{'kv':1,'transfer':1,'output':1},'leases':leases,
        'added_synchronization':False,'observer_added_wait_ns':0,'uninstrumented_control_sha256':'2'*64}
    pins={'anchor':'3'*64,'provider':'4'*64}
    def issuer(role,requested_scope,raw_sha):
        ctx=anchor['context'] if role=='anchor' else context
        return SglangReuseATerminationCapture(role,requested_scope,raw_sha,
            sha256_hex(canonical_json(ctx)),pins[role],sha256_hex(('EXAMPLE-'+role).encode()))
    return scope,anchor,provider,pins,issuer


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('mode',['within','upper-only-late','late','no-issuer'])
def test_owned_independent_receipt_examples_keep_source_qualification_and_all_seven_scopes(version,mode):
    scope,anchor,provider,pins,issuer=example(version,mode)
    a,b=canonical_json(anchor),canonical_json(provider);before=deepcopy((scope,anchor,provider))
    result=review(scope=scope,anchor_raw=a,anchor_sha256=sha256_hex(a),provider_raw=b,provider_sha256=sha256_hex(b),
        verify_capture=None if mode=='no-issuer' else issuer,expected_source_pins=pins)
    assert (scope,anchor,provider)==before
    assert len(result['required_scope_status'])==7
    assert all(r['termination_verified'] is False for r in result['required_scope_status'])
    assert result['device_completion_verified'] is result['allocator_return_verified'] is result['termination_deadline_verified'] is False
    assert result['native_producer_admitted'] is result['producer_authenticated'] is result['whole_scope_complete'] is False
    assert result['shared_resources'][0]['disposition']=='retained'
    if mode=='no-issuer':
        assert result['qualified_conditions'] is None and result['source_qualified'] is False
    else:
        expected=True if mode=='within' else False if mode=='late' else None
        assert result['qualified_conditions']['all_device_work_completed_within_delay'] is expected
        assert result['qualified_conditions']['exclusive_resources_returned_within_delay'] is True
        assert bool(result['violation_candidates']) is (mode=='late')
        if mode=='late':assert result['violation_candidates'][0]['source_qualified'] is True


def test_pending_deferred_release_and_missing_provider_cannot_be_filled_from_logical_kv_state():
    scope,anchor,provider,pins,issuer=example('0.5.23','within');provider['leases'][0]['deferred_flush_pending']=True
    a,b=canonical_json(anchor),canonical_json(provider)
    result=review(scope=scope,anchor_raw=a,anchor_sha256=sha256_hex(a),provider_raw=b,provider_sha256=sha256_hex(b),
        verify_capture=issuer,expected_source_pins=pins)
    assert result['qualified_conditions']['exclusive_resources_returned_within_delay'] is None
    missing=review(scope=scope,anchor_raw=a,anchor_sha256=sha256_hex(a))
    assert missing['provider_collected'] is False and missing['qualified_conditions'] is None


@pytest.mark.parametrize('protocol,event,kind',[('sse','normal','client_response_eof'),('plain','timeout','client_timeout')])
def test_normal_and_timeout_source_anchor_kinds_are_explicit(protocol,event,kind):
    scope,anchor,provider,pins,issuer=example('0.5.23','within')
    scope.update(protocol=protocol,event_kind=event,case_id=event)
    digest=sha256_hex(canonical_json(scope));anchor.update(kind=kind,scope_sha256=digest);provider['scope_sha256']=digest
    a,b=canonical_json(anchor),canonical_json(provider)
    result=review(scope=scope,anchor_raw=a,anchor_sha256=sha256_hex(a),provider_raw=b,provider_sha256=sha256_hex(b),
        verify_capture=issuer,expected_source_pins=pins)
    assert result['qualified_conditions']['all_device_work_completed_within_delay'] is True
    assert result['whole_scope_complete'] is False


def test_optional_analysis_connection_preserves_old_missing_source_output():
    from guard.adapters.sglang_scheduler_flow_analysis import analyze
    scope,_,_,_,_=example('0.5.23','within')
    prepared={'version':'0.5.23','request_identity':{'lif10':{'native_scheduler_flow_enabled':True,'session':'a'*32}}}
    trial={'case_id':scope['case_id'],'attempted':False,'external_request_hmac_sha256':scope['external_request_hmac_sha256']}
    old=analyze(prepared,None,[trial],'lif10')
    new=analyze(prepared,None,[trial],'lif10',termination_provider_inputs={scope['case_id']:{'scope':scope}})
    extra=new.pop('independent_termination_evidence')[scope['case_id']]
    assert new==old and extra['existing_request_worker_lineage_matched'] is False
    assert extra['provider_collected'] is False and extra['qualified_conditions'] is None


@pytest.mark.parametrize('side,expected',[('candidate','d267be1a17dad4a4af44f034936b350e8305ab877cfbbb73d0ea766353cdc5e5'),
                                        ('baseline','87d4fd4af12f9d9fa5e1eb5dc5b057cff77961db6080747da3bfde0cb22625f3')])
def test_actual_r29_client_close_receipt_is_preserved_without_inventing_gpu_or_clock_error(side,expected):
    configured=os.environ.get('BYUL_A_R29_INPUT_ROOT')
    if not configured:pytest.skip('requires exact preserved R29 originals')
    raw=(Path(configured)/side/'restored-evidence/LIF-10/request-control.json').read_bytes()
    assert sha256_hex(raw)==expected
    d=json.loads(raw);trial,=[r for r in d['trials'] if r['case_id']=='disconnect']
    scope={'event_kind':'disconnect','protocol':'sse','binding_sha256':d['native']['binding_sha256']}
    anchor=sglang_reuse_a_close_receipt_anchor(d['transport'],scope=scope,request_sha256=trial['expected_http_request_sha256'])
    original,=d['transport']['client_close_clock_receipts']
    assert anchor['interval_ns']=={'lower_ns':original['close_started_monotonic_ns'],'upper_ns':original['close_finished_monotonic_ns']}
    assert anchor['uncertainty_ns'] is None and anchor['source_receipt_sha256']
    assert trial['capture_complete'] is False and trial['outcome']==200


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_existing_product_path_reads_provider_once_after_capture_without_adding_requests(tmp_path,monkeypatch,version):
    from guard.adapters.engine_provider import get_provider
    from guard.adapters.sglang_combined_preparation import validate_session
    from guard.executors import kubernetes_candidate_request_control as implementation
    from guard.models import utcnow
    from tests import test_sglang_request_identity_control as example_fixture
    from tests.test_sglang_request_identity_control import world,PACK
    # No elapsed-time claim is made by this CPU original/call-order fixture.
    # Its preparation and executor use one clock, as existing normal-attempt tests do.
    now=utcnow()
    monkeypatch.setattr(example_fixture,'utcnow',lambda:now)
    monkeypatch.setattr(implementation,'utcnow',lambda:now)
    env,_,prepared,cfg,_,values,runner,calls,_=world(tmp_path,monkeypatch,version,'LIF-10',
        include_request_flow=True,include_scheduler_flow=True)
    values.update(termination_max_delay_ms=1000,termination_required_scopes=example(version,'within')[0]['termination_required_scopes'])
    monkeypatch.setattr(implementation,'sleep',lambda _:None)  # This owned fixture has no actual control clock.
    reads=[]
    def read_existing(actual_prepared,native,trials,report):
        assert actual_prepared==prepared and native is not None
        assert calls['http']==['before','disconnect','after']
        reads.append(1);inputs={}
        records=native['projection']['recordings']
        worker=next(r['summary']['context'] for r in records if r['summary'].get('scheduler_flow'))
        for trial in trials:
            scope=example(version,'within')[0]
            assigned,= [a for r in records for a in r['summary']['assignments']
                        if a['asgi_request_hmac_sha256']==trial['external_request_hmac_sha256']]
            scope.update(case_id=trial['case_id'],event_kind='disconnect' if trial['case_id']=='disconnect' else 'normal',
                protocol='sse' if trial['case_id']=='disconnect' else 'plain',worker_context=worker,
                external_request_hmac_sha256=trial['external_request_hmac_sha256'],
                asgi_invocation_hmac_sha256=assigned['asgi_invocation_hmac_sha256'],
                native_request_hmac_sha256=assigned['native_request_hmac_sha256'],
                attempt_hmac_sha256=trial.get('expected_attempt_hmac_sha256'),native_packet_sha256=native['packet_sha256'],
                **{k:native[k] for k in ('target_sha256','binding_sha256','environment_ref')})
            inputs[trial['case_id']]={'scope':scope}  # Device/lease producer is genuinely absent.
        return inputs
    executor=implementation.KubernetesCandidateRequestControlExecutor(cfg,runner=runner,
        prepared_validator=validate_session,termination_provider=read_existing)
    draft=executor.run(PACK.checks['LIF-10'],env,values,get_provider('sglang').adapter(),tmp_path/'work')
    summary=json.loads(draft.artifacts[0].path.read_bytes())
    assert reads==[1] and calls['http']==['before','disconnect','after'] and summary['native']
    for trial in summary['trials']:
        physical=trial['independent_termination_evidence']
        assert physical['existing_request_worker_lineage_matched'] is True
        assert physical['provider_collected'] is False and physical['qualified_conditions'] is None
    assert draft.observations['activation_scope_complete'].value is False
