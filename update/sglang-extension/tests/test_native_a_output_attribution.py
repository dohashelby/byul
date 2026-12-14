"""Metadata-only REQ11 worker-output -> consumer-receive attribution join.

Own EXAMPLE fixtures only: no HTTP server, engine, GPU or copied response body.
"""
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace
import pytest,yaml
from guard.models import Environment,CheckDef,canonical_json,sha256_hex
from guard_sglang.native_a.sglang_reuse_a_output_attribution import (
    SglangReuseAWorkerOutputOriginal,SglangReuseAConsumerReceiveOriginal,
    SglangReuseAOutputAttributionCapture,review_output_attribution)
from guard_sglang.native_a.sglang_reuse_a_identity_gateway_trials import SglangReuseAIdentityGatewayExecutor

VERSION='0.5.23'


def context(pid):
    return dict(pid=pid,start_ticks=pid,uid=1000,boot_sha256='b'*64,pid_namespace=pid,time_namespace=pid,
        time_offsets_sha256='c'*64)


@dataclass(frozen=True)
class FakeRequest:
    case_binding_sha256:str
    stream:bool


class FakePlan:
    def __init__(self,cases=('0-before','0-after')):
        self.scope=dict(version=VERSION,target_sha256='d'*64,source_manifest_sha256='e'*64)
        self.scope_sha='f'*64
        self.cases={name:dict() for name in cases}
        self._requests={name:FakeRequest(sha256_hex(('binding-'+name).encode()),index>=1)
            for index,name in enumerate(cases)}
        self.scopes={name:dict(case=name,index=index) for index,name in enumerate(cases)}
    def request(self,name):
        return self._requests[name]
    def scope_sha_for(self,name):
        return sha256_hex(canonical_json(self.scopes[name]))


def originals(plan,*,content_delta=None,binding_case=None,worker_context_pid=11,consumer_context_pid=12):
    workers={};consumers={}
    for name in plan.cases:
        scope_sha=plan.scope_sha_for(name)
        workers[name]=SglangReuseAWorkerOutputOriginal(version=VERSION,case_id=name,scope_sha256=scope_sha,
            native_request_hmac_sha256=sha256_hex(('native-'+name).encode()),context=context(worker_context_pid),
            stream=plan.request(name).stream,output_token_count=2,
            output_text_sha256=sha256_hex(('output-'+name).encode()),finish_reason='length')
        other=content_delta if content_delta is not None and name==content_delta[0] else None
        consumers[name]=SglangReuseAConsumerReceiveOriginal(version=VERSION,case_id=name,
            case_binding_sha256=plan.request(binding_case[1]).case_binding_sha256
                if binding_case is not None and name==binding_case[0] else plan.request(name).case_binding_sha256,
            scope_sha256=scope_sha,context=context(consumer_context_pid),connection_sha256='1'*64,
            stream=plan.request(name).stream,status=200,response_id_sha256='2'*64,
            content_sha256=sha256_hex(other[1].encode()) if other is not None else sha256_hex(('output-'+name).encode()),
            completion_tokens=2,chunk_count=1,first_sequence=1,last_sequence=1,terminal_observed=True,complete=True)
    return workers,consumers


def reviews(plan,*,missing_dispatch=None):
    gateway={'cases':{name:dict(gateway_original_consistent=True) for name in plan.cases}}
    native={'cases':{name:dict(dispatch_membership_observed=(name!=missing_dispatch),
        gateway_to_asgi_member_consistent=(name!=missing_dispatch),
        native_request_hmac_sha256=sha256_hex(('native-'+name).encode())) for name in plan.cases}}
    return gateway,native


def verifier(plan,*,damage=None):
    calls=[]
    def verify(**kw):
        calls.append(kw)
        binding=kw['binding']
        return SglangReuseAOutputAttributionCapture(VERSION,binding['case_id'],binding['case_binding_sha256'],
            binding['scope_sha256'],'0'*64 if damage=='worker' else binding['worker_original_sha256'],
            binding['consumer_original_sha256'],
            sha256_hex(canonical_json(kw['worker'].context if damage!='context' else {'pid':999})),
            sha256_hex(canonical_json(kw['consumer'].context)),'5'*64,
            plan.scope['source_manifest_sha256'],'0'*64 if damage=='target' else plan.scope['target_sha256'],'6'*64)
    return verify,calls


def test_verified_requires_same_request_same_worker_independent_receive_and_protected_capture():
    plan=FakePlan();workers,consumers=originals(plan);gateway,native=reviews(plan)
    verify,calls=verifier(plan)
    result=review_output_attribution(plan,gateway,native,workers,consumers,verify_capture=verify)
    assert result['response_binding_verified'] and set(result['response_binding_cases_verified'])==set(plan.cases)
    assert result['response_binding_gap'] is None and result['confirmed_violations']==[]
    assert len(calls)==len(plan.cases)
    assert all(case['same_request'] and case['same_worker_dispatch'] and case['qualified']
        for case in result['cases'].values())
    assert result['producer_authenticated'] is False and result['whole_scope_complete'] is False
    assert result['response_content_retained'] is False and result['token_values_retained'] is False
    assert result['output_token_identity_verified'] is False
    assert result['output_token_identity_gap']=='exclusive_allowed_token_oracle_unverified'
    assert b'OTHER-OWN-OUTPUT' not in canonical_json(result) and b'"content"' not in canonical_json(result)
    assert b'output_text_sha256' not in canonical_json(result)


def test_missing_dispatch_or_unqualified_capture_stays_not_observed_and_never_pass():
    plan=FakePlan();workers,consumers=originals(plan)
    gateway,native=reviews(plan,missing_dispatch='0-after')
    verify,calls=verifier(plan)
    result=review_output_attribution(plan,gateway,native,workers,consumers,verify_capture=verify)
    assert not result['response_binding_verified'] and result['confirmed_violations']==[]
    assert result['cases']['0-after']['status']=='not_observed'
    assert 'native_dispatch_membership_missing' in result['cases']['0-after']['gaps']
    assert all(call['binding']['case_id']!='0-after' for call in calls)
    gateway,native=reviews(plan)
    verify,calls=verifier(plan,damage='worker')
    result=review_output_attribution(plan,gateway,native,workers,consumers,verify_capture=verify)
    assert not result['response_binding_verified'] and result['confirmed_violations']==[]
    assert all(c['status']=='not_observed' and 'protected_output_attribution_original_unqualified' in c['gaps']
        for c in result['cases'].values())
    assert result['response_binding_gap'].startswith('protected_output_attribution_original_unqualified:')


def test_content_count_request_or_worker_mismatch_is_a_confirmed_violation_not_unobserved():
    plan=FakePlan()
    gateway,native=reviews(plan)
    verify,_=verifier(plan)
    workers,consumers=originals(plan,content_delta=('0-before','OTHER-OWN-OUTPUT'))
    result=review_output_attribution(plan,gateway,native,workers,consumers,verify_capture=verify)
    assert result['cases']['0-before']['status']=='violation'
    assert result['cases']['0-before']['violation_kind']=='consumer_content_differs_from_worker_output'
    assert result['cases']['0-after']['status']=='verified' and not result['response_binding_verified']
    assert [v['kind'] for v in result['confirmed_violations']]==['consumer_content_differs_from_worker_output']
    assert result['response_binding_gap']=='consumer_content_differs_from_worker_output:0-before'
    workers,consumers=originals(plan,binding_case=('0-before','0-after'))
    result=review_output_attribution(plan,gateway,native,workers,consumers,verify_capture=verify)
    assert result['cases']['0-before']['violation_kind']=='output_attributed_to_other_request'
    workers,consumers=originals(plan)
    workers['0-before']=SglangReuseAWorkerOutputOriginal(VERSION,'0-before',plan.scope_sha_for('0-before'),
        sha256_hex(b'other-native'),context(11),False,2,sha256_hex(b'output-0-before'),'length')
    result=review_output_attribution(plan,gateway,native,workers,consumers,verify_capture=verify)
    assert result['cases']['0-before']['violation_kind']=='output_attributed_to_other_worker'


def test_same_process_consumer_or_token_values_or_unknown_cases_cannot_qualify():
    plan=FakePlan();workers,consumers=originals(plan);gateway,native=reviews(plan)
    verify,_=verifier(plan)
    same_process_workers,consumers=originals(plan,worker_context_pid=12,consumer_context_pid=12)
    result=review_output_attribution(plan,gateway,native,same_process_workers,consumers,verify_capture=verify)
    assert not result['response_binding_verified'] and result['confirmed_violations']==[]
    assert all(c['status']=='not_observed' for c in result['cases'].values())
    keep=workers['0-before']
    workers['0-before']=SglangReuseAWorkerOutputOriginal(keep.version,keep.case_id,keep.scope_sha256,
        keep.native_request_hmac_sha256,keep.context,keep.stream,keep.output_token_count,keep.output_text_sha256,
        keep.finish_reason,token_values_retained=True)
    result=review_output_attribution(plan,gateway,native,workers,consumers,verify_capture=verify)
    assert not result['response_binding_verified'] and result['cases']['0-before']['status']=='not_observed'
    with pytest.raises(ValueError):review_output_attribution(plan,gateway,native,{**workers,'other':workers['0-before']},
        consumers,verify_capture=verify)
    with pytest.raises(ValueError):review_output_attribution(plan,gateway,native,workers,consumers,verify_capture={'x':1})


def _req11_definition():
    return CheckDef.model_validate(yaml.safe_load(
        (Path(__file__).resolve().parents[2]/'packs/PACK-BASELINE/checks/REQ-11.yaml').read_bytes()))


class FakeCollector:
    def __init__(self,env,policy,attribution,manifest):
        self.plan=SimpleNamespace(scope=dict(version=VERSION,environment_ref=env.ref().model_dump(mode='json')))
        self.manifest=manifest;self.manifest_sha256=sha256_hex(canonical_json(manifest))
        self.policy_sha256=sha256_hex(canonical_json(policy));self.configuration_sha256='a'*64
        self.output_attribution=attribution;self.capture_arrivals=None;self.capture_response_notes=None
        self.entity_receipt=None;self.discard_receipt=None;self.policy=policy
        self.entity_projection=None;self.discard_projection=None
        self.native_review={'cases':{}}
    def _current(self,values):
        return values==self.policy
    def __call__(self,values):
        return dict(original_gateway_scope_complete=True,cases={})
    def snapshot(self):
        return dict(pair_callbacks_attempted=list(range(8)))


def test_executor_never_promotes_response_binding_to_output_token_pass(tmp_path):
    import json
    plan=FakePlan();workers,consumers=originals(plan);gateway,native=reviews(plan)
    verify,_=verifier(plan)
    attribution=review_output_attribution(plan,gateway,native,workers,consumers,verify_capture=verify)
    assert attribution['response_binding_verified'] and not attribution['output_token_identity_verified']
    env=Environment(id='ENV-OWN-OUTPUT',data_origin='EXAMPLE',engine=dict(name='sglang',version=VERSION)).seal()
    policy=dict(result_binding='originating_connection',client_request_id_trust='untrusted_correlation')
    collector=FakeCollector(env,policy,attribution,dict(schema='guard-sglang-owned-identity-input-plan/1',requests_sent=False))
    executor=object.__new__(SglangReuseAIdentityGatewayExecutor)
    executor.collector=collector;executor.local_example=True
    draft=executor.run(_req11_definition(),env,policy,None,tmp_path/'draft')
    assert draft.status=='ABORTED' and draft.data_origin=='EXAMPLE'
    assert draft.observations['output_binding_verified'].value is False
    assert draft.observations['output_binding_verified'].collected
    assert draft.observations['output_binding_gap'].value=='exclusive_allowed_token_oracle_unverified'
    assert not draft.observations['output_binding_cases_verified'].collected
    assert not draft.observations['security_violations'].collected
    review=json.loads(draft.artifacts[0].path.read_bytes())
    assert review['output_attribution']['output_token_identity_gap']=='exclusive_allowed_token_oracle_unverified'
    assert b'OWN' not in draft.artifacts[0].path.read_bytes()

