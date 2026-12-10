"""Declared normalized parser specimens, and real original-parser empty case.

No engine/native event or source qualification is produced by these tests.
"""
from copy import deepcopy
import json
import pytest
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_a.sglang_reuse_a_input_matrix_native import _normal_path,review_normal_input_original
from guard_sglang.native_a.sglang_reuse_a_input_path_sensor import SEND,RECEIVE,BUILD_REQ,WORKER_FORWARD
from test_native_a_input_matrix_identity import specimen
from test_native_a_input_path import recording
from test_native_a_sampling_trial_native import packet


def normalized(args):
    _,cohort,name,_,memberwire,_=args
    scope=cohort['prepared']['cohort_selection_scopes'][name];m=json.loads(memberwire);member=m['capture'];value=member['value']
    front=m['reader_context'];worker={**front,'pid':front['pid']+100};rid=value['native_request_hmac_sha256']
    binding=dict(scope_sha256=member['scope_sha256'],record_sha256=member['record_sha256'],producer_authenticated=False)
    inp=dict(kind='list',length=3,object_hmac_sha256='3'*64)
    def state(obj,*,bound=False):
        d=dict(object_hmac_sha256=obj,native_request_hmac_sha256=[rid],input=deepcopy(inp))
        if bound:d['native_membership_binding']=deepcopy(binding)
        return d
    def call(point,op,start,end,before,after,*,parent=None,active=True):
        return dict(point=point,operation=op,started_ns=start,finished_ns=end,state_before=before,state=after,
            asgi_request_hmac_sha256=value['asgi_request_hmac_sha256'] if active else None,
            asgi_invocation_hmac_sha256=value['asgi_invocation_hmac_sha256'] if active else None,
            owner_hmac_sha256='7'*64,asgi_active_through_call=active,phase='RETURN',source_pair_verified=True,
            parent_encloses_call=parent is not None,parent_operation=parent,call_seq=op*2,return_seq=op*2+1)
    validation=call('TokenizerManager._validate_one_request',2,15,20,state('a'*64),state('a'*64),parent=1)
    create=call('TokenizerManager._create_tokenized_object',3,21,25,state('a'*64),state('b'*64),parent=1)
    send=call(SEND,4,26,40,state('b'*64,bound=True),state('b'*64,bound=True))
    recv=call(RECEIVE,5,27,33,state('c'*64,bound=True),state('c'*64,bound=True),active=False)
    build=call(BUILD_REQ,6,28,29,state('d'*64,bound=True),state('d'*64,bound=True),parent=5,active=False)
    work=call(WORKER_FORWARD,7,34,36,state('d'*64,bound=True),state('d'*64,bound=True),active=False)
    enter=dict(phase='APP_ENTER',selection_scope_sha256=member['scope_sha256'],
        **{k:value[k] for k in ('asgi_request_hmac_sha256','asgi_invocation_hmac_sha256')})
    def record(ctx,calls,asgi):
        return dict(name=f"pid-{ctx['pid']}-{ctx['start_ticks']}.jsonl",sha256='f'*64,bytes=123,
            summary=dict(context=ctx,calls=calls,asgi=asgi,gaps=[],recording_closed=True,physical_process_binding_verified=True))
    return [record(front,[validation,create,send],[enter]),record(worker,[recv,build,work],[])],scope,member


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_scoped_declared_python_path_and_token_count_preserve_value_device_and_enforcement_gaps(tmp_path,version):
    args,_=specimen(tmp_path,version);records,scope,member=normalized(args)
    r=_normal_path(records,scope,member,max_input_tokens=8)
    assert r['same_request_normal_python_path_candidate'] and not r['gaps']
    assert r['observed_normal_input_length']==3 and r['input_length_unit']=='tokens'
    assert r['normal_input_transfer']['constructor_received_same_input_object']
    assert len(r['normal_input_transfer']['model_worker_calls'])==1 and len(r['source_references'])==6
    for key in ('limit_enforcement_verified','token_values_equal_verified','actual_worker_consumption_verified',
        'device_execution_verified','producer_authenticated','whole_scope_complete'):assert r[key] is False


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('damage',['receiver-missing','worker-missing','unbound-process','source-unverified','wrong-member',
    'wrong-asgi','duplicate-validation','different-input','length-mismatch','over-limit','unsealed-gap',
    'extra-unmatched-validation','extra-unmatched-create'])
def test_incomplete_or_foreign_paths_remain_partial_without_expected_value_repair(tmp_path,version,damage):
    args,_=specimen(tmp_path,version);records,scope,member=normalized(args);front=records[0]['summary'];worker=records[1]['summary']
    if damage=='receiver-missing':worker['calls'].pop(0)
    elif damage=='worker-missing':worker['calls'].pop()
    elif damage=='unbound-process':worker['physical_process_binding_verified']=False
    elif damage=='source-unverified':front['calls'][0]['source_pair_verified']=False
    elif damage=='wrong-member':
        for c in worker['calls']:
            for k in ('state_before','state'):c[k]['native_membership_binding']['record_sha256']='0'*64
    elif damage=='wrong-asgi':front['asgi'][0]['asgi_invocation_hmac_sha256']='0'*64
    elif damage=='duplicate-validation':front['calls'].append(deepcopy(front['calls'][0]))
    elif damage=='different-input':front['calls'][1]['state_before']['input']['object_hmac_sha256']='0'*64
    elif damage=='length-mismatch':worker['calls'][0]['state_before']['input']['length']=4
    elif damage=='over-limit':
        for s in (front,worker):
            for c in s['calls']:
                for k in ('state_before','state'):c[k]['input']['length']=9
    elif damage in {'extra-unmatched-validation','extra-unmatched-create'}:
        row=deepcopy(front['calls'][0 if damage=='extra-unmatched-validation' else 1])
        row.update(operation=8,call_seq=16,return_seq=17)
        for state in ('state_before','state'):row[state]['object_hmac_sha256']='0'*64
        front['calls'].append(row)
    else:worker['gaps'].append('recording_end_unobserved')
    result=_normal_path(records,scope,member,max_input_tokens=8)
    assert not result['same_request_normal_python_path_candidate'] and result['gaps']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_real_original_parser_empty_or_changed_packet_cannot_mint_normal_validation_or_worker_path(tmp_path,version):
    args,expected=specimen(tmp_path,version);plan,cohort,name,original,member,key=args;prepared=cohort['prepared']
    ctx=json.loads(member)['reader_context'];wire=recording(prepared,[],ctx)
    capture=packet('guard-sglang-owned-a-input-recording-capture/1',prepared['session'],
        prepared['assets']['input-path-req08-settings.json']['sha256'],wire,ctx)
    raw=canonical_json(capture)
    result=review_normal_input_original(plan,cohort,name,original,raw,member,key,expected=expected)
    assert result['identity']['identity_consistent'] and not result['normal_path']['same_request_normal_python_path_candidate']
    assert 'normal_validation_create_object_path_unobserved_or_ambiguous' in result['gaps']
    assert result['input_packet_sha256']==sha256_hex(raw) and not result['whole_scope_complete']
    capture['files'][0]['sha256']='0'*64
    with pytest.raises(ValueError):
        review_normal_input_original(plan,cohort,name,original,canonical_json(capture),member,key,expected=expected)
