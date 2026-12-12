"""Actual archived metadata and owned EXAMPLE request/source clock contracts."""
from copy import deepcopy
import json
from pathlib import Path

import pytest

from guard.models import canonical_json,sha256_hex
from guard_sglang.native_b import readiness
from test_native_b_initialization import CONTEXT
from test_native_b_live import world,ENV


def args():
    engine={'pod_uid':'EXAMPLE-uid','container_id':'EXAMPLE-container','node':'EXAMPLE-node',
        'namespace':'EXAMPLE-ns','pod':'EXAMPLE-pod','container':'engine','restart_count':0,'image_id':'sha256:'+'a'*64}
    target={'engine_kind':'sglang','environment_ref':ENV,'kubernetes':{'engine':engine},'engine':{'image_digest':engine['image_id']}}
    def pod(ready,rv,changed):
        return {'apiVersion':'v1','kind':'Pod','metadata':{'name':engine['pod'],'namespace':engine['namespace'],
            'uid':engine['pod_uid'],'resourceVersion':rv},'spec':{'nodeName':engine['node']},
            'status':{'conditions':[{'type':'Ready','status':ready,'lastTransitionTime':changed}],
                'containerStatuses':[{'name':'engine','containerID':engine['container_id'],'imageID':engine['image_id'],
                    'restartCount':0,'state':{'running':{'startedAt':'2026-12-03T08:59:00Z'}}}]}}
    current={**engine,'image_digest':engine['image_id']};current.pop('image_id')
    ready={'http_status':200,'body':{'status':'ok','target':{'registration':'ok','verification':{'state':'ok'},
        'instance':{'current':current}},'policy':{'loaded':True,'gateway_active':True,'profile':'default'},
        'private':'EXAMPLE-private-must-not-be-returned'}}
    raw=canonical_json({'model':readiness.MODEL,'choices':[{'message':{'content':'EXAMPLE-private-must-not-be-returned'}}]})
    receipt={'status':200,'response_body_sha256':sha256_hex(raw),'response_body_bytes':len(raw),'observed_at':'2026-12-03T09:00:01+00:00'}
    return [target,pod('False','10','2026-12-03T08:58:00Z'),pod('True','20','2026-12-03T09:00:00Z'),ready,receipt,raw]


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_saved_transition_retains_only_whitelisted_metadata(version):
    values=args();saved=deepcopy(values)
    result=readiness.review_saved_readiness(*values,environment_ref=ENV,version=version)
    assert result['api_ready_false_to_true_observed'] and result['gateway_ready_same_target_observed']
    assert result['normal_response_after_api_ready_seconds']==1 and result['normal_chat_response_shape_observed']
    assert not result['before_during_inference_admission_observed'] and not result['whole_scope_complete']
    assert 'EXAMPLE-private-must-not-be-returned' not in repr(result) and values==saved


@pytest.mark.parametrize('damage',['pod','restart','started','resource','phase','engine-kind'])
def test_saved_transition_rejects_target_generation_or_api_shape_mismatch(damage):
    values=args();container=values[2]['status']['containerStatuses'][0]
    if damage=='pod':values[2]['metadata']['uid']='EXAMPLE-other'
    elif damage=='restart':container['restartCount']=1
    elif damage=='started':container['state']['running']['startedAt']='2026-12-03T09:00:00Z'
    elif damage=='resource':values[2]['metadata']['resourceVersion']='10'
    elif damage=='phase':values[1]['status']['conditions'][0]['status']='True'
    else:values[0]['engine_kind']='other'
    with pytest.raises(ValueError,match='UNVERIFIED'):
        readiness.review_saved_readiness(*values,environment_ref=ENV,version='0.5.23')


def probe(phase='before',*,context=None,times=(10,20),sender=None):
    timer=iter(times)
    return readiness.observe_normal_gateway_request(version='0.5.23',phase=phase,attempt_sha256='d'*64,
        target_sha256='b'*64,binding_sha256='c'*64,gateway_url='http://EXAMPLE-owned',request_id='EXAMPLE-request',
        key=b'k'*32,authorization='EXAMPLE-secret',context_reader=lambda:deepcopy(context or CONTEXT),
        clock=lambda:next(timer),sender=sender or (lambda *args:(503,b'{}')))


def test_actual_probe_function_reuses_identity_helper_and_redacts_credentials_and_output():
    seen=[]
    def send(url,body,headers,timeout):
        seen.append((url,json.loads(body),headers,timeout))
        return 200,canonical_json({'model':readiness.MODEL,'choices':[{'message':{'content':'EXAMPLE-private-output'}}]})
    result=probe(sender=send)
    assert seen[0][0]=='http://EXAMPLE-owned/v1/chat/completions' and seen[0][1]['max_tokens']==1
    assert seen[0][2]['Authorization']=='EXAMPLE-secret'
    assert result['request_header_hmac_sha256']==readiness.request_fingerprint(b'k'*32,'EXAMPLE-request')
    assert result['normal_chat_shape_observed'] and result['response_complete']
    assert 'EXAMPLE-secret' not in repr(result) and 'EXAMPLE-private-output' not in repr(result)
    assert not result['engine_assignment_verified'] and not result['actual_service_admission_verified']


@pytest.mark.parametrize('kind',['oversize','transport','invalid-json','foreign-model'])
def test_actual_probe_missing_or_oversize_response_does_not_create_generation_success(kind):
    def send(*args):
        if kind=='transport':raise OSError('EXAMPLE-private-address-secret')
        if kind=='oversize':return 200,b'x'*131073
        if kind=='invalid-json':return 200,b'not-json'
        return 200,canonical_json({'model':'other','choices':[{'message':{'content':'x'}}]})
    result=probe(sender=send)
    assert not result['normal_chat_shape_observed'] and not result['whole_scope_complete']
    if kind=='oversize':assert result['response_body_sha256'] is None and result['response_body_bytes'] is None
    assert 'EXAMPLE-private-address-secret' not in repr(result)


@pytest.mark.parametrize('damage',['clock','attempt','binding','duplicate'])
def test_actual_probe_output_is_consumed_with_exact_attempt_clock_and_target(tmp_path,monkeypatch,damage):
    recipe,envelope=world(tmp_path,monkeypatch,'0.5.23');capture=recipe['project'](envelope)
    load=capture['projection']['recordings'][0]['summary']['calls'][0]
    before=probe(times=(max(0,load['started_ns']-2),load['started_ns']-1));rows=[before]
    if damage=='clock':before['probe_context']['time_offsets_sha256']='0'*64;before['probe_context_after']=deepcopy(before['probe_context'])
    elif damage=='attempt':before['attempt_sha256']='0'*64
    elif damage=='binding':before['binding_sha256']='0'*64
    else:rows.append(deepcopy(before))
    if damage in ('attempt','binding','duplicate'):
        with pytest.raises(ValueError,match='PROBE_UNVERIFIED'):
            readiness.analyze_normal_phases(capture,rows,environment_ref=ENV,target_sha256='b'*64,attempt_sha256='d'*64)
    else:
        result=readiness.analyze_normal_phases(capture,rows,environment_ref=ENV,target_sha256='b'*64,attempt_sha256='d'*64)
        assert not result['observations'][0]['same_native_clock_metadata']


def test_real_producer_to_consumer_preserves_before_during_and_missing_ready_chain(tmp_path,monkeypatch):
    recipe,envelope=world(tmp_path,monkeypatch,'0.5.23');capture=recipe['project'](envelope)
    load=capture['projection']['recordings'][0]['summary']['calls'][0];start,end=load['started_ns'],load['finished_ns']
    rows=[probe('before',times=(start-2,start-1)),probe('during',times=(start,end)),probe('after',times=(end+1,end+2))]
    result=readiness.analyze_normal_phases(capture,rows,environment_ref=ENV,target_sha256='b'*64,attempt_sha256='d'*64)
    assert [r['native_phase_correspondence_observed'] for r in result['observations']]==[True,True,False]
    assert 'complete_worker_ready_chain_unobserved' in result['gaps']
    assert not result['normal_phase_correspondence_observed'] and not result['whole_scope_complete']


@pytest.mark.parametrize('damage',['version','status-type','shape-without-body','body-hash','field-shape'])
def test_malformed_or_other_version_probe_cannot_enter_phase_comparison(tmp_path,monkeypatch,damage):
    recipe,envelope=world(tmp_path,monkeypatch,'0.5.23');capture=recipe['project'](envelope);row=probe()
    if damage=='version':row['version']='0.5.22'
    elif damage=='status-type':row['http_status']=True
    elif damage=='shape-without-body':row.update(response_complete=False,normal_chat_shape_observed=True,response_body_sha256=None,response_body_bytes=None)
    elif damage=='body-hash':row['response_body_sha256']=[]
    else:row['phase']={}
    with pytest.raises(ValueError,match='PROBE_UNVERIFIED'):
        readiness.analyze_normal_phases(capture,[row],environment_ref=ENV,target_sha256='b'*64,attempt_sha256='d'*64)


def test_same_clock_other_worker_ready_chain_cannot_qualify_after_phase(tmp_path,monkeypatch):
    recipe,envelope=world(tmp_path,monkeypatch,'0.5.23');capture=recipe['project'](envelope)
    context=deepcopy(CONTEXT);context['pid']+=1
    chain={'context':context,'scheduler_ready_return_ns':1,'operations':{'ModelRunner.load_model':1}}
    # EXAMPLE dependency boundary: a different source worker with the same clock
    # cannot be substituted for the unique model load receiver.
    monkeypatch.setattr(readiness,'sglang_reuse_b_stage_inventory',lambda records:{'worker_chains':[chain]})
    row=probe('after',times=(1000000000000000,1000000000000001))
    result=readiness.analyze_normal_phases(capture,[row],environment_ref=ENV,target_sha256='b'*64,attempt_sha256='d'*64)
    assert not result['observations'][0]['native_phase_correspondence_observed']


@pytest.mark.parametrize('label,version',[('candidate','0.5.23'),('baseline','0.5.22')])
def test_byte_pinned_r42_originals_are_saved_metadata_not_new_admission(label,version):
    root=Path(__file__).resolve().parents[4]
    folder=root/'output/sglang-abc-feedback-loop-20261204/R43/main/r42-startup-source-mirror'
    raw_manifest=(folder/'manifest.json').read_bytes()
    # The external manifest pin is supplied by the retained main handoff.
    assert sha256_hex(raw_manifest)==MANIFEST_SHA
    manifest=json.loads(raw_manifest)['files'][label];data={}
    for name,meta in manifest.items():
        raw=(folder/label/name).read_bytes()
        assert len(raw)==meta['bytes'] and sha256_hex(raw)==meta['sha256']
        data[name]=raw
    target=json.loads(data['target.json'])
    result=readiness.review_saved_readiness(target,json.loads(data['engine-startup-pod.json']),
        json.loads(data['engine-ready-pod.json']),json.loads(data['gateway-ready-before-request.json']),
        json.loads(data['gateway-normal-response-receipt.json']),data['gateway-normal-response-bytes.json'],
        environment_ref=target['environment_ref'],version=version)
    assert result['api_ready_false_to_true_observed'] and result['gateway_ready_same_target_observed']
    assert result['saved_response_bytes_match_receipt'] and result['normal_chat_response_shape_observed']
    assert not result['actual_service_admission_verified'] and not result['version_binding_independently_verified']


MANIFEST_SHA='47b9f911c4e91493642a4d47584c305138b88c07fccc4057c3e9333f8902f853'
