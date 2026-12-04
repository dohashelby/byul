"""Closed-format originals, no HTTP, credentials or worker/engine invocation."""
import base64
from copy import deepcopy
import json

import pytest

from guard.adapters.sglang_audit_auth_stored_native import review_saved_native
from guard.adapters.sglang_combined_preparation import candidate_session
from guard.adapters.sglang_response_collection import parse_packet,SCHEMA
from guard.models import canonical_json as wire,sha256_hex as digest
from tests.test_sglang_reuse_c_stored_lifetime import fixture,response
from tests.test_sglang_response_observation import framed,CONTEXT
from tests.test_sglang_graph_observation import wire as recording_wire


def originals(version='0.5.23'):
    from tools.sglang_reuse_c_stored_lifetime import OwnedNormalResponseFixture
    _,_,prepared=candidate_session(version,include_stored_responses=True)
    _,env,scope,binding=fixture(version);scope['session']=binding['session']=prepared['stored_responses']['session']
    owner=OwnedNormalResponseFixture(env=env,scope=scope,api_model=env.model.id)
    plan=owner.create_request();body=response(plan,env.model.id);owner.accept_create(body,status=200,**binding)
    owner.get_request();proof=owner.accept_get(body,status=200,**binding);proof_raw=wire(proof)
    raw=recording_wire(framed(prepared['stored_responses'],[]))
    name='pid-'+str(CONTEXT['pid'])+'-'+str(CONTEXT['start_ticks'])+'.jsonl'
    packet={'schema':SCHEMA,'session':scope['session'],
        'settings_sha256':prepared['stored_responses']['assets']['responses-settings.json']['sha256'],
        'action':'seal','sealed_marker_verified':True,'directory_identity':[1,2,CONTEXT['uid'],0o40700,4096,1,1],
        'reader_context':{**CONTEXT,'pid':9999,'start_ticks':100},'started_ns':0,'finished_ns':20000,
        'files':[{'name':name,'sha256':digest(raw),'bytes':len(raw),'identity':[1,3,CONTEXT['uid'],0o100600,len(raw),2,2],
            'wire_b64':base64.b64encode(raw).decode(),'context_before':deepcopy(CONTEXT),'context_after':deepcopy(CONTEXT),
            'same_executable_before':True,'same_executable_after':True}],'producer_authenticated':False}
    capture={'schema':'guard-owned-stored-product-capture/1',**{k:scope[k] for k in ('environment_sha256','target_sha256','session')},
        'proof':{'path':'private-proof','sha256':digest(proof_raw)},
        **{k:{'path':'private-'+k,'sha256':v} for k,v in zip(('create_body','get_body'),proof['pair']['original_sha256'])}}
    capture_raw=wire(capture);packet_raw=wire(packet)
    flags={k:False for k in ('producer_authenticated','object_owner_verified','worker_effect_verified','whole_scope_complete')}
    receipt={'schema':'byul-owned-store-native-observer-receipt/1','session':scope['session'],
        'target_sha256':scope['target_sha256'],'normal_capture_sha256':digest(capture_raw),
        'packet':{'name':'closed-observer-packet.json','sha256':digest(packet_raw),'bytes':len(packet_raw)},
        'recordings':[{'name':name,'sha256':digest(raw),'bytes':len(raw)}],**flags,
        'collection':{'target_sha256':scope['target_sha256'],'environment_ref':env.ref().model_dump(mode='json'),
            'packet_sha256':digest(packet_raw),'projection':parse_packet(packet,prepared,action='seal'),
            'producer_authenticated':False,'runtime_qualified':False},
        'analysis':{'schema':'guard-sglang-owned-response-native-candidates/1','session':scope['session'],
            'candidates':[],'actor_to_native_call_attribution_verified':False,**flags}}
    data={'receipt':wire(receipt),'packet':packet_raw,'prepared':wire(prepared),'normal':capture_raw,'recording':raw}
    def ref(key):return {'path':key,'sha256':digest(data[key])}
    envelope={'schema':'guard-owned-stored-native-originals/1',**{k:ref(v) for k,v in
        (('receipt','receipt'),('packet','packet'),('prepared','prepared'),('normal_capture','normal'))},
        'recordings':[{'name':name,**ref('recording')}]}
    return env,proof_raw,envelope,data


def read_report(env,proof,envelope,data):
    return review_saved_native(wire(envelope),proof,env=env,target_sha256=json.loads(proof)['declared_scope']['target_sha256'],
        read_original=lambda ref,limit:data[ref['path']])


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_real_closed_parser_accepts_no_calls_without_inventing_effect_or_identity(version):
    env,proof,envelope,data=originals(version);result=read_report(env,proof,envelope,data)
    assert result['native_originals_reparsed'] and result['parsed_call_count']==0
    assert result['serving_store_metadata_pairs']==[] and result['worker_call_metadata_count']==0
    assert not result['owned_HTTP_native_HMAC_binding_verified'] and not result['effective_HTTP_principal_verified']
    assert not result['worker_effect_verified'] and not result['whole_scope_complete']
    assert 'private-' not in json.dumps(result)


@pytest.mark.parametrize('change',['packet-bytes','recording-bytes','missing-file','extra-file','promoted-flag','wrong-target','wrong-capture','saved-projection','candidate-without-call','unsealed'])
def test_native_original_replacements_or_saved_claims_cannot_substitute_strict_recording(change):
    env,proof,envelope,data=originals();receipt=json.loads(data['receipt'])
    if change=='packet-bytes':data['packet']+=b' '
    elif change=='recording-bytes':data['recording']+=b' '
    elif change=='missing-file':envelope['recordings']=[]
    elif change=='extra-file':envelope['recordings']*=2
    elif change=='promoted-flag':receipt['worker_effect_verified']=True
    elif change=='wrong-target':receipt['target_sha256']='0'*64
    elif change=='wrong-capture':receipt['normal_capture_sha256']='0'*64
    elif change=='saved-projection':receipt['collection']['projection']['create_call_metadata_collected']=True
    elif change=='candidate-without-call':receipt['analysis']['candidates']=[{}]
    else:
        packet=json.loads(data['packet']);packet['sealed_marker_verified']=False;data['packet']=wire(packet)
        envelope['packet']['sha256']=digest(data['packet'])
    if change not in ('packet-bytes','recording-bytes','missing-file','extra-file','unsealed'):
        data['receipt']=wire(receipt);envelope['receipt']['sha256']=digest(data['receipt'])
    with pytest.raises(ValueError):read_report(env,proof,envelope,data)


def test_private_originals_are_retained_as_exact_draft_artifacts_without_rewriting(tmp_path):
    from guard.executors.kubernetes_stored_response_source import retain_source_originals
    p=tmp_path/'source.json';raw=b'{"EXAMPLE":"recording-metadata-only"}';p.write_bytes(raw)
    refs=[{'name':'stored-native-packet.json','path':str(p),'sha256':digest(raw),'bytes':len(raw)}]
    artifacts=retain_source_originals(refs,tmp_path/'attempt')
    assert len(artifacts)==1 and artifacts[0].path.read_bytes()==raw and p.read_bytes()==raw
    assert artifacts[0].path.parent==tmp_path/'attempt/source-originals'
    assert artifacts[0].path.stat().st_mode&0o777==0o600
    with pytest.raises(FileExistsError):retain_source_originals(refs,tmp_path/'attempt')


@pytest.mark.parametrize('change',['pin','traversal','duplicate','size','source-changed'])
def test_inexact_originals_never_become_EVD_artifacts(tmp_path,change):
    from guard.executors.kubernetes_stored_response_source import retain_source_originals
    p=tmp_path/'source';p.write_bytes(b'EXAMPLE');refs=[{'name':'original.json','path':str(p),'sha256':digest(b'EXAMPLE'),'bytes':7}]
    if change=='pin':refs[0]['sha256']='0'*64
    elif change=='traversal':refs[0]['name']='../other'
    elif change=='duplicate':refs*=2
    elif change=='size':refs[0]['bytes']=True
    else:p.write_bytes(b'EXAMPLE-CHANGED')
    with pytest.raises(ValueError):retain_source_originals(refs,tmp_path/'attempt')
    assert not (tmp_path/'attempt').exists()


@pytest.mark.parametrize('bad',[False,True])
def test_existing_product_executor_retains_validated_sources_or_aborts(tmp_path,monkeypatch,bad):
    from pathlib import Path
    from types import SimpleNamespace
    from guard.models import load_pack
    from guard.adapters.sglang_audit_auth_stored_originals import read_product_normal
    from guard.executors import kubernetes_stored_response_source as product
    from tests.test_sglang_reuse_c_stored_stage import trial_inputs
    from tests.test_sglang_reuse_c_stored_snapshot import executor_for
    from tools.sglang_reuse_c_stored_stage import stage
    env,values,inputs,_=trial_inputs(tmp_path,'0.5.23',source_assessment=True)
    staged=stage(inputs,output_dir=tmp_path/'stage');cfg=json.loads(Path(staged['executor_settings']['path']).read_bytes())
    executor,calls=executor_for(cfg,values,monkeypatch);provider=product.get_provider('sglang')
    source=tmp_path/'EXAMPLE-source';source.write_bytes(b'EXAMPLE-metadata')
    def reader(*args,**kwargs):
        report=read_product_normal(*args,**kwargs)
        # Only the provider retention API is simulated here; strict native
        # parsing is exercised separately and no actual native issuer exists.
        report['source_original_artifacts']=[{'name':'source.json','path':str(source),
            'sha256':'0'*64 if bad else digest(source.read_bytes()),'bytes':len(source.read_bytes())}]
        return report
    monkeypatch.setattr(product,'get_provider',lambda _:SimpleNamespace(evidence_contract=lambda key,*args:
        reader if key=='stored_response_saved_normal' else provider.evidence_contract(key,*args)))
    check=load_pack(Path(__file__).resolve().parents[1]/'packs/PACK-BASELINE').checks['REQ-06']
    draft=executor.run(check,env,values,None,tmp_path/'product')
    assert calls==[] and not draft.observations['stored_worker_effect_verified'].value
    if bad:
        assert draft.status.value=='ABORTED' and draft.abort_reason=='STORED_NORMAL_ORIGINALS_UNVERIFIED'
        assert len(draft.artifacts)==1
    else:
        assert draft.status.value=='COMPLETED' and draft.data_origin.value=='EXAMPLE'
        assert any(a.name=='source.json' and a.path.read_bytes()==source.read_bytes() for a in draft.artifacts)
