"""Receive existing main pre-cleanup originals; keep missing provenance explicit."""
import json
from pathlib import Path
import pytest

from guard.models import canonical_json,load_pack,sha256_hex
from tests.test_sglang_reuse_c_stored_stage import trial_inputs
from tests.test_sglang_reuse_c_stored_snapshot import executor_for
from tools.sglang_reuse_c_stored_stage import stage


def inputs_with_pre(tmp_path,version,incomplete):
    env,values,inputs,_=trial_inputs(tmp_path,version,source_assessment=True)
    capture=json.loads(Path(inputs['capture']['path']).read_bytes())
    proof=json.loads(Path(capture['proof']['path']).read_bytes())
    source=json.loads(Path(inputs['post_cleanup_source']['path']).read_bytes())
    doc={'schema':'guard-owned-stored-pre-cleanup-process-ref/1',
        'variant_id':proof['declared_scope']['variant_id'],'pod_uid':proof['owned_pod_generation']['pod_uid'],
        'target_sha256':values['stored_target_sha256'],'original':source['process_identity_before'],
        'before_owner_removal':True}
    p=tmp_path/'pre-cleanup-process-ref.json';raw=canonical_json(doc);p.write_bytes(raw)
    inputs['pre_cleanup_process']={'path':str(p),'sha256':sha256_hex(raw)}
    if incomplete:inputs.update(capture_incomplete=True,post_cleanup=None,post_cleanup_source=None)
    return env,values,inputs,doc


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('incomplete',[False,True])
def test_existing_pre_process_original_reaches_complete_or_partial_product(tmp_path,monkeypatch,version,incomplete):
    env,values,inputs,doc=inputs_with_pre(tmp_path,version,incomplete)
    receipt=stage(inputs,output_dir=tmp_path/'stage')
    assert receipt['pre_cleanup_process_original_bytes_reverified']
    cfg=json.loads(Path(receipt['executor_settings']['path']).read_bytes())
    executor,calls=executor_for(cfg,values,monkeypatch)
    check=load_pack(Path(__file__).resolve().parents[1]/'packs/PACK-BASELINE').checks['REQ-06']
    draft=executor.run(check,env,values,None,tmp_path/'product')
    pre=draft.observations['stored_cleanup'].value[0]['pre_cleanup_process']
    assert pre['process_original_sha256']==doc['original']['sha256']
    assert pre['same_proof_target_container_references'] and pre['before_owner_removal_reported']
    assert all(pre[k] is False for k in ('source_authenticated','node_binding_verified','capture_time_verified','exact_capture_attempt_verified',
        'actual_cleanup_verified','whole_scope_complete'))
    assert draft.status.value==('ABORTED' if incomplete else 'COMPLETED')
    assert not draft.observations['stored_scope_complete'].value and not calls


def test_complete_source_requires_the_identical_before_original_not_only_same_container(tmp_path):
    _,_,inputs,doc=inputs_with_pre(tmp_path,'0.5.23',False)
    raw=json.loads(Path(doc['original']['path']).read_bytes());raw['start_ticks']+=1
    p=tmp_path/'other-example-identity.json';data=canonical_json(raw);p.write_bytes(data)
    doc['original']={'path':str(p),'sha256':sha256_hex(data)}
    q=tmp_path/'unpaired-example-ref.json';encoded=canonical_json(doc);q.write_bytes(encoded)
    inputs['pre_cleanup_process']={'path':str(q),'sha256':sha256_hex(encoded)}
    with pytest.raises(ValueError,match='PRE_PROCESS_POST_PAIR_MISMATCH'):
        stage(inputs,output_dir=tmp_path/'not-created')
    assert not (tmp_path/'not-created').exists()


def test_explicit_null_pre_source_is_not_treated_as_an_absent_option(tmp_path):
    _,_,inputs,_=inputs_with_pre(tmp_path,'0.5.23',True)
    inputs['pre_cleanup_process']=None
    with pytest.raises(ValueError):stage(inputs,output_dir=tmp_path/'not-created')
    assert not (tmp_path/'not-created').exists()
