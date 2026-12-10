"""Actual own metadata reads and sealed original Guard graph; no credential IO."""
import json
import os
import pytest
from guard.models import Evidence, canonical_json, sha256_hex, load_pack
from guard.core.select import select
from guard.core.judge import judge_plan
from guard.core.report import build_report
from guard.store import Store
from guard.store.packs import put_pack
from tests.builders import ROOT, T0, policy
from test_native_c_copy_inputs import inputs
from guard_sglang.native_c.copy_inputs import prepare_copy_inputs
from guard_sglang.native_c.copy_action_files import (
    prepare_copy_action_file_inputs, copy_action_file_factory, review_copy_action_file_report, ARTIFACT)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('state',['partial','dropped_missing','extra_row','path_changed',
    'expected_hash_changed','operation_changed','selection_digest_changed','legacy_schema'])
def test_report_replays_exact_selected_metadata_set_without_issuing_authority(tmp_path,version,state):
    kw=inputs(version);env=kw['env'];pack=load_pack(ROOT/'packs/PACK-BASELINE');check=pack.checks['PLT-12']
    pol=policy(pack.ref(),scope={'include':['PLT-12']},values=kw['policy'].values);kw['policy']=pol
    prepared=prepare_copy_inputs(**kw);plan=select(pack,[env],pol);attempt='EXAMPLE-copy-selected-originals'
    directory=tmp_path/'action-inputs';directory.mkdir(mode=0o700)
    copy=kw['copies'][0];refs=[]
    for op in ('1','2'):
        action={'schema':'guard-owned-copy-action/1','operation_id':op*32,
            **{k:copy[k] for k in ('copy_id','generation','location_id','recipient_id')},
            'at':kw['validity_start'],'action':'create','outcome':'completed'}
        raw=canonical_json(action);path=directory/('copy-action-'+op*32+'.json')
        if op=='1':path.write_bytes(raw);path.chmod(0o600)
        refs.append({'path':str(path),'sha256':sha256_hex(raw)})
    selected=prepare_copy_action_file_inputs(check=check,env=env,policy=pol,plan=plan,
        attempt_id=attempt,target_sha256=kw['target_sha256'],prepared=prepared,
        actions=refs,owner_uid=os.geteuid(),workdir=tmp_path/'inputs')
    draft=copy_action_file_factory(selected['config']).run(check,env,pol.values['PLT-12'],None,tmp_path/'capture')
    receipt=next(a.path for a in draft.artifacts if a.name==ARTIFACT)
    packet=json.loads(receipt.read_bytes())
    assert packet['rows'][1]['read_state']=='SOURCE_NOT_PUBLISHED'
    assert 'path' not in packet['selected_inputs'][0] and not packet['action_writer_authenticated']
    if state=='dropped_missing':packet['rows'].pop()
    if state=='extra_row':packet['rows'].append(packet['rows'][1])
    if state=='path_changed':packet['rows'][0]['path_sha256']='e'*64
    if state=='expected_hash_changed':packet['selected_inputs'][0]['expected_sha256']='e'*64
    if state=='operation_changed':packet['selected_inputs'][0]['operation_id']='e'*32
    if state=='selection_digest_changed':packet['selected_inputs_sha256']='e'*64
    elif state in ('expected_hash_changed','operation_changed'):
        packet['selected_inputs_sha256']=sha256_hex(canonical_json(packet['selected_inputs']))
    if state=='legacy_schema':packet['schema']='guard-sglang-copy-action-file-reads/1'
    receipt.write_bytes(canonical_json(packet)) # Own fixture altered before sealing; original production source untouched.
    store=Store(tmp_path/'store');put_pack(store,pack.path)
    for obj in (env,pol,plan):store.put(obj)
    artifacts=[]
    for a in draft.artifacts:
        blob=store.put_artifact(a.path.read_bytes());artifacts.append({'name':a.name,'path':blob.path,
            'sha256':blob.sha256,'bytes':blob.bytes,'collected_at':T0,'collector':a.collector})
    evd=Evidence(id='EVD-EXAMPLE-copy-selection',created_at=T0,data_origin='EXAMPLE',plan=plan.ref(),
        check_id=check.id,side='single',environment=env.ref(),execution={'status':draft.status,'attempt_id':attempt},
        normal_control=draft.normal_control,challenges=draft.challenges,observations=draft.observations,artifacts=artifacts).seal()
    store.put(evd);result,=judge_plan(store,pack,plan,as_of=T0,attempt_id=attempt)
    report=build_report(store,pack,plan,as_of=T0,attempt_id=attempt);store.put(report)
    if state!='partial':
        with pytest.raises(ValueError,match='C_COPY_ACTION_'):review_copy_action_file_report(store,report.ref(),evd.ref())
    else:
        value=review_copy_action_file_report(store,report.ref(),evd.ref())
        assert value['selected_metadata_file_count']==2 and value['valid_metadata_file_count']==1
        assert not value['all_selected_metadata_files_read']
        assert value['failed_read_states']==['SOURCE_NOT_PUBLISHED']
        assert value['original_security_verdict']==result.verdicts.security.value!='PASS'
        assert not value['action_writer_authenticated'] and not value['actual_issuer_verified']
        assert not value['whole_check_verified']
