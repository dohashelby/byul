"""Own opaque metadata files through original PLT12 Guard; no credential IO."""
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
@pytest.mark.parametrize('state',['normal','missing','changed','private_schema','missing_receipt','bad_mode'])
def test_selected_copy_metadata_file_reader_is_bound_to_original_Guard_and_keeps_enforcement_unknown(tmp_path,version,state):
    kw=inputs(version);env=kw['env'];pack=load_pack(ROOT/'packs/PACK-BASELINE');check=pack.checks['PLT-12']
    pol=policy(pack.ref(),scope={'include':['PLT-12']},values=kw['policy'].values);kw['policy']=pol
    prepared=prepare_copy_inputs(**kw);plan=select(pack,[env],pol);attempt='EXAMPLE-copy-file-originals'
    originals=tmp_path/'action-inputs';originals.mkdir(mode=0o700)
    copy=kw['copies'][0];action={'schema':'guard-owned-copy-action/1','operation_id':'1'*32,
        **{k:copy[k] for k in ('copy_id','generation','location_id','recipient_id')},
        'at':kw['validity_start'],'action':'create','outcome':'completed'}
    if state=='private_schema':action['credential']='EXAMPLE-PRIVATE-MUST-NOT-BE-RETAINED'
    raw=canonical_json(action);path=originals/('copy-action-'+'1'*32+'.json');path.write_bytes(raw);path.chmod(0o600)
    refs=[{'path':str(path),'sha256':sha256_hex(raw)}]
    inputs_ready=prepare_copy_action_file_inputs(check=check,env=env,policy=pol,plan=plan,attempt_id=attempt,
        target_sha256=kw['target_sha256'],prepared=prepared,actions=refs,owner_uid=os.geteuid(),workdir=tmp_path/'inputs')
    assert not inputs_ready['action_files_read'] and not inputs_ready['credential_accessed']
    executor=copy_action_file_factory(inputs_ready['config']);executor.prepare(check,env,pol.values['PLT-12'])
    if state=='missing':path.unlink() # Own metadata source only; no credential/source process changed.
    if state=='changed':path.write_bytes(raw+b' ')
    if state=='bad_mode':path.chmod(0o644)
    draft=executor.run(check,env,pol.values['PLT-12'],None,tmp_path/'capture')
    assert all(b'EXAMPLE-PRIVATE-MUST-NOT-BE-RETAINED' not in a.path.read_bytes() for a in draft.artifacts)
    store=Store(tmp_path/'store');put_pack(store,pack.path)
    for obj in (env,pol,plan):store.put(obj)
    artifacts=[]
    for a in draft.artifacts:
        if state=='missing_receipt' and a.name==ARTIFACT:continue
        blob=store.put_artifact(a.path.read_bytes());artifacts.append({'name':a.name,'path':blob.path,
            'sha256':blob.sha256,'bytes':blob.bytes,'collected_at':T0,'collector':a.collector})
    evd=Evidence(id='EVD-EXAMPLE-copy-file-inputs',created_at=T0,data_origin='EXAMPLE',plan=plan.ref(),
        check_id=check.id,side='single',environment=env.ref(),execution={'status':draft.status,'attempt_id':attempt},
        normal_control=draft.normal_control,challenges=draft.challenges,observations=draft.observations,artifacts=artifacts).seal()
    store.put(evd);result,=judge_plan(store,pack,plan,as_of=T0,attempt_id=attempt)
    report=build_report(store,pack,plan,as_of=T0,attempt_id=attempt);store.put(report)
    if state=='missing_receipt':
        with pytest.raises(ValueError):review_copy_action_file_report(store,report.ref(),evd.ref())
        return
    reviewed=review_copy_action_file_report(store,report.ref(),evd.ref())
    assert reviewed['all_selected_metadata_files_read'] is (state=='normal')
    assert reviewed['original_security_verdict']==result.verdicts.security.value!='PASS'
    assert not reviewed['action_writer_authenticated'] and not reviewed['reader_time_is_action_writer_time']
    assert not reviewed['whole_check_verified']
    assert bool(reviewed['failed_read_states']) is (state!='normal')
