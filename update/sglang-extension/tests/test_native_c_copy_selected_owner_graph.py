"""Explicit Core factory -> real own metadata read -> unchanged Guard graph.

Only local EXAMPLE metadata files are created. No credential or issuer is used.
"""
import os
from copy import deepcopy
import pytest
from guard.models import Evidence, canonical_json, sha256_hex, load_pack
from guard.executors.registry import build_executor
from guard.core.select import select
from guard.core.judge import judge_plan
from guard.core.report import build_report
from guard.store import Store
from guard.store.packs import put_pack
from tests.builders import ROOT, T0, policy
from test_native_c_copy_inputs import inputs
from guard_sglang.native_c.copy_inputs import prepare_copy_inputs
from guard_sglang.native_c.copy_action_files import (
    prepare_copy_action_file_inputs, selected_copy_action_file_factory,
    review_copy_action_file_report, review_copy_action_owner_report)


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
@pytest.mark.parametrize('state', ['normal', 'missing', 'other_selected_uid', 'invalid_selected_uid'])
def test_explicit_selected_execution_and_metadata_owner_report_preserve_unknown_authority(tmp_path, version, state):
    kw = inputs(version); env = kw['env']; pack = load_pack(ROOT/'packs/PACK-BASELINE')
    check = pack.checks['PLT-12']
    pol = policy(pack.ref(), scope={'include':['PLT-12']}, values=kw['policy'].values)
    kw['policy'] = pol; prepared = prepare_copy_inputs(**kw); plan = select(pack, [env], pol)
    attempt = 'EXAMPLE-selected-copy-owner-graph'; uid = os.geteuid()
    directory = tmp_path/'own-metadata'; directory.mkdir(mode=0o700)
    copy = kw['copies'][0]
    raw = canonical_json({'schema':'guard-owned-copy-action/1', 'operation_id':'1'*32,
        **{k:copy[k] for k in ('copy_id','generation','location_id','recipient_id')},
        'at':kw['validity_start'], 'action':'create', 'outcome':'completed'})
    path = directory/('copy-action-'+'1'*32+'.json')
    if state != 'missing': path.write_bytes(raw); path.chmod(0o600)
    ready = prepare_copy_action_file_inputs(check=check, env=env, policy=pol, plan=plan,
        attempt_id=attempt, target_sha256=kw['target_sha256'], prepared=prepared,
        actions=[{'path':str(path),'sha256':sha256_hex(raw)}], owner_uid=uid, workdir=tmp_path/'inputs')
    config = {'required_event_record':ready['config'], 'unrelated':{'unchanged':True}}
    before = deepcopy(config)
    executor = build_executor('required_event_record','sglang-owned-copy-action-files-v1',config,
        engine='sglang', version=version, factory=selected_copy_action_file_factory)
    draft = executor.run(check,env,pol.values['PLT-12'],None,tmp_path/'capture')
    assert config == before
    store = Store(tmp_path/'store'); put_pack(store,pack.path)
    for obj in (env,pol,plan): store.put(obj)
    artifacts = []
    for item in draft.artifacts:
        blob = store.put_artifact(item.path.read_bytes())
        artifacts.append({'name':item.name,'path':blob.path,'sha256':blob.sha256,'bytes':blob.bytes,
            'collected_at':T0,'collector':item.collector})
    evd = Evidence(id='EVD-EXAMPLE-selected-copy-owner',created_at=T0,data_origin='EXAMPLE',plan=plan.ref(),
        check_id=check.id,side='single',environment=env.ref(),execution={'status':draft.status,'attempt_id':attempt},
        normal_control=draft.normal_control,challenges=draft.challenges,observations=draft.observations,artifacts=artifacts).seal()
    store.put(evd); result, = judge_plan(store,pack,plan,as_of=T0,attempt_id=attempt)
    report = build_report(store,pack,plan,as_of=T0,attempt_id=attempt); store.put(report)
    original = review_copy_action_file_report(store,report.ref(),evd.ref())
    expected = True if state == 'invalid_selected_uid' else uid+1 if state == 'other_selected_uid' else uid
    args = (store,report.ref(),evd.ref())
    if state in ('other_selected_uid','invalid_selected_uid'):
        with pytest.raises(ValueError,match='C_COPY_ACTION_'):
            review_copy_action_owner_report(*args,expected_metadata_owner_uid=expected)
    else:
        value = review_copy_action_owner_report(*args,expected_metadata_owner_uid=expected)
        assert value['all_selected_metadata_owners_match'] is (state == 'normal')
        assert value['successful_metadata_owner_comparisons'] == (0 if state == 'missing' else 1)
        assert value['original_security_verdict'] == result.verdicts.security.value != 'PASS'
        assert not value['selected_UID_is_issuer_or_recipient_authentication']
        assert not value['selected_UID_approval_verified'] and not value['whole_check_verified']
    assert review_copy_action_file_report(*args) == original
