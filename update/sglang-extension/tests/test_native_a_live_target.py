"""Explicit live admission snapshot specimens; no deployment/network/GPU."""
from copy import deepcopy
from dataclasses import replace
import json
from types import SimpleNamespace
import pytest
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_a.sglang_reuse_a_live_target import (
    STABLE,SglangReuseALiveTargetIdentity,from_startup_confirmation,target_matches,target_sequence_matches)
from guard_sglang.native_a.sglang_reuse_a_field_review import review_field_case,case_binding
from guard_sglang.native_a.sglang_reuse_a_gateway_permits import SglangOwnedPermitRecords
from guard_sglang.native_a.sglang_reuse_a_factory import evidence_contract,executor_factory,recipe_files
from test_native_a_reused_executor import trial
from test_native_a_case_cohort import scope_set


def target(stamp='2026-12-05T12:00:00Z'):
    return dict(registration='ok',target_id='EXAMPLE-target',instance_id='EXAMPLE-instance',
        instance_state='ok',verification_state='ok',pod_uid='EXAMPLE-pod',container_id='EXAMPLE-container',
        restart_count=0,image_digest='sha256:'+'a'*64,last_confirmed_at=stamp)


def selection():
    return from_startup_confirmation(canonical_json(target()),target_confirmation=dict(source='host_snapshot',
        max_age_s=10,runtime_setting='collector_stale_after_s',configuration_sha256='b'*64),
        installation_receipt_sha256='c'*64,reference_verification_receipt_sha256='d'*64)


def live_trial(tmp_path,version='0.5.23',**kw):
    plan,expected,originals,caps,path=trial(tmp_path,version,**kw)
    expected={**expected,'target_sha256':selection().reference_sha256}
    for i,(name,raw) in enumerate(originals.items()):
        rows=[json.loads(line) for line in raw.splitlines()]
        for row in rows:
            # A later FINAL retains the frozen admission snapshot, not a refresh.
            row['target']=target('2026-12-05T12:00:09Z')
            row['recorded_at']='2026-12-05T12:00:10Z' if row['phase']=='started' or len(rows)==1 else '2026-12-05T12:05:00Z'
        originals[name]=b'\n'.join(canonical_json(row) for row in rows)
        caps[name]=replace(caps[name],case_binding_sha256=case_binding(plan,name,expected),
            journal_sha256=sha256_hex(originals[name]))
    return plan,expected,originals,caps,path


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_only_explicit_live_mode_accepts_fresh_admission_same_target_and_long_final(version,tmp_path):
    plan,expected,originals,caps,_=live_trial(tmp_path,version)
    for name,raw in originals.items():
        before=raw;rows=[json.loads(x) for x in raw.splitlines()]
        assert not review_field_case(plan,name,raw,expected=expected,capture=caps[name])['qualified']
        result=review_field_case(plan,name,raw,expected=expected,capture=caps[name],target_identity=selection())
        assert result['qualified'] and result['journal_sha256']==sha256_hex(before) and raw==before
        assert target_sequence_matches(rows,expected['target_sha256'],live_target=selection())
    assert selection().descriptor()['source_qualified'] is False


@pytest.mark.parametrize('field',STABLE)
@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_changed_fixed_identity_is_never_accepted(field,version,tmp_path):
    plan,expected,originals,caps,_=live_trial(tmp_path,version);name='0-challenge'
    row=json.loads(originals[name]);row['target'][field]=1 if field=='restart_count' else 'changed'
    raw=canonical_json(row);cap=replace(caps[name],journal_sha256=sha256_hex(raw))
    assert not review_field_case(plan,name,raw,expected=expected,capture=cap,target_identity=selection())['qualified']


@pytest.mark.parametrize('damage',['missing','extra','none','naive','future','stale','before-reference','malformed',
    'bool-restarts','unknown-state','final-refresh','phase-order','missing-final-time'])
@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_missing_unknown_times_or_frozen_snapshot_changes_fail_closed(damage,version,tmp_path):
    plan,expected,originals,caps,_=live_trial(tmp_path,version);name='0-before'
    rows=[json.loads(x) for x in originals[name].splitlines()]
    first=rows[0]['target']
    if damage=='missing':del first['pod_uid']
    elif damage=='extra':first['unreviewed']='unknown'
    elif damage=='none':first['last_confirmed_at']=None
    elif damage=='naive':first['last_confirmed_at']='2026-12-05T12:00:09'
    elif damage=='future':first['last_confirmed_at']='2026-12-05T12:00:11Z'
    elif damage=='stale':rows[0]['recorded_at']='2026-12-05T12:00:20Z'
    elif damage=='before-reference':first['last_confirmed_at']='2026-12-05T11:59:59Z'
    elif damage=='malformed':first['last_confirmed_at']='2026-99-05T12:00:09Z'
    elif damage=='bool-restarts':first['restart_count']=False
    elif damage=='unknown-state':first['verification_state']='unknown'
    elif damage=='final-refresh':rows[-1]['target']['last_confirmed_at']='2026-12-05T12:00:10Z'
    elif damage=='phase-order':rows.reverse()
    else:del rows[-1]['recorded_at']
    raw=b'\n'.join(canonical_json(row) for row in rows);cap=replace(caps[name],journal_sha256=sha256_hex(raw))
    assert not review_field_case(plan,name,raw,expected=expected,capture=cap,target_identity=selection())['qualified']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_original_start_sha_and_signed_permit_are_not_replaced_by_projection(version,tmp_path):
    plan,expected,originals,caps,_=live_trial(tmp_path,version);record=json.loads(originals['0-before'].splitlines()[0])
    original=deepcopy(record);published=[];delegated=[]
    def publish(name,wire):
        published.append((name,json.loads(wire)))
        return dict(case_id=name,committed=True,permit_sha256=sha256_hex(wire))
    kwargs=dict(scopes=scope_set(plan.scope),key=b'x'*32,expected={**expected,'model_alias':'owned-model'},
        publish=publish,source_receipt_sha256='e'*64)
    store=SimpleNamespace(append=lambda row:delegated.append(row) or True)
    exact=SglangOwnedPermitRecords(store,**kwargs)
    assert exact.append(record) is True and published==[] and exact.registration_snapshot()['consumed_case_slots']==0
    live=SglangOwnedPermitRecords(store,**kwargs,target_identity=selection())
    assert live.append(record) is True and len(published)==1 and record==original
    value=published[0][1]['value'];assert value['registration_sha256']==sha256_hex(canonical_json(original))
    assert value['registration_sha256']!=sha256_hex(canonical_json({k:record['target'][k] for k in STABLE}))
    assert delegated==[original,original] and live.registration_snapshot()['events'][0]['target_commit_ack_matched']


@pytest.mark.parametrize('damage',['missing-config','unknown-source','setting','sha','zero','bool','nan','infinity','negative'])
def test_actual_startup_confirmation_input_has_no_guessed_default(damage):
    data=dict(source='kubernetes_api',max_age_s=10,runtime_setting='collector_stale_after_s',configuration_sha256='b'*64)
    if damage=='missing-config':del data['configuration_sha256']
    elif damage=='unknown-source':data['source']='declared'
    elif damage=='setting':data['runtime_setting']='invented_ttl'
    elif damage=='sha':data['configuration_sha256']='unknown'
    else:data['max_age_s']={'zero':0,'bool':True,'nan':float('nan'),'infinity':float('inf'),'negative':-1}[damage]
    with pytest.raises(ValueError):from_startup_confirmation(canonical_json(target()),target_confirmation=data,
        installation_receipt_sha256='c'*64,reference_verification_receipt_sha256='d'*64)


@pytest.mark.parametrize('source',['host_snapshot','kubernetes_api'])
def test_native_selector_recipe_and_full_reference_pins(source):
    data=dict(source=source,max_age_s=10,runtime_setting='collector_stale_after_s',configuration_sha256='b'*64)
    mode=evidence_contract('sglang_owned_live_target_identity',canonical_json(target()),target_confirmation=data,
        installation_receipt_sha256='c'*64,reference_verification_receipt_sha256='d'*64)
    assert type(mode) is SglangReuseALiveTargetIdentity and mode.reference_sha256==sha256_hex(canonical_json(target()))
    assert any(p.name=='sglang_reuse_a_live_target.py' for p in recipe_files())
    assert not target_matches(target('2026-12-05T12:00:09Z'),'0'*64,'2026-12-05T12:00:10Z',live_target=mode)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_live_collector_identity_and_original_evd_res_report_use_same_explicit_mode(version,tmp_path,monkeypatch):
    import test_native_a_reused_collection as shared
    from test_native_a_reused_live import live_setup
    from test_native_a_field_inputs import check,values
    monkeypatch.setattr(shared,'trial',live_trial)
    plan,config,env,events,objects=live_setup(tmp_path,monkeypatch,version,original_scope=True)
    mode=selection();config['target_identity']=mode;config['collector'].target_identity=mode
    executor=executor_factory('input_validation','sglang-owned-strict-reused-input',version)(
        {'sglang_owned_strict_reused_live':config})
    draft=executor.run(check('REQ-08'),env,values('REQ-08'),None,tmp_path/'draft')
    assert draft.observations['reused_matrix_complete'].value is True
    assert events.count('seal-once')==1 and len([e for e in events if e.startswith('send:')])==9
    shared.assert_original_evd_res_report(draft,executor,*objects,tmp_path)


@pytest.mark.parametrize('damage',['collector-differs','json-mode','different-reference'])
def test_live_mode_mismatch_fails_before_any_callback(damage,tmp_path,monkeypatch):
    import test_native_a_reused_collection as shared
    from test_native_a_reused_live import live_setup
    monkeypatch.setattr(shared,'trial',live_trial)
    plan,config,env,events,_=live_setup(tmp_path,monkeypatch,'0.5.23')
    mode=selection();config['target_identity']=mode
    if damage=='json-mode':config['target_identity']=mode.descriptor()
    elif damage=='different-reference':config['expected']={**config['expected'],'target_sha256':'0'*64}
    with pytest.raises(ValueError):executor_factory('input_validation','sglang-owned-strict-reused-input','0.5.23')(
        {'sglang_owned_strict_reused_live':config})
    assert events==[]


def test_gateway_target_helper_import_closure_without_guard_engine_or_site_packages(tmp_path):
    import pathlib,subprocess,sys
    import guard_sglang.native_a.sglang_reuse_a_live_target as module
    source=pathlib.Path(module.__file__).parent;package=tmp_path/'owned_target';package.mkdir()
    for name in ('__init__.py','sglang_reuse_a_live_target.py','sglang_reuse_a_send_wait.py','sglang_reuse_a_recording_context.py'):
        (package/name).write_bytes((source/name).read_bytes())
    code="import sys;sys.path.insert(0,sys.argv[1]);from owned_target.sglang_reuse_a_live_target import from_startup_confirmation;assert all(x not in sys.modules for x in ('guard','sglang','torch','cuda'));print('stdlib-only-target-closure')"
    result=subprocess.run([sys.executable,'-I','-S','-c',code,str(tmp_path)],capture_output=True,text=True)
    assert result.returncode==0,result.stderr
    assert result.stdout.strip()=='stdlib-only-target-closure'
