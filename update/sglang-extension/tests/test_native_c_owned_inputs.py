"""Offline exact owner fixture/input path, EXAMPLE callbacks and originals only."""
from copy import deepcopy
from datetime import timedelta
import json
from pathlib import Path
import os
import pytest
from guard.models import canonical_json,sha256_hex,utcnow
from tests.builders import environment,policy
from guard_sglang.native_c import owned_fixture as fixture
from guard_sglang.native_c.owned_inputs import prepare_owned_inputs,write_owned_inputs
from guard_sglang.native_c.trial_scope import MODEL_ID,MODEL_REVISION


def inputs(version='0.5.23'):
    env=environment(engine={'name':'sglang','version':version,'image_digest':'example/sglang@sha256:'+'a'*64},
        model={'id':MODEL_ID,'revision':MODEL_REVISION},runtime={'gpu_count':1,'gpu_model':'NVIDIA L4',
            'tp_size':1,'pp_size':1,'dp_size':1})
    target=json.loads(Path(__file__).with_name('test_native_c_target_example.json').read_bytes())
    target.update(environment_ref=env.ref().model_dump(mode='json'),observed_version=version,engine_kind='sglang',lab=False)
    target['engine']['image_digest']=env.engine.image_digest
    target['kubernetes']['engine'].update(pod='sglang-store-owned',image=env.engine.image_digest,image_id=env.engine.image_digest)
    target['model_mapping'].update(repository_id=env.model.id,revision=env.model.revision)
    values={'stored_origins':['direct'],'stored_operations':['read'],'stored_retention':'retain-owned-lab-objects'}
    pol=policy(values={'REQ-06':values})
    assessment={'binding_sha256':sha256_hex(canonical_json(target['kubernetes'])),
        'source_comparison':{'source_bytes_match':True,'missing':[],'mismatched':[],'inventory_sha256':'4'*64},
        'asset_comparison':{'asset_bytes_match':True,'asset_count':1,'private_file_count':0,
            'private_key_metadata_match':True,'mount_readonly':True,'native_producer_registered':False,
            'runtime_qualified':False,'inventory_sha256':'5'*64}}
    kw={'env':env,'target':target,'policy':pol,'side':'candidate' if version=='0.5.23' else 'baseline',
        'session':'1'*32,'variant_id':'sglang-store-owned','owner_principal_sha256':'b'*64,
        'identity_policy_sha256':'c'*64,'installed_assessment':assessment,'observed_at':(utcnow()-timedelta(seconds=1)).isoformat()}
    return kw


def body(plan,api_model):
    return canonical_json({'id':plan['body']['request_id'],'object':'response','model':api_model,
        'status':'completed','output':[],'metadata':{'guard_probe':'owned-original'}})


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_exact_ENV_target_values_and_normal_fixture_originals_are_preparable_without_provider_hook(tmp_path,version):
    kw=inputs(version);before=deepcopy(kw['target']);prepared=prepare_owned_inputs(**kw)
    assert kw['target']==before and not prepared['actor_authenticated'] and not prepared['dispatch_performed']
    refs=write_owned_inputs(prepared,tmp_path/'inputs')
    assert all(Path(refs[k]['path']).read_bytes()==v for k,v in prepared['originals'].items())
    assert refs['environment']['sha256']==sha256_hex(canonical_json(kw['env'].to_dict()))
    obj=fixture.OwnedNormalResponseFixture(env=kw['env'],scope=prepared['scope'],api_model=prepared['api_model'],native_observation=True)
    assert obj.preflight_create()['ready_for_create_plan']
    plan=obj.create_request();assert plan['body']['request_id'].startswith('resp_byul_req06_')
    raw=body(plan,prepared['api_model']);seen=[]
    def transport(request):seen.append(request);return raw,200
    binding={k:prepared['scope'][k] for k in ('session','target_sha256','owner_principal_sha256')}
    out,status=obj.dispatch_once(plan,transport);obj.accept_create(out,status=status,**binding)
    get=obj.get_request();assert get['path']=='/v1/responses/'+plan['body']['request_id']
    out,status=obj.dispatch_once(get,transport);proof=obj.accept_get(out,status=status,**binding)
    generation=kw['target']['kubernetes']['engine']
    saved=obj.save_product_capture(tmp_path/'http',owned_pod_generation={'pod_uid':generation['pod_uid'],
        'container_id':generation['container_id'],'engine_image_id':generation['image_id'],'node_name':generation['node']})
    assert len(seen)==2 and not proof['object_authorization_verified'] and not saved['store_worker_verified']
    assert not obj.dispatch_diagnostic()['retry_authorized'] and not saved['whole_scope_complete']
    if os.name=='posix':assert Path(refs['environment']['path']).stat().st_mode&0o777==0o600
    with pytest.raises(FileExistsError):write_owned_inputs(prepared,tmp_path/'inputs')


@pytest.mark.parametrize('relation',['BEFORE_START','AFTER_END'])
def test_unstarted_clock_window_failure_is_diagnosed_without_extending_600_seconds(monkeypatch,relation):
    kw=inputs();prepared=prepare_owned_inputs(**kw);s=prepared['scope']
    at=fixture.stamp(s['validity_start'])-timedelta(seconds=1) if relation=='BEFORE_START' else fixture.stamp(s['validity_end'])+timedelta(seconds=1)
    monkeypatch.setattr(fixture,'utcnow',lambda:at)
    with pytest.raises(ValueError,match='WINDOW_EXPIRED') as error:
        fixture.OwnedNormalResponseFixture(env=kw['env'],scope=s,api_model=prepared['api_model'],native_observation=True)
    assert error.value.fixture_diagnostic['window_relation']==relation
    assert not error.value.fixture_diagnostic['request_plan_issued']
    assert (fixture.stamp(s['validity_end'])-fixture.stamp(s['validity_start'])).total_seconds()==600


@pytest.mark.parametrize('change',['policy-operation','target-ENV','source-generation','lifetime'])
def test_changed_scope_or_broadened_operation_is_rejected_before_file_or_dispatch(change):
    kw=inputs()
    if change=='policy-operation':kw['policy']=policy(values={'REQ-06':{'stored_origins':['direct'],'stored_operations':['read','cancel'],'stored_retention':'retain-owned-lab-objects'}})
    elif change=='target-ENV':kw['target']['environment_ref']['sha256']='0'*64
    elif change=='source-generation':kw['installed_assessment']['binding_sha256']='0'*64
    else:kw['lifetime_seconds']=601
    with pytest.raises(ValueError):prepare_owned_inputs(**kw)


def test_uncertain_dispatch_preserves_exception_and_cannot_replay_same_fixture():
    kw=inputs();prepared=prepare_owned_inputs(**kw);obj=fixture.OwnedNormalResponseFixture(
        env=kw['env'],scope=prepared['scope'],api_model=prepared['api_model'],native_observation=True)
    request=obj.create_request();calls=[]
    def uncertain(plan):calls.append(True);raise OSError('EXAMPLE-sensitive-must-not-be-copied')
    with pytest.raises(OSError) as error:obj.dispatch_once(request,uncertain)
    assert error.value.fixture_dispatch_diagnostic['callback_entered']
    assert 'EXAMPLE-sensitive' not in str(obj.dispatch_diagnostic())
    with pytest.raises(ValueError):obj.dispatch_once(request,uncertain)
    assert len(calls)==1 and not obj.dispatch_diagnostic()['retry_authorized']
