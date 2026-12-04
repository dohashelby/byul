"""Separate normal-owner fixture lifetimes; production shapes, no network."""
from datetime import timedelta

import pytest

from guard.models import canonical_json,sha256_hex,utcnow
from tests.test_sglang_reuse_c_offline_inputs import env_for
from tools import sglang_reuse_c_stored_lifetime as lifetime


def fixture(version='0.5.23'):
    env=env_for(version); now=utcnow()
    scope={'variant_id':'sglang-store-owned','environment_sha256':env.ref().sha256,
        'session':'1'*32,'target_sha256':'a'*64,'owner_principal_sha256':'b'*64,'owner_role':'inference',
        'identity_policy_sha256':'c'*64,'decision_sha256':'d'*64,'declaration_capture_sha256':'e'*64,
        'api_model_sha256':sha256_hex(env.model.id.encode()),'origin':'direct',
        'validity_start':(now-timedelta(seconds=1)).isoformat(),'validity_end':(now+timedelta(seconds=30)).isoformat()}
    obj=lifetime.OwnedNormalResponseFixture(env=env,scope=scope,api_model=env.model.id)
    binding={k:scope[k] for k in ['session','target_sha256','owner_principal_sha256']}
    return obj,env,scope,binding


def response(plan,model):
    return canonical_json({'id':plan['body']['request_id'],'object':'response','model':model,
        'status':'completed','output':[],'metadata':{'guard_probe':'owned-original'}})


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_only_created_object_get_once_with_same_owner_and_scope(version):
    obj,env,scope,binding=fixture(version)
    create=obj.create_request()
    assert create['body']['input']=='hello' and create['body']['store'] is True
    assert create['body']['background'] is False and create['body']['max_output_tokens']==8
    raw=response(create,env.model.id)
    obj.accept_create(raw,status=200,**binding)
    get=obj.get_request()
    assert get['path']=='/v1/responses/'+create['body']['request_id']
    assert get['owner_principal_sha256']==create['owner_principal_sha256']
    report=obj.accept_get(raw,status=200,**binding)
    assert report['creation_then_own_get_shape_correlated'] and report['fixture_state']=='DONE'
    assert len(report['history'])==4 and not report['object_authorization_verified']
    assert not report['installed_declaration_verified'] and not report['whole_scope_complete']
    with pytest.raises(ValueError):obj.get_request()


@pytest.mark.parametrize('changed',['session','target_sha256','owner_principal_sha256'])
def test_capture_from_another_lifetime_invalidates_fixture(changed):
    obj,env,scope,binding=fixture(); plan=obj.create_request(); binding[changed]='f'*len(binding[changed])
    with pytest.raises(ValueError,match='CAPTURE_SCOPE_CHANGED'):
        obj.accept_create(response(plan,env.model.id),status=200,**binding)
    with pytest.raises(ValueError):obj.get_request()


def test_get_requires_own_successful_create_and_store_disabled_400_is_not_success():
    obj,env,scope,binding=fixture()
    with pytest.raises(ValueError,match='ORDER_INVALID'):obj.get_request()
    obj,env,scope,binding=fixture(); plan=obj.create_request()
    with pytest.raises(ValueError,match='CREATION_UNVERIFIED'):
        obj.accept_create(canonical_json({'error':'storage disabled'}),status=400,**binding)
    with pytest.raises(ValueError):obj.get_request()


def test_expired_window_or_restart_invalidation_prevents_get(monkeypatch):
    obj,env,scope,binding=fixture();plan=obj.create_request()
    obj.accept_create(response(plan,env.model.id),status=200,**binding)
    monkeypatch.setattr(lifetime,'utcnow',lambda:lifetime.stamp(scope['validity_end'])+timedelta(seconds=1))
    with pytest.raises(ValueError,match='WINDOW_EXPIRED'):obj.get_request()
    monkeypatch.undo()
    obj,env,scope,binding=fixture();plan=obj.create_request()
    obj.accept_create(response(plan,env.model.id),status=200,**binding);obj.invalidate()
    with pytest.raises(ValueError):obj.get_request()


def test_new_fixture_cannot_reuse_previous_object_id():
    first,env,scope,binding=fixture(); old=first.create_request()
    second,env,scope,binding=fixture(); new=second.create_request()
    assert old['body']['request_id']!=new['body']['request_id']
    with pytest.raises(ValueError,match='CREATION_UNVERIFIED'):
        second.accept_create(response(old,env.model.id),status=200,**binding)


@pytest.mark.parametrize('change',['long-window','additional-role'])
def test_new_lifetime_cannot_expand_time_or_role_scope(change):
    _,env,scope,_=fixture()
    if change=='long-window':
        scope['validity_end']=(lifetime.stamp(scope['validity_start'])+timedelta(seconds=601)).isoformat()
    else:
        scope['owner_role']='admin'
    with pytest.raises(ValueError,match='SCOPE_INVALID'):
        lifetime.OwnedNormalResponseFixture(env=env,scope=scope,api_model=env.model.id)
