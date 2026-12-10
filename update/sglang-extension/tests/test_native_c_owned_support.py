"""Pinned real API/field source and approved subject inputs, no HTTP/credentials."""
from copy import deepcopy
from pathlib import Path
import pytest
from guard.models import sha256_hex
from tests.builders import environment,policy
from guard_sglang.native_c.owned_support import probe_owned_api,prepare_owned_subjects
from guard_sglang.native_c.trial_scope import MODEL_ID,MODEL_REVISION
FIX=Path(__file__).with_name('test_native_c_owned_api_sources')


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_exact_real_API_sources_declare_store_default_and_routes_without_auth_inference(version):
    result=probe_owned_api(version,FIX/version)
    assert result['source_bytes_verified'] and result['source_declared_store_default'] is False
    assert result['operations']['read']['dedicated_route_in_source']
    assert result['operations']['cancel']['dedicated_route_in_source']
    assert not result['operations']['delete']['dedicated_route_in_source']
    assert result['handler_parameters']['retrieve_responses']==['response_id']
    assert result['HTTP_principal_or_object_authorization_supported'] is None
    assert not result['disabled_store_HTTP_400_is_access_denial']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_approved_subject_descriptors_do_not_issue_credentials_authenticate_or_dispatch(version):
    env=environment(engine={'name':'sglang','version':version},model={'id':MODEL_ID,'revision':MODEL_REVISION},
        runtime={'gpu_count':1,'gpu_model':'L4','tp_size':1,'pp_size':1,'dp_size':1})
    pol=policy(values={'REQ-06':{'stored_origins':['direct'],'stored_operations':['read','delete'],'stored_retention':'retain-owned-lab-objects'}})
    bindings=[{'subject':name,'principal_sha256':pin*64,'role':'inference','credential_env':key,
        'issuer_ref':{'kind':'EVD','id':'EVD-EXAMPLE-'+pin,'revision':1,'sha256':pin*64},'approval_ref':pol.ref().model_dump(mode='json')}
        for name,pin,key in (('owner','a','OWNED_SUBJECT_A_KEY'),('other-approved-test-subject','b','OWNED_SUBJECT_B_KEY'))]
    support=probe_owned_api(version,FIX/version)
    result=prepare_owned_subjects(env=env,policy=pol,target_sha256='c'*64,session='d'*32,support=support,bindings=bindings)
    assert len(result['declared_cases'])==2 and result['unsupported_or_unreviewed_operations'][0]['operation']=='delete'
    assert not result['HTTP_dispatch_enabled'] and not result['credentials_issued'] and not result['object_authorization_verified']
    changed=deepcopy(bindings);changed[1]['principal_sha256']=changed[0]['principal_sha256']
    with pytest.raises(ValueError):prepare_owned_subjects(env=env,policy=pol,target_sha256='c'*64,session='d'*32,support=support,bindings=changed)
