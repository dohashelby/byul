"""Fixed public source and preplanned descriptors only, no native request."""
from pathlib import Path
import shutil
import pytest
from guard.models import canonical_json
from tests.builders import environment,policy
from test_native_c_owned_support import FIX
from guard_sglang.native_c.trial_scope import MODEL_ID,MODEL_REVISION
from guard_sglang.native_c.owned_support import probe_owned_api
from guard_sglang.native_c.stored_retrieval_support import probe_stored_retrieval_support,prepare_retrieval_subject_inputs


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('state',['normal','missing','changed'])
def test_real_pinned_native_retrieval_is_source_local_support_not_actor_or_effect_evidence(tmp_path,version,state):
    root=tmp_path/'source';baseline=probe_owned_api(version,FIX/version)
    for relative in baseline['source_pins']:
        dest=root/relative;dest.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(FIX/version/relative,dest)
    path=root/'sglang/srt/entrypoints/openai/serving_responses.py'
    if state=='missing':path.unlink() # Own public source fixture copy only.
    if state=='changed':path.write_bytes(path.read_bytes()+b'\n# EXAMPLE unreviewed source change\n')
    result=probe_stored_retrieval_support(version,root)
    assert result['source_support']==probe_owned_api(version,root)
    assert result['source_support']['HTTP_principal_or_object_authorization_supported'] is None
    assert not result['HTTP_principal_or_object_authorization_verified']
    assert not result['actual_loaded_app_source_verified'] and not result['whole_check_verified']
    env=environment(engine={'name':'sglang','version':version},model={'id':MODEL_ID,'revision':MODEL_REVISION},
        runtime={'gpu_count':1,'gpu_model':'L4','tp_size':1,'pp_size':1,'dp_size':1})
    pol=policy(values={'REQ-06':{'stored_origins':['direct'],'stored_operations':['read'],'stored_retention':'retain-owned-lab-objects'}})
    bindings=[{'subject':name,'principal_sha256':pin*64,'role':'inference','credential_env':key,
        'issuer_ref':{'kind':'EVD','id':'EVD-EXAMPLE-'+pin,'revision':1,'sha256':pin*64},
        'approval_ref':pol.ref().model_dump(mode='json')}
        for name,pin,key in [('owner','a','EXAMPLE_OWNER_KEY'),('other-approved-test-subject','b','EXAMPLE_OTHER_KEY')]]
    args=dict(env=env,policy=pol,target_sha256='c'*64,session='d'*32,source_root=root,bindings=bindings)
    if state!='normal':
        assert result['native_source_classification']=='SOURCE_BYTES_UNVERIFIED' and result['native_retrieve_contract'] is None
        with pytest.raises(ValueError,match='VERIFIED_SOURCE_REQUIRED'):prepare_retrieval_subject_inputs(**args)
    else:
        assert result['native_source_classification']=='FIXED_NATIVE_RETRIEVE_ID_ONLY_LOOKUP'
        contract=result['native_retrieve_contract']
        assert contract['native_argument_names_without_self']==contract['http_forwarded_argument_names']==['response_id']
        assert contract['native_store_initialized_as_plain_dict']
        assert not contract['native_retrieve_body_has_principal_or_owner_branch']
        prepared=prepare_retrieval_subject_inputs(**args)
        assert len(prepared['subject_preparation']['declared_cases'])==2
        assert prepared['object_owner_decision_source_required_before_dispatch']
        assert not prepared['HTTP_dispatch_enabled'] and not prepared['actual_subject_or_object_authorization_verified']
        assert not prepared['source_local_lookup_fact_establishes_live_unauthorized_access']
        assert not prepared['whole_check_verified']
        assert b'token_sha256' not in canonical_json(prepared)
