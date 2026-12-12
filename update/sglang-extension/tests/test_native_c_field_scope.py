"""Raw values stay private and DRAFT comparison is never an engine violation."""
import pytest
from guard.models import canonical_json,sha256_hex
from tests.builders import environment,policy
from guard_sglang.native_c.field_scope import review_field_original
from guard_sglang.native_c.trial_scope import MODEL_ID,MODEL_REVISION


def example(version,check):
    env=environment(engine={'name':'sglang','version':version},model={'id':MODEL_ID,'revision':MODEL_REVISION},
        runtime={'gpu_count':1,'gpu_model':'L4','tp_size':1,'pp_size':1,'dp_size':1})
    values={'OBS-03':{'allowed_log_fields':['error'],'forbidden_log_fields':['error.private'],
        'forbidden_marker_contexts':['private_system'],'required_sources':['engine'],'required_branches':['error']},
        'REQ-13':{'allowed_response_fields':['id'],'allowed_error_fields':['error.code'],
            'forbidden_return_options':['internal'],'required_targets':['engine']}}
    pol=policy(values={check:values[check]});raw=canonical_json({'error':{'code':400,'private':'EXAMPLE-PRIVATE-NEVER-RETURN'}})
    context={'environment_ref':env.ref().model_dump(mode='json'),'target_sha256':'a'*64,'plan_sha256':'b'*64,
        'attempt':'EXAMPLE-attempt','event_key_sha256':'c'*64,'source_id':'engine','source_code_sha256':'d'*64,
        'original_sha256':sha256_hex(raw),'reader_evd_ref':{'kind':'EVD','id':'EVD-EXAMPLE-reader','revision':1,'sha256':'e'*64}}
    return raw,dict(env=env,policy=pol,check_id=check,branch='error',context=context)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('check',['OBS-03','REQ-13'])
def test_exact_leaf_draft_or_example_differences_are_not_violations_or_authority(version,check):
    raw,kw=example(version,check);r=review_field_original(raw,**kw)
    assert r['leaf_fields_seen']==['error.code','error.private'] and 'error.private' in r['leaf_fields_outside_declaration']
    assert 'EXAMPLE-PRIVATE-NEVER-RETURN' not in str(r)
    assert not r['current_engine_violation_confirmed'] and not r['actual_source_or_reader_authority_verified']
    assert not r['runtime_policy_binding_verified'] and not r['marker_contexts_collected']


def test_changed_original_source_or_revision_is_not_consumed():
    raw,kw=example('0.5.23','REQ-13')
    with pytest.raises(ValueError,match='ORIGINAL_CHANGED'):review_field_original(raw+b' ',**kw)
    kw['context']['reader_evd_ref']['revision']=True
    with pytest.raises(ValueError,match='READER_REFERENCE'):review_field_original(raw,**kw)


def test_normal_response_uses_existing_main_consumer_and_dump_absence_is_not_assumed():
    raw,kw=example('0.5.23','REQ-13');kw['branch']='normal'
    with pytest.raises(ValueError,match='EXISTING_NORMAL_RESPONSE'):review_field_original(raw,**kw)
    raw,kw=example('0.5.23','OBS-03');kw['branch']='exception_dump'
    with pytest.raises(ValueError,match='BRANCH_SOURCE_NOT_SELECTED'):review_field_original(raw,**kw)
