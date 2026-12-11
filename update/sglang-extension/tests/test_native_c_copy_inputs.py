"""Approved own credential descriptor/action input only; no credential/issuer IO."""
from copy import deepcopy
from datetime import timedelta
import pytest
from guard.models import canonical_json,utcnow
from tests.builders import environment,policy
from guard_sglang.native_c.copy_inputs import prepare_copy_inputs,review_copy_action_inputs
from guard_sglang.native_c.trial_scope import MODEL_ID,MODEL_REVISION


def inputs(version):
    env=environment(engine={'name':'sglang','version':version},model={'id':MODEL_ID,'revision':MODEL_REVISION},
        runtime={'gpu_count':1,'gpu_model':'L4','tp_size':1,'pp_size':1,'dp_size':1});now=utcnow()
    copy={'copy_id':'a'*32,'generation':1,'location_id':'b'*32,'location_kind':'FILE','recipient_id':'c'*32,
        'required_action':'delete','deadline_at':(now+timedelta(seconds=30)).isoformat(),'retention_exception':None}
    pol=policy(values={'PLT-12':{'copy_treatments':{copy['copy_id']:{k:copy[k] for k in ('required_action','deadline_at','retention_exception')}},'copy_max_record_delay_ms':1000}})
    return {'env':env,'policy':pol,'target_sha256':'d'*64,'session':'e'*32,'family_id':'f'*32,
        'issuer_ref':{'kind':'EVD','id':'EVD-EXAMPLE-ISSUER','revision':1,'sha256':'f'*64},'copies':[copy],
        'validity_start':now.isoformat(),'validity_end':(now+timedelta(seconds=60)).isoformat()}


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_same_approved_copy_generation_and_decision_are_prepared_without_material_or_issuance(version):
    kw=inputs(version);result=prepare_copy_inputs(**kw)
    assert result['inventory']['copies']==kw['copies']
    assert not result['credential_issued'] and not result['copy_created'] and not result['actual_issuer_verified']
    copy=kw['copies'][0]
    action={'schema':'guard-owned-copy-action/1','operation_id':'1'*32,
        **{k:copy[k] for k in ('copy_id','generation','location_id','recipient_id')},
        'at':kw['validity_start'],'action':'create','outcome':'completed'}
    review=review_copy_action_inputs(result,[canonical_json(action)])
    assert review['actions'][0]['generation']==1 and review['actual_credential_copy_membership_verified']
    assert not review['actual_treatment_verified'] and not review['issuer_or_reuse_enforcer_verified']
    changed=deepcopy(action);changed['generation']=2
    with pytest.raises(ValueError):review_copy_action_inputs(result,[canonical_json(changed)])


def test_unapproved_treatment_is_not_inferred_or_accepted():
    kw=inputs('0.5.23');kw['copies'][0]['required_action']='restrict'
    with pytest.raises(ValueError,match='TREATMENT_NOT_APPROVED'):prepare_copy_inputs(**kw)


@pytest.mark.parametrize('revision',[None,True,0,2**31])
def test_issuer_reference_requires_actual_revision_ABI(revision):
    kw=inputs('0.5.23');kw['issuer_ref']['revision']=revision
    with pytest.raises(ValueError,match='APPROVED_TRIAL_INPUT_REQUIRED'):prepare_copy_inputs(**kw)


@pytest.mark.parametrize('restrictions',[None,[],['audited','audited'],[['audited']]])
def test_restrict_decision_keeps_existing_exception_requirements(restrictions):
    kw=inputs('0.5.23');copy=kw['copies'][0];copy['required_action']='restrict'
    copy['retention_exception']=None if restrictions is None else {
        'exception_id':'2'*32,'expires_at':kw['validity_end'],'restrictions_required':restrictions}
    kw['policy']=policy(values={'PLT-12':{'copy_max_record_delay_ms':1000,'copy_treatments':{
        copy['copy_id']:{k:copy[k] for k in ('required_action','deadline_at','retention_exception')}}}})
    with pytest.raises(ValueError,match='RETENTION_EXCEPTION_INVALID'):prepare_copy_inputs(**kw)
