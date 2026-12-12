"""Existing bounded template specimens and exact raw source mirror only."""
from pathlib import Path
from types import SimpleNamespace,CodeType,FunctionType
import os,json
import pytest
from guard.models import Ref,sha256_hex
import guard_sglang.native_a.sglang_reuse_a_template_trials as installed
from guard_sglang.native_a.sglang_reuse_a_gateway_image_sources import IMAGE_REFERENCE,IMAGE_CATALOG_SHA256
from guard_sglang.native_a.sglang_reuse_a_template_trials import SglangReuseATemplateTrialCollector,factory,ROLES
from test_native_a_template_trials import setup,definition
from test_native_a_sampling_trials import source_files


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_default_LF_template_probe_keeps_exact_Main_output_and_hash(version,tmp_path):
    plan,values,raw,*_=setup(tmp_path,version)
    path=Path(os.environ['BYUL_A_TEMPLATE_IMAGE_PREIMAGE']);before_raw=path.read_bytes()
    assert sha256_hex(before_raw)=='37198008f1e20d04abf1db3bb7cd4e0a61c38e72fea731d6adcf864a814e39ac'
    code=next(c for c in compile(before_raw,str(path),'exec',dont_inherit=True,optimize=0).co_consts
        if type(c) is CodeType and c.co_name=='template_route_probe')
    before=FunctionType(code,dict(vars(installed)))
    assert before(plan.scope,values,policy_original=raw,installed_gateway_files=source_files())==plan.probe


def live_config(args,version,*,deferred=False):
    plan,values,raw,expected,prepared,receipt,inputs,send,sent,ctx=args
    collector=SglangReuseATemplateTrialCollector(expected=expected,send_case=send)
    config=dict(scope=plan.scope,policy_values_sha256=plan.policy_sha,model_alias='owned-model',expected=expected,
        policy_original=raw,installed_gateway_files=source_files(gateway_image=IMAGE_REFERENCE,version=version),
        collector=collector,prepared=prepared,receipt=receipt,inputs=None if deferred else inputs,
        input_preparer=(lambda scope,vals,model:inputs) if deferred else None,
        verify_candidate=None,local_example=True,gateway_image=IMAGE_REFERENCE)
    env=SimpleNamespace(engine=SimpleNamespace(name='sglang',version=version),data_origin='EXAMPLE',
        ref=lambda:Ref.model_validate(plan.scope['environment_ref']))
    return config,env


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('deferred',[False,True])
def test_live_factory_preflight_and_actual_plan_forward_same_image_for_both_input_modes(version,deferred,tmp_path):
    args=setup(tmp_path,version,gateway_image=IMAGE_REFERENCE);plan,values,*_=args
    config,env=live_config(args,version,deferred=deferred)
    executor=factory('template_validation',{'sglang_owned_template_trials':config})
    preview=executor.prepare(definition(),env,values)
    assert preview['probe']==plan.probe and preview['probe']['gateway_catalog_sha256']==IMAGE_CATALOG_SHA256
    assert args[-2]==[]
    draft=executor.run(definition(),env,values,None,tmp_path/'draft')
    review=json.loads(draft.artifacts[0].path.read_bytes())
    assert review['plan']['probe']==preview['probe'] and args[-2]==list(ROLES)
    assert draft.status=='ABORTED' and draft.abort_reason=='TEMPLATE_NATIVE_COLLECTION_UNOBSERVED'
    assert review['collection_error']=='TEMPLATE_NATIVE_COLLECTION_UNOBSERVED'
    assert not draft.observations['rendered_prompt_tokens_exact_match'].collected
    assert not preview['probe']['installed_target_qualified'] and not preview['probe']['producer_authenticated']
    assert not review['plan']['whole_scope_complete']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('damage',['unknown-image','alias','missing-selection','LF-bytes','missing-source','changed-byte'])
def test_bad_image_or_source_rejects_before_deferred_input_callback_or_dispatch(version,damage,tmp_path):
    args=setup(tmp_path,version,gateway_image=IMAGE_REFERENCE);config,env=live_config(args,version,deferred=True)
    prepared=[];config['input_preparer']=lambda *a:prepared.append(True)
    if damage=='unknown-image':config['gateway_image']=IMAGE_REFERENCE[:-1]+'0'
    elif damage=='alias':config['gateway_image']='serving-gateway:latest'
    elif damage=='missing-selection':config.pop('gateway_image')
    elif damage=='LF-bytes':config['installed_gateway_files']=source_files()
    elif damage=='missing-source':config['installed_gateway_files'].pop(next(iter(config['installed_gateway_files'])))
    else:config['installed_gateway_files'][next(iter(config['installed_gateway_files']))]+=b'\n'
    executor=factory('template_validation',{'sglang_owned_template_trials':config})
    with pytest.raises(ValueError):executor.run(definition(),env,args[1],None,tmp_path/'draft')
    assert prepared==[] and args[-2]==[]
