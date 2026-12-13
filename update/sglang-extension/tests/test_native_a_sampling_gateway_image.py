"""Exact preserved raw/LF candidates only; no live source authority or engine."""
from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace,FunctionType,CodeType
import os
import pytest
from guard.models import Ref,canonical_json,sha256_hex
import guard_sglang.native_a.sglang_reuse_a_sampling_trials as installed
from guard_sglang.native_a.sglang_reuse_a_gateway_image_sources import IMAGE_REFERENCE,IMAGE_CATALOG_SHA256
from guard_sglang.native_a.sglang_reuse_a_sampling_trials import (
    sampling_route_probe,SglangReuseASamplingPlan,SglangReuseASamplingTrialCollector,factory)
from test_native_a_sampling_trials import setup,source_files,definition
from test_native_a_sampling_exposure_inputs import phase


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_default_LF_probe_changes_only_the_v3_sampling_contract(version,tmp_path):
    plan,expected,raw,_,_=setup(tmp_path,version)
    path=Path(os.environ['BYUL_A_SAMPLING_IMAGE_PREIMAGE']);original=path.read_bytes()
    assert sha256_hex(original)=='cf55a100547bfcdab1be989ae1fa0a6fd707ca6e6bf965134f5a8d5d799ee69f'
    code=next(c for c in compile(original,str(path),'exec',dont_inherit=True,optimize=0).co_consts
        if type(c) is CodeType and c.co_name=='sampling_route_probe')
    before=FunctionType(code,dict(vars(installed)))
    old=before(plan.scope,plan.values,policy_original=raw,installed_gateway_files=source_files())
    # V3 adds built-in sampling fields to completions. All other probe
    # attributes still have to match the original pre-image exactly.
    assert 'selected_gateway_image' not in old and not old['exposed_extra_fields']
    assert not any(row['gateway_exposed'] for row in old['options'].values())
    v3 = deepcopy(old)
    v3['exposed_extra_fields'] = ['seed', 'stop', 'temperature', 'top_p']
    for field, violation in [('temperature','min'),('top_p','min_exclusive')]:
        v3['options'][field].update(gateway_exposed=True, policy_mode='validate',
            invalid_vector_gateway_rejection=dict(status=400,reason_code='INVALID_EXTRA_FIELD',
                message=f'extra field {field} violates {violation}'))
    del v3['probe_sha256']
    v3['probe_sha256'] = sha256_hex(canonical_json(v3))
    assert v3 == plan.probe and v3['probe_sha256'] != old['probe_sha256']
    # Fixture scope/source receipt and catalog fingerprint are distinct inputs;
    # preflight must not fill the former with an expected catalog value.
    assert plan.scope['gateway_source_sha256']=='b'*64
    assert old['gateway_catalog_sha256']=='4d39609f6cc758c33052cd7df15c25a8384f688d6c8ed49cd13313743b40bfe0'
    assert not old['producer_authenticated'] and not old['installed_target_qualified']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_raw_image_is_explicit_separate_catalog_and_changes_binding_without_changing_inputs(version,tmp_path):
    plan,expected,raw,_,_=setup(tmp_path,version)
    raw_files=source_files(gateway_image=IMAGE_REFERENCE,version=version)
    selected=SglangReuseASamplingPlan(plan.scope,plan.values,model_alias='owned-model',policy_original=raw,
        installed_gateway_files=raw_files,gateway_image=IMAGE_REFERENCE,include_count_and_combination=True)
    old_count=SglangReuseASamplingPlan(plan.scope,plan.values,model_alias='owned-model',policy_original=raw,
        installed_gateway_files=source_files(),include_count_and_combination=True)
    assert selected.probe['gateway_catalog_sha256']==IMAGE_CATALOG_SHA256
    assert selected.probe['selected_gateway_image']==IMAGE_REFERENCE
    assert selected.count_combination_profile['gateway_catalog_sha256']==IMAGE_CATALOG_SHA256
    assert selected.cases==old_count.cases and selected.groups==old_count.groups
    assert selected.scope==plan.scope and selected.probe['probe_sha256']!=old_count.probe['probe_sha256']
    assert selected.binding('normal-before',expected)!=old_count.binding('normal-before',expected)
    assert selected.body('normal-before')==old_count.body('normal-before')
    assert not selected.probe['installed_target_qualified'] and not selected.probe['producer_authenticated']
    assert b'guard owned sampling control' not in canonical_json(selected.public())


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('damage',['unknown-image','tag-alias','boolean','raw-without-selection','LF-with-selection','changed-byte','missing-file','extra-file','wrong-version'])
def test_unknown_or_mismatched_raw_selection_is_rejected_without_normalization_or_fallback(version,damage,tmp_path):
    plan,_,raw,_,_=setup(tmp_path,version);scope=deepcopy(plan.scope)
    files=source_files(gateway_image=IMAGE_REFERENCE,version=version);image=IMAGE_REFERENCE
    if damage=='unknown-image':image=IMAGE_REFERENCE[:-1]+'0'
    elif damage=='tag-alias':image='docker.io/library/serving-gateway:latest'
    elif damage=='boolean':image=True
    elif damage=='raw-without-selection':image=None
    elif damage=='LF-with-selection':files=source_files()
    elif damage=='changed-byte':files[next(iter(files))]+=b'\n'
    elif damage=='missing-file':files.pop(next(iter(files)))
    elif damage=='extra-file':files['serving_runtime/gateway/unreviewed.py']=b''
    elif damage=='wrong-version':scope['version']='0.5.24'
    with pytest.raises(ValueError):sampling_route_probe(scope,plan.values,policy_original=raw,
        installed_gateway_files=files,gateway_image=image)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('exposure',[False,True])
def test_live_factory_forwards_exact_image_through_core_and_actual_seed_stop_preparer(version,exposure,tmp_path):
    base,_,_,raw,expected,validator=phase(tmp_path,version);sent=[]
    files=source_files(gateway_image=IMAGE_REFERENCE,version=version)
    collector=SglangReuseASamplingTrialCollector(expected=expected,send_case=lambda r:sent.append(r))
    config=dict(scope=base.scope,policy_values_sha256=base.policy_sha,model_alias='owned-model',
        policy_original=raw,installed_gateway_files=files,expected=expected,collector=collector,local_example=True,
        gateway_image=IMAGE_REFERENCE,exposed_field_phase=exposure,policy_validator=validator)
    executor=factory('sampling_validation',{'sglang_owned_sampling_live_trials':config})
    env=SimpleNamespace(engine=SimpleNamespace(name='sglang',version=version),
        ref=lambda:Ref.model_validate(base.scope['environment_ref']))
    result=executor.prepare(definition(),env,base.values)
    assert result.probe['gateway_catalog_sha256']==IMAGE_CATALOG_SHA256 and sent==[]
    assert result.scope==base.scope and result.policy_sha==base.policy_sha
    if exposure:
        assert result.exposed_field_profile['native_case_count']==14
        for name,case in result.cases.items():
            decision=validator(result.body(name))
            assert (decision.result=='INVALID')==('expected_gateway_rejection' in case)
        assert not result.exposed_field_profile['source_qualified']
    assert not result.probe['whole_scope_complete']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_saved_JSON_cannot_select_live_image_or_gain_typed_capture(version,tmp_path):
    plan,expected,raw,_,_=setup(tmp_path,version)
    saved=dict(scope=plan.scope,policy_values_sha256=plan.policy_sha,model_alias='owned-model',expected=expected,
        policy_original={},gateway_originals={},case_originals={},gateway_image=IMAGE_REFERENCE)
    with pytest.raises(ValueError,match='SAVED_CONFIGURATION_INVALID'):
        factory('sampling_validation',{'sglang_owned_sampling_trials':saved})
