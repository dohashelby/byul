"""SUP08 preserved exact image/source + original validator, local EXAMPLE only."""
from pathlib import Path
from copy import deepcopy
from types import CodeType,FunctionType
import os
import pytest
from guard.models import sha256_hex,canonical_json
import guard_sglang.native_a.sglang_reuse_a_code_runtime as installed
from guard_sglang.native_a.sglang_reuse_a_code_runtime import prepare_code_runtime_probe,review_code_runtime_probe
from guard_sglang.native_a.sglang_reuse_a_field_inputs import prepare_field_inputs
from guard_sglang.native_a.sglang_reuse_a_gateway_image_sources import IMAGE_REFERENCE,IMAGE_CATALOG_SHA256
from test_native_a_code_runtime import specimen
from test_native_a_sampling_trials import source_files
from test_native_a_field_inputs import check,values


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_default_LF_policy_probe_remains_exact_before_contract(version,tmp_path):
    plan,config,_,events,raw,validator,prepare,called=specimen(tmp_path,version)
    path=Path(os.environ['BYUL_A_CODE_IMAGE_PREIMAGE']);before_raw=path.read_bytes()
    assert sha256_hex(before_raw)=='3f2183151dc3e98034f2a288f25e21e4200d1e66de839886cadb7d16515d272b'
    code=next(c for c in compile(before_raw,str(path),'exec',dont_inherit=True,optimize=0).co_consts
        if type(c) is CodeType and c.co_name=='prepare_code_runtime_probe')
    before=FunctionType(code,dict(vars(installed)))
    old=before(plan,policy_original=raw,installed_gateway_files=source_files(),
        policy_validator=validator,expected=config['expected'])
    now=prepare(plan)
    assert old==now and old.manifest()==now.manifest() and len(called)==12 and events==[]


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_explicit_raw_catalog_and_same_scope_prepare_exact_existing_strict_decisions(version,tmp_path):
    plan,config,_,events,raw,validator,prepare,called=specimen(tmp_path,version,gateway_image=IMAGE_REFERENCE)
    probe=prepare(plan);review=review_code_runtime_probe(plan,probe,expected=config['expected'])
    assert probe.gateway_catalog_sha256==plan.scope['gateway_source_sha256']==IMAGE_CATALOG_SHA256
    assert len(called)==6 and events==[] and len(review['cases'])==6
    assert sum(r['status']==200 for r in review['cases'].values())==4
    assert sum(r['status']==400 and r['reason_code']=='CODE_SELECTION_FIELD' for r in review['cases'].values())==2
    assert review['installed_target_qualified'] is review['whole_scope_complete'] is False
    assert review['allowed_profile_tested'] is review['other_native_route_applicability_resolved'] is False
    assert b'hello' not in canonical_json(review) and b'owned-model' not in canonical_json(review)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('damage',['unknown-image','alias','missing-selection','LF-bytes','changed-byte','missing-source','legacy-scope','other-policy'])
def test_raw_source_and_catalog_scope_are_not_silently_rewritten_or_accepted_before_validator(version,damage,tmp_path):
    plan,config,_,events,raw,validator,_,called=specimen(tmp_path,version,gateway_image=IMAGE_REFERENCE)
    files=source_files(gateway_image=IMAGE_REFERENCE,version=version);image=IMAGE_REFERENCE
    if damage=='unknown-image':image=IMAGE_REFERENCE[:-1]+'0'
    elif damage=='alias':image='serving-gateway:latest'
    elif damage=='missing-selection':image=None
    elif damage=='LF-bytes':files=source_files()
    elif damage=='changed-byte':files[next(iter(files))]+=b'\n'
    elif damage=='missing-source':files.pop(next(iter(files)))
    elif damage=='other-policy':raw+=b' '
    else:
        scope=deepcopy(plan.scope);scope['gateway_source_sha256']='86b4abcc00200e2a3971150b4e65e92bc5679de8c2697abd7a8fcb213422fda1'
        plan=prepare_field_inputs(check('SUP-08'),values('SUP-08'),scope,model_alias='owned-model')
    with pytest.raises(ValueError):prepare_code_runtime_probe(plan,policy_original=raw,
        installed_gateway_files=files,policy_validator=validator,expected=config['expected'],gateway_image=image)
    assert called==[] and events==[]


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_raw_image_policy_probe_reaches_original_Guard_report_and_keeps_missing_code_approval(version,tmp_path):
    from test_native_a_code_live import test_actual_live_selected_factory_original_Guard_EVD_RES_RPT_keeps_evidence_failure_not_violation as original_Guard_path
    def prepared(path,actual_version,*,scope_updates):
        plan,config,env,events,raw,validator,prepare,called=specimen(path,actual_version,
            gateway_image=IMAGE_REFERENCE,scope_updates=scope_updates)
        config['runtime_probe']=prepare
        return plan,config,env,events
    original_Guard_path(version,tmp_path,setup_provider=prepared)
