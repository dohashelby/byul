"""Original Runtime validator over own bounded SUP08 inputs, no transport."""
from copy import deepcopy
from dataclasses import replace
import json
from pathlib import Path
from types import SimpleNamespace
import pytest
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_a.sglang_reuse_a_code_runtime import prepare_code_runtime_probe,review_code_runtime_probe
from guard_sglang.native_a.sglang_reuse_a_field_review import GATEWAY_CATALOG_SHA256,case_binding
from guard_sglang.native_a.sglang_reuse_a_factory import executor_factory
from test_native_a_code_live import setup
from test_native_a_sampling_trials import source_files
from test_native_a_field_inputs import check,values


def specimen(tmp_path,version='0.5.23',*,gateway_image=None,scope_updates=None):
    from serving_runtime.policy.policy import load_policy
    from serving_runtime.gateway.validator import validate_request
    from guard_sglang.native_a.sglang_reuse_a_gateway_image_sources import IMAGE_CATALOG_SHA256
    catalog=IMAGE_CATALOG_SHA256 if gateway_image is not None else GATEWAY_CATALOG_SHA256
    plan,config,env,events,originals,caps=setup(tmp_path,version,
        scope_updates={**(scope_updates or {}),'gateway_source_sha256':catalog})
    root=Path(__file__).resolve().parents[3]
    document=json.loads((root/'runtime/examples/mvp/policy-v1.2-default-sampling.json').read_bytes())
    document.update(allowed_models=['owned-model'],target_id='EXAMPLE-target')
    raw=canonical_json(document);path=tmp_path/'EXAMPLE-sup08-policy.json';path.write_bytes(raw)
    state=load_policy(path);assert state.ok and state.sha256==sha256_hex(raw)
    expected=config['expected'];expected['runtime_policy_sha256']=state.sha256
    config['collector'].expected=dict(expected)
    for name in originals:
        rows=[json.loads(line) for line in originals[name].splitlines()]
        for row in rows:row['policy']['sha256']=state.sha256
        originals[name]=b'\n'.join(canonical_json(row) for row in rows)
        caps[name]=replace(caps[name],case_binding_sha256=case_binding(plan,name,expected),
            journal_sha256=sha256_hex(originals[name]),gateway_source_sha256=catalog)
    called=[]
    def validator(body):
        called.append(sha256_hex(canonical_json(body)))
        return validate_request(canonical_json(body),'application/json',state,request_kind='chat')
    def prepare(actual):
        return prepare_code_runtime_probe(actual,policy_original=raw,
            installed_gateway_files=source_files(gateway_image=gateway_image,version=version),
            policy_validator=validator,expected=expected,gateway_image=gateway_image)
    return plan,config,env,events,raw,validator,prepare,called


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_original_default_validator_normal_and_exact_code_refusals_prepare_before_dispatch(version,tmp_path):
    plan,config,env,events,raw,validator,prepare,called=specimen(tmp_path,version)
    probe=prepare(plan);review=review_code_runtime_probe(plan,probe,expected=config['expected'])
    assert len(called)==6 and events==[]
    assert review['runtime_policy_sha256']==sha256_hex(raw)
    assert len([r for r in review['cases'].values() if r['result']=='ALLOWED'])==4
    for name,(_,phase) in plan.cases.items():
        result=review['cases'][name]
        assert result['body_sha256']==sha256_hex(canonical_json(plan.build_body(name)))
        if phase=='challenge':assert result['reason_code']=='CODE_SELECTION_FIELD' and result['status']==400
    public=canonical_json(review)
    assert b'hello' not in public and b'owned-model' not in public
    assert review['installed_target_qualified'] is review['allowed_profile_tested'] is review['whole_scope_complete'] is False
    assert review['other_native_route_applicability_resolved'] is False


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_preflight_is_consumed_by_same_live_factory_before_source_path_and_all_original_cases(version,tmp_path):
    plan,config,env,events,raw,validator,prepare,called=specimen(tmp_path,version)
    config['runtime_probe']=prepare
    executor=executor_factory('input_validation','sglang-owned-strict-code-selection',version)(
        {'sglang_owned_strict_code_live':config})
    assert events==[] and called==[]
    draft=executor.run(check('SUP-08'),env,values('SUP-08'),None,tmp_path/'draft')
    review=json.loads(draft.artifacts[0].path.read_bytes())
    assert len(called)==6 and events==['path']+['send:'+n for n in plan.cases]+['seal-once']
    assert review['runtime_input_preflight']['runtime_policy_sha256']==sha256_hex(raw)
    assert review['strict_scope_closed'] is False
    assert not draft.observations['code_selection_final_code_verified'].value


@pytest.mark.parametrize('damage',['policy-SHA','other-profile','source-bytes','missing-source','validator-unavailable','wrong-decision'])
def test_incompatible_policy_source_or_decision_fails_without_sender_or_new_source_authority(damage,tmp_path):
    plan,config,env,events,raw,validator,prepare,called=specimen(tmp_path)
    files=source_files()
    if damage=='policy-SHA':raw+=b' '
    elif damage=='other-profile':doc=json.loads(raw);doc['profile']='zeroday-lab';raw=canonical_json(doc)
    elif damage=='source-bytes':files[next(iter(files))]+=b'\n'
    elif damage=='missing-source':files={}
    elif damage=='validator-unavailable':validator=None
    else:validator=lambda body:SimpleNamespace(result='ALLOWED',source='gateway',http_status=200,
        reason_code='REQUEST_ALLOWED',rule_id=None,message='request is allowed')
    with pytest.raises(ValueError):prepare_code_runtime_probe(plan,policy_original=raw,
        installed_gateway_files=files,policy_validator=validator,expected=config['expected'])
    assert events==[]


@pytest.mark.parametrize('damage',['scope','policy','body','normal-message','challenge-result','json','exception'])
def test_modified_or_deserialized_preflight_cannot_reach_source_path_or_sender(damage,tmp_path):
    plan,config,env,events,raw,validator,prepare,called=specimen(tmp_path)
    probe=prepare(plan);cases=deepcopy(probe.cases)
    if damage=='scope':probe=replace(probe,scope_sha256='0'*64)
    elif damage=='policy':probe=replace(probe,runtime_policy_sha256='0'*64)
    elif damage=='body':cases['0-before']['body_sha256']='0'*64;probe=replace(probe,cases=cases)
    elif damage=='normal-message':cases['0-before']['message_sha256']='PRIVATE-DO-NOT-EXPORT';probe=replace(probe,cases=cases)
    elif damage=='challenge-result':cases['0-challenge']['result']='ALLOWED';probe=replace(probe,cases=cases)
    elif damage=='json':probe=probe.manifest()
    config['runtime_probe']=(lambda actual:probe)
    if damage=='exception':
        def unavailable(actual):raise ValueError('PRIVATE-DO-NOT-EXPORT')
        config['runtime_probe']=unavailable
    executor=executor_factory('input_validation','sglang-owned-strict-code-selection','0.5.23')(
        {'sglang_owned_strict_code_live':config})
    with pytest.raises(ValueError,match='SGLANG_CODE_RUNTIME_PROBE_UNQUALIFIED') as caught:
        executor.run(check('SUP-08'),env,values('SUP-08'),None,tmp_path/'draft')
    assert 'PRIVATE-DO-NOT-EXPORT' not in str(caught.value) and events==[]
