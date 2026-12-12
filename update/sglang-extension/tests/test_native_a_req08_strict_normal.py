"""Installed raw-image validator + OWN strict examples; no HTTP or engine."""
from copy import deepcopy
from pathlib import Path
import json
import pytest
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_a.sglang_reuse_a_field_inputs import prepare_field_inputs
from guard_sglang.native_a.sglang_reuse_a_input_consumer import validate_policy
from guard_sglang.native_a.sglang_reuse_a_field_review import gateway_source_candidates,gateway_source_preflight,case_binding
from guard_sglang.native_a.sglang_reuse_a_gateway_image_sources import IMAGE_REFERENCE
from test_native_a_field_inputs import check,values,token_fixture
from test_native_a_exact_asgi import fixture

VERSIONS=['0.5.22','0.5.23']

def plan(version):
    definition=check('REQ-08');scope=fixture(version)[0].scope
    return definition,prepare_field_inputs(definition,values('REQ-08'),scope,model_alias='owned-model',token_fixture=token_fixture(scope))

def validator(tmp_path,version):
    import serving_runtime
    from serving_runtime.gateway.validator import validate_request
    from serving_runtime.policy.policy import load_policy
    root=Path(serving_runtime.__file__).parent.parent
    raw={row['path']:(root/row['path']).read_bytes() for row in gateway_source_candidates(gateway_image=IMAGE_REFERENCE,version=version)['sources']}
    assert gateway_source_preflight(raw,gateway_image=IMAGE_REFERENCE,version=version)['supplied_source_bytes_matched']
    # Separate OWN example with no exposed sampling extras; not an active
    # policy rewrite or an installed target/actor/permission assertion.
    path=Path(__file__).resolve().parents[3]/'runtime/examples/mvp/policy-v1.2-default-sampling.json'
    doc=json.loads(path.read_bytes());doc.update(allowed_models=['owned-model'],extra_fields={})
    selected=tmp_path/'own-strict-policy.json';selected.write_bytes(canonical_json(doc))
    state=load_policy(selected);assert state.ok and state.policy.profile=='default' and not state.policy.extra_fields
    return validate_request,state

@pytest.mark.parametrize('version',VERSIONS)
def test_fixed_image_strict_normals_no_longer_reject_temperature_and_each_challenge_keeps_its_field(tmp_path,version):
    definition,selected=plan(version);validate,state=validator(tmp_path,version)
    definition_before=canonical_json(definition.model_dump(mode='json'))
    assert definition.functional_probes[0].body['temperature']==0  # Shared CheckDef unchanged.
    for name,(index,phase) in selected.cases.items():
        body=selected.build_body(name);decision=validate(canonical_json(body),'application/json',state)
        assert 'temperature' not in body and body['max_tokens']==1
        if phase=='challenge':
            assert decision.result=='INVALID' and decision.http_status==400
            assert decision.reason_code=='UNSUPPORTED_FIELD'
            root=selected.fields[index].split('.')[0]
            assert decision.message=='unsupported field(s): '+root
            assert set(body)=={'model','messages','max_tokens',root}
        else:assert decision.result=='ALLOWED' and decision.http_status==200
    legacy=selected.build_body('0-before');legacy['temperature']=0
    prior=validate(canonical_json(legacy),'application/json',state)
    assert prior.reason_code=='UNSUPPORTED_FIELD' and prior.message=='unsupported field(s): temperature'
    assert canonical_json(definition.model_dump(mode='json'))==definition_before

@pytest.mark.parametrize('version',VERSIONS)
@pytest.mark.parametrize('damage',['temperature','message','max-tokens','extra'])
def test_original_control_source_contract_stays_exact_and_arbitrary_probe_changes_are_rejected(version,damage):
    definition,_=plan(version);body=deepcopy(definition.functional_probes[0].body)
    if damage=='temperature':body['temperature']=1
    elif damage=='message':body['messages'][0]['content']='other'
    elif damage=='max-tokens':body['max_tokens']=2
    else:body['seed']=1
    changed=definition.model_copy(update={'functional_probes':[definition.functional_probes[0].model_copy(update={'body':body})]})
    with pytest.raises(ValueError,match='CONTROL_UNSUPPORTED'):validate_policy(changed,values('REQ-08'))

@pytest.mark.parametrize('version',VERSIONS)
def test_request_binding_hashes_minimal_body_before_signing_and_no_shared_template_is_modified(version):
    definition,selected=plan(version)
    expected=dict(environment='S',run_id='OWN',observation_session_id='OWN',target_id='OWN',
        target_sha256='a'*64,runtime_policy_sha256='b'*64,principal_sha256='c'*64)
    name='0-before';actual=case_binding(selected,name,expected);body=selected.build_body(name)
    want=sha256_hex(canonical_json(dict(scope_sha256=selected.scope_sha,case_id=name,
        request_body_sha256=sha256_hex(canonical_json(body)),policy_values_sha256=selected.policy_sha,expected_context=expected)))
    assert actual==want and 'temperature' not in body
    body['temperature']=0
    old=sha256_hex(canonical_json(dict(scope_sha256=selected.scope_sha,case_id=name,
        request_body_sha256=sha256_hex(canonical_json(body)),policy_values_sha256=selected.policy_sha,expected_context=expected)))
    assert old!=actual and selected.build_body(name)==selected.build_body('0-after')
    assert definition.functional_probes[0].body['temperature']==0
