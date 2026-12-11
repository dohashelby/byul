"""Selected sealed input preparation; no process or credential claim."""
from copy import deepcopy
from pathlib import Path
import json,uuid
import pytest
from guard.models import Plan,canonical_json,sha256_hex
from test_native_c_native_role_contract import configured_live_executor
from guard_sglang.native_c.native_role_inputs import prepare_selected_launch


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_sealed_existing_normal_input_binds_exact_plan_values_target_and_attempt_before_start(version,tmp_path):
    env,pol,check,world,keys,cfg=configured_live_executor(tmp_path,version)
    plan=Plan.model_validate_json(Path(cfg['selected_plan']).read_bytes())
    target=json.loads(Path(cfg['upstream_role']['upstream']['target']).read_bytes())
    assets,prepared,receipt=prepare_selected_launch(plan=plan,check=check,env=env,policy=pol,target=target,
        attempt_id='ATTEMPT-EXAMPLE-native-input',native_session=uuid.uuid4().hex,handler_session=uuid.uuid4().hex)
    assert not world.calls and receipt['target_sha256']==sha256_hex(canonical_json(target))
    assert receipt['policy_values_sha256']==sha256_hex(canonical_json(pol.values['REQ-03']))
    assert receipt['logical_id_sha256']==cfg['normal_handler']['logical_id_sha256']
    assert prepared['request']['plan_sha256']==plan.content_sha256 and prepared['request']['window_seconds']==600
    assert receipt['expected_subject_label'] in {'general','admin'}
    assert all(receipt[k] is False for k in ('actor_authority_verified','dispatch_performed','producer_authenticated','whole_check_verified'))
    assert set(assets)=={*prepared['request']['assets'],'native-role-launch-request.json','native-role-launch-bootstrap.py'}
    metadata=canonical_json(receipt)+canonical_json(prepared)
    assert all(value.encode() not in metadata for value in keys.values())


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_changed_inputs_do_not_create_a_new_scope_or_dispatch(version,tmp_path):
    env,pol,check,world,keys,cfg=configured_live_executor(tmp_path,version)
    plan=Plan.model_validate_json(Path(cfg['selected_plan']).read_bytes())
    target=json.loads(Path(cfg['upstream_role']['upstream']['target']).read_bytes())
    args=dict(plan=plan,check=check,env=env,policy=pol,target=target,attempt_id='ATTEMPT-EXAMPLE-native-input',
        native_session=uuid.uuid4().hex,handler_session=uuid.uuid4().hex)
    wrong=deepcopy(target);wrong['environment_ref']['sha256']='f'*64
    with pytest.raises(ValueError,match='TARGET_OR_VALUES_CHANGED'):prepare_selected_launch(**{**args,'target':wrong})
    wrong_plan=plan.model_copy(deep=True);wrong_plan.content_sha256='f'*64
    with pytest.raises(ValueError,match='SELECTED_PLAN_REQUIRED'):prepare_selected_launch(**{**args,'plan':wrong_plan})
    with pytest.raises(ValueError,match='SELECTED_PLAN_REQUIRED'):prepare_selected_launch(**{**args,'attempt_id':'unbound-label'})
    with pytest.raises(ValueError,match='EXAMPLE_SCOPE_REQUIRED'):prepare_selected_launch(**{**args,'window_seconds':601})
    assert not world.calls
