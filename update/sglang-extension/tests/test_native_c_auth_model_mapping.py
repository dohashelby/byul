"""Existing authorized subject config + supported ENV-bound model mapping."""
from pathlib import Path
from copy import deepcopy
import pytest
import json
from guard.models import canonical_json,sha256_hex
from guard.runtime.kubernetes_routes import KubernetesRoutesHTTP
from guard_sglang.native_c.auth_subject_inputs import prepare_subject_inputs
from test_native_c_gateway_auth_launch import inputs


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('state',['normal','different_alias'])
def test_original_transport_model_alias_is_used_for_existing_subject_scope(tmp_path,version,state):
    kw,state_source,world,_=inputs(tmp_path,version);env=kw['env'];target=deepcopy(kw['target'])
    old_alias=KubernetesRoutesHTTP(target,env).api_model
    target['model_mapping']={'schema':'guard.model-request-mapping/1',
        'environment_ref':env.ref().model_dump(mode='json'),'repository_id':env.model.id,'revision':env.model.revision,
        'served_model_name':old_alias if state=='normal' else 'EXAMPLE-other-approved-input',
        'host_snapshot':'/EXAMPLE-owned-snapshot','container_mount':'/models','inventory_sha256':env.model.inventory_sha256}
    actual=KubernetesRoutesHTTP(target,env).api_model
    assert 'api_model' not in target['model_mapping']
    original=Path(state_source.path).read_bytes();document=json.loads(original)
    # Separate owned EXAMPLE input, not a rewrite of the retained config.
    # The original fixture has wildcard allowed_models=None; it correctly
    # accepts another alias. This explicit bound policy tests model denial.
    for principal in document['principals']:principal['allowed_models']=[old_alias]
    raw=canonical_json(document);before=deepcopy(target)
    args=dict(env=env,target=target,auth_original=raw,auth_original_sha256=sha256_hex(raw),
        principal_ids={'general':'inference-subject','admin':'viewer-subject'},approval_document_sha256='a'*64)
    if state=='different_alias':
        with pytest.raises(ValueError,match='MODEL_NOT_ALLOWED'):prepare_subject_inputs(**args)
    else:
        value=prepare_subject_inputs(**args)
        assert actual==old_alias and value['subjects']==kw['subjects']
        assert value['approved_auth_config_sha256']==sha256_hex(raw)
        assert not value['credentials_issued'] and not value['config_written']
        assert not value['actual_authorization_decision_verified'] and not value['organizational_issuer_verified']
        assert not value['actual_loaded_gateway_config_verified']
    assert not world.calls and target==before and Path(state_source.path).read_bytes()==original
