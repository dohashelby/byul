"""Existing EXAMPLE config only; no new credential, issuer, file or request."""
from pathlib import Path
from copy import deepcopy
import json,pytest
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_c.auth_subject_inputs import prepare_subject_inputs
from guard_sglang.native_c.gateway_auth_launch import prepare_launch,REQUEST
from test_native_c_gateway_auth_launch import inputs
from test_native_c_gateway_auth_monitor import KEY,VIEW


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_existing_parser_projects_exact_approved_subjects_into_same_launch_inputs(version,tmp_path):
    kw,state,world,keys=inputs(tmp_path,version);raw=Path(state.path).read_bytes()
    args={'env':kw['env'],'target':kw['target'],'auth_original':raw,'auth_original_sha256':sha256_hex(raw),
        'principal_ids':{'general':'inference-subject','admin':'viewer-subject'},'approval_document_sha256':'a'*64}
    value=prepare_subject_inputs(**args)
    assert value['subjects']==kw['subjects'] and value['approved_auth_config_sha256']==state.sha256
    assets,_=prepare_launch(**{**kw,'subjects':value['subjects'],'approved_auth_config_sha256':value['approved_auth_config_sha256']})
    projection=canonical_json(value)
    assert all(token.encode() not in projection+assets[REQUEST] for token in (KEY,VIEW,*keys.values()))
    document=json.loads(raw)
    assert all(p['token_sha256'].encode() not in projection+assets[REQUEST] for p in document['principals'])
    assert b'inference-subject' not in projection and b'viewer-subject' not in projection
    assert not value['credentials_issued'] and not value['config_written'] and not value['actual_authorization_decision_verified']
    assert not value['approval_decision_verified'] and not world.calls
    assert Path(state.path).read_bytes()==raw


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_missing_disabled_or_different_model_input_is_not_approved_identity(version,tmp_path):
    kw,state,world,_=inputs(tmp_path,version);raw=Path(state.path).read_bytes()
    args={'env':kw['env'],'target':kw['target'],'auth_original':raw,'auth_original_sha256':sha256_hex(raw),
        'principal_ids':{'general':'inference-subject','admin':'viewer-subject'},'approval_document_sha256':'a'*64}
    with pytest.raises(ValueError,match='APPROVED_INPUT'):
        prepare_subject_inputs(**{**args,'auth_original_sha256':'0'*64})
    with pytest.raises(ValueError,match='APPROVED_INPUT'):
        prepare_subject_inputs(**{**args,'principal_ids':{'general':{},'admin':'viewer-subject'}})
    for key,content in [('disabled',True),('allowed_models',['EXAMPLE-other-owned-model'])]:
        value=json.loads(raw);value['principals'][0][key]=content;changed=canonical_json(value)
        with pytest.raises(ValueError,match='ACTIVE_DISTINCT|MODEL_NOT_ALLOWED'):
            prepare_subject_inputs(**{**args,'auth_original':changed,'auth_original_sha256':sha256_hex(changed)})
    value=json.loads(raw);value['route_roles'].pop('GET /api/*');changed=canonical_json(value)
    with pytest.raises(ValueError,match='PROTECTION_NOT_CONFIGURED'):
        prepare_subject_inputs(**{**args,'auth_original':changed,'auth_original_sha256':sha256_hex(changed)})
    assert not world.calls
