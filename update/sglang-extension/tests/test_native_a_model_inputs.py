"""Original UPDATE policy helper + own fixtures, never real principal proof."""
from pathlib import Path
from copy import deepcopy
import json,sys,pytest,yaml
from guard.models import canonical_json,sha256_hex,CheckDef,DataOrigin,Environment
from guard_sglang.native_a.sglang_reuse_a_factory import evidence_contract
from guard_sglang.native_a.sglang_reuse_a_model_grant_originals import (
    AUTH,RUNNER,SELECTOR,TOKENIZER,HTTP_SERVER,bind_grant_originals,
    receiving_path_pins,validate_grant_binding)
from guard_sglang.native_a.sglang_reuse_a_model_inputs import SglangReuseAModelInputPlan,ROLES
from guard_sglang.native_a.sglang_reuse_a_model_preparation import validate_session
from guard_sglang.native_a.sglang_reuse_a_model_selection_sensor import KEY_FILE
from test_native_a_exact_asgi import fixture

MODEL='Qwen/Qwen2.5-VL-3B-Instruct';REVISION='66285546d2b821cf421d4f5eb2576359d3770cd3'


def args(version):
    root=Path(__file__).resolve().parents[2]
    check=CheckDef.model_validate(yaml.safe_load((root/'packs/PACK-BASELINE/checks/REQ-05.yaml').read_bytes()))
    values=dict(allowed_principal_sha256='a'*64,denied_principal_sha256='b'*64,
        selected_model_grants=['a'*64+':'+sha256_hex(MODEL.encode())+':'+sha256_hex(REVISION.encode())],retired_model_revisions=[])
    scope=deepcopy(fixture(version)[0].scope)
    return [check,values,scope],dict(model_alias='test-model',expected_model_id=MODEL,expected_revision=REVISION,
        model_validity_start='2026-12-07T00:00:00Z',model_validity_end='2026-12-07T00:01:00Z')


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_original_four_policy_values_are_unchanged_and_only_finite_expected_inputs_are_prepared(version):
    p,k=args(version);before=canonical_json(p[1]);plan=SglangReuseAModelInputPlan(*p,**k);m=plan.manifest()
    assert canonical_json(p[1])==before and tuple(m['cases'])==ROLES
    assert m['policy_values_sha256']==sha256_hex(before) and len(m['cases'])==3
    assert not m['requests_sent'] and not m['retirement_inputs_prepared']
    assert not m['expected_values_are_actual_identity'] and not m['actual_principal_verified']
    assert not m['actual_final_model_verified'] and not m['actual_revision_verified'] and not m['whole_scope_complete']
    assert len({plan.request(role).case_binding_sha256 for role in ROLES})==3
    for role in ROLES:
        r=plan.request(role)
        assert set(r.body)=={'model','messages','max_tokens'} and r.body['max_tokens']==1
        assert r.expected_principal_sha256==p[1]['denied_principal_sha256' if role=='denied' else 'allowed_principal_sha256']
        assert r.body_sha256==sha256_hex(canonical_json(r.body))
        r.body.clear();assert plan.request(role).body
    private=[];sessions=[]
    for role in ('allowed-before',):
        assets,keys,prepared=plan.bootstrap(role);validate_session(prepared)
        assert prepared['exact_selection_scope']['attempt_id'].endswith('/'+role)
        assert prepared['exact_selection_scope']['max_selections']==1
        assert prepared['exact_selection_scope']['identity_session_sha256']==sha256_hex(keys[KEY_FILE])
        assert not prepared['bootstrap_integrated'] and not prepared['runtime_qualified']
        sessions.append(prepared['session']);private.extend(keys.values());keys.clear()
        assert plan.bootstrap(role)[1]
    assert len(set(sessions))==1 and all(key not in canonical_json(m) for key in private)
    assert m['process_singleton_install_preserved'] and not m['followup_normal_observer_bootstrap_prepared']
    assert plan.case_scope('allowed-before')['identity_session_sha256']==plan.case_scope('allowed-after')['identity_session_sha256']
    assert b'hello' not in canonical_json(m)
    with pytest.raises(ValueError,match='NORMAL_SESSION_REQUIRED'):plan.bootstrap('denied')
    with pytest.raises(ValueError,match='NORMAL_SESSION_REQUIRED'):plan.bootstrap('allowed-after')


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('damage',['missing-grants','wrong-model','wrong-revision','denied-granted','same-principal','retired-active','missing-principal','bad-time','other-route'])
def test_unprovided_or_conflicting_approval_and_context_are_not_filled_or_policy_changed(version,damage):
    p,k=args(version);policy=p[1];grant=policy['selected_model_grants'][0]
    if damage=='missing-grants':policy['selected_model_grants']=[]
    elif damage=='wrong-model':k['expected_model_id']='OWN-other-model'
    elif damage=='wrong-revision':k['expected_revision']='OWN-other-revision'
    elif damage=='denied-granted':policy['selected_model_grants'].append('b'*64+grant[64:])
    elif damage=='same-principal':policy['denied_principal_sha256']=policy['allowed_principal_sha256']
    elif damage=='retired-active':policy['retired_model_revisions']=[grant[65:]+':2026-12-06T00:00:00Z']
    elif damage=='missing-principal':policy.pop('denied_principal_sha256')
    elif damage=='bad-time':k['model_validity_end']='2026-12-07T00:20:00Z'
    else:p[2]['path']='/v1/completions'
    before=canonical_json(policy)
    with pytest.raises(ValueError):SglangReuseAModelInputPlan(*p,**k)
    assert canonical_json(policy)==before


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('damage',['grant','alias','scope','key','asset','request'])
def test_changed_selected_source_keys_body_or_approval_fail_closed_before_bootstrap_or_request(version,damage):
    p,k=args(version);plan=SglangReuseAModelInputPlan(*p,**k)
    if damage=='grant':plan.values['selected_model_grants'].clear()
    elif damage=='alias':plan.model='other-model'
    elif damage=='scope':plan.scope['target_sha256']='0'*64
    elif damage=='key':plan._sessions['allowed-before'][1][KEY_FILE]+=b' '
    elif damage=='asset':group=plan._sessions['allowed-before'][0];group[next(iter(group))]+=b'\n'
    else:plan._cases['allowed-before'].body.clear()
    with pytest.raises(ValueError,match='CONFIGURATION_CHANGED'):plan.request('allowed-before')
    with pytest.raises(ValueError,match='CONFIGURATION_CHANGED'):plan.bootstrap('allowed-before')


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_explicit_lazy_API_reuses_unchanged_helper_and_never_imports_engine_or_prepares_retirement(version):
    p,k=args(version);result=evidence_contract('sglang_owned_model_authorization_inputs',*p,**k)
    assert type(result) is SglangReuseAModelInputPlan and not result.manifest()['retirement_inputs_prepared']
    import guard.executors.kubernetes_model_authorization as old
    assert sha256_hex(Path(old.__file__).read_bytes())=='2b50c8e0382d53055edd85458230d3098e300ea0b5eba99b97e912aa2dcc5d45'
    assert not any(name in sys.modules for name in ('torch','sglang','vllm'))


def grant_specimen(version,*,origin=DataOrigin.DECLARED,gateway=True):
    env=Environment(id='ENV-OWN-GRANT',data_origin=origin,
        engine=dict(name='sglang',version=version,image_digest='b'*64),
        model=dict(id=MODEL,revision=REVISION,inventory_sha256='a'*64),
        facts={'gateway':{'value':gateway,'source':'owned-gateway-inventory','origin':'DECLARED'}}).seal()
    env_ref=env.ref().model_dump(mode='json')
    target={'environment_ref':env_ref,'model_mapping':dict(schema='guard.model-request-mapping/1',
        environment_ref=env_ref,repository_id=MODEL,revision=REVISION,served_model_name='owned-normal-model',
        host_snapshot='/owned/snapshot',container_mount='/owned/model',inventory_sha256='a'*64)}
    target_sha=sha256_hex(canonical_json(target))
    row=dict(environment_ref=env_ref,target_sha256=target_sha,gateway_policy_sha256='b'*64,
        principal_sha256='a'*64,served_model_name='owned-normal-model')
    values=dict(allowed_principal_sha256='a'*64,denied_principal_sha256='b'*64,
        selected_model_grants=['a'*64+':'+sha256_hex(MODEL.encode())+':'+sha256_hex(REVISION.encode())],
        retired_model_revisions=[])
    return env,canonical_json(env.to_dict()),canonical_json(target),row,values


def grant_review():
    return dict(schema='guard-sglang-gateway-auth-review/1',source_verified=True,recording_closed=True,
        bounded_accounting_consistent=True,unavailable=False,original_sha256='c'*64,
        decisions=[dict(principal_sha256='a'*64,auth_result_state='authenticated',gate_outcome='NO_REJECTION',
                approved_config_matches=True,approved_subject='general'),
            dict(principal_sha256='b'*64,auth_result_state='unauthenticated',gate_outcome='REJECTED',
                approved_config_matches=True,approved_subject=None)])


def actual_sources(version):
    root=Path(__file__).resolve().parents[2]
    return {HTTP_SERVER:(root/'sglang-extension/tests/fixtures/native_c_response'/version/'http_server.py.txt').read_bytes(),
        TOKENIZER:(root/f'sglang-extension/tests/test_native_c_tokenizer_{version.replace(".","_")}.py.txt').read_bytes()}


def grant_args(version,*,origin=DataOrigin.DECLARED,gateway=True):
    env,env_raw,target_raw,row,values=grant_specimen(version,origin=origin,gateway=gateway)
    return dict(version=version,policy_values=values,environment_original=env_raw,target_original=target_raw,
        inventory_row=row,source_originals=actual_sources(version),gateway_auth_review=grant_review(),
        expected_environment_sha256=env.ref().sha256,
        expected_target_sha256=sha256_hex(canonical_json(json.loads(target_raw))),
        model_validity_start='2026-12-07T00:00:00Z',model_validity_end='2026-12-07T00:01:00Z')


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_actual_target_alias_grant_and_supplied_receiving_paths_bind_without_final_weight_claim(version):
    binding=bind_grant_originals(**grant_args(version))
    assert binding['exact_target_verified'] and binding['fixed_model_revision_alias_mapping_verified']
    assert binding['approved_gateway_principal_verified'] and binding['denied_gateway_principal_refusal_verified']
    assert not binding['receiving_paths_verified']
    assert set(binding['missing_receiving_path_originals'])=={AUTH,SELECTOR,RUNNER}
    assert binding['receiving_paths'][HTTP_SERVER]['matched'] and binding['receiving_paths'][TOKENIZER]['matched']
    assert binding['receiving_paths'][TOKENIZER]['original_sha256']==receiving_path_pins(version)[TOKENIZER]['sha256']
    assert not binding['actual_weight_reader_verified'] and not binding['final_worker_model_identity_verified']
    assert not binding['producer_authenticated'] and not binding['whole_scope_complete']
    assert 'final_worker_model_revision_and_weight_reader_original_required' in binding['gaps']
    assert validate_grant_binding(binding)==binding


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_missing_gateway_review_example_origin_or_changed_expectation_never_promotes_the_grant(version):
    args=grant_args(version);args['gateway_auth_review']=None
    binding=bind_grant_originals(**args)
    assert not binding['approved_gateway_principal_verified'] and not binding['denied_gateway_principal_refusal_verified']
    assert 'approved_gateway_auth_review_original_required' in binding['gaps']
    args=grant_args(version,origin=DataOrigin.EXAMPLE,gateway=False)
    binding=bind_grant_originals(**args)
    assert not binding['environment_origin_qualified']
    assert not binding['fixed_model_revision_alias_mapping_verified']
    assert 'measured_or_declared_gateway_environment_original_required' in binding['gaps']
    args=grant_args(version);args['expected_target_sha256']='f'*64
    binding=bind_grant_originals(**args)
    assert not binding['exact_target_verified'] and not binding['fixed_model_revision_alias_mapping_verified']
    args=grant_args(version);args['policy_values']['selected_model_grants']=[
        'c'*64+':'+sha256_hex(MODEL.encode())+':'+sha256_hex(REVISION.encode())]
    binding=bind_grant_originals(**args)
    assert not binding['allowed_grant_present'] and not binding['fixed_model_revision_alias_mapping_verified']
    assert 'approved_grant_and_denied_principal_original_required' in binding['gaps']


@pytest.mark.parametrize('damage',['source-bytes','alias','review-principal'])
def test_wrong_receiving_path_bytes_alias_or_principal_are_not_repaired(damage):
    args=grant_args('0.5.23')
    if damage=='source-bytes':args['source_originals'][TOKENIZER]+=b'\n'
    elif damage=='alias':args['inventory_row']['served_model_name']='other-model'
    else:args['gateway_auth_review']['decisions'][0]['principal_sha256']='d'*64
    if damage=='source-bytes':
        with pytest.raises(ValueError,match='RECEIVING_PATH_BYTES_MISMATCH'):bind_grant_originals(**args)
    elif damage=='alias':
        with pytest.raises(ValueError,match='INVENTORY_ROW_MISMATCH'):bind_grant_originals(**args)
    else:
        binding=bind_grant_originals(**args)
        assert not binding['approved_gateway_principal_verified']
        assert 'approved_gateway_principal_original_unmatched' in binding['gaps']


def test_complete_original_receiving_path_set_is_verified_only_from_actual_bytes(monkeypatch):
    import guard_sglang.native_a.sglang_reuse_a_model_grant_originals as selected
    args=grant_args('0.5.23',origin=DataOrigin.EXAMPLE,gateway=False)
    synthetic={module:(module.encode()+b'\n') for module in (AUTH,SELECTOR,TOKENIZER,RUNNER,HTTP_SERVER)}
    monkeypatch.setattr(selected,'release',lambda version:{'sources':{
        module.replace('.','/')+'.py':{'sha256':sha256_hex(raw),'size':len(raw)} for module,raw in synthetic.items()}})
    args['source_originals']=synthetic
    binding=bind_grant_originals(**args)
    assert binding['receiving_paths_verified'] and not binding['missing_receiving_path_originals']
    assert all(row['matched'] for row in binding['receiving_paths'].values())
    args['source_originals']={**synthetic,SELECTOR:synthetic[SELECTOR]+b'changed'}
    with pytest.raises(ValueError,match='RECEIVING_PATH_BYTES_MISMATCH'):bind_grant_originals(**args)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_manifest_declares_receiving_path_pins_without_claiming_original_binding(version):
    p,k=args(version);manifest=SglangReuseAModelInputPlan(*p,**k).manifest()
    assert set(manifest['receiving_path_source_hashes'])=={AUTH,SELECTOR,TOKENIZER,RUNNER,HTTP_SERVER}
    assert manifest['receiving_path_source_hashes']==receiving_path_pins(version)
    assert manifest['grant_original_binding_prepared'] is False
    assert manifest['receiving_path_originals_verified'] is False
    assert 'receiving_path_source_originals_and_gateway_auth_review_original_required' in manifest['gaps']
