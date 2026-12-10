"""Original UPDATE policy helper + own fixtures, never real principal proof."""
from pathlib import Path
from copy import deepcopy
import sys,pytest,yaml
from guard.models import canonical_json,sha256_hex,CheckDef
from guard_sglang.native_a.sglang_reuse_a_factory import evidence_contract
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
