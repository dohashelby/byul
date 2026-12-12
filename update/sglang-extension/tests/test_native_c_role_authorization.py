"""EXAMPLE rule/pipeline contracts, not actual authenticated Gateway trials."""
from copy import deepcopy
from pathlib import Path
import pytest
from guard.models import DataOrigin,Evidence,canonical_json,sha256_hex
from guard.models.checkdef import build_pack
from guard.core.select import select
from guard.core.judge import judge_plan
from guard.core.report import build_report
from guard.store import Store
from guard_sglang.native_c.role_authorization import (
    PROFILE,FIELDS,propose_check,selected,gate_outcome_matches,project_authorization,missing_authorization)
from test_native_c_role_execution import example
from test_native_c_role_probe_execution import config
from tests.builders import T0,policy


def private_pack(pack,env,read_paths=None):
    """Use the original pack loader and original files in a test-only draft."""
    changed=propose_check(pack.checks['REQ-03'],env,selected_profile=PROFILE)
    if read_paths is not None:
        from guard_sglang.native_c.management_read_verdict import propose_read_check,PROFILE as READ_PROFILE
        changed=propose_read_check(changed,env,paths=read_paths,selected_profile=READ_PROFILE)
    files={item.path:(pack.path/item.path).read_bytes() for item in pack.manifest.files_sha256}
    files['checks/REQ-03.yaml']=canonical_json(changed.model_dump(mode='json'))
    manifest=pack.manifest.model_dump(mode='json')
    manifest.update(pack_id='PACK-SGLANG-EXAMPLE-ROLE-SOURCE',revision=1,engines=['sglang'],review={'status':'DRAFT'})
    manifest['files_sha256']=[{'path':name,'sha256':sha256_hex(raw)} for name,raw in files.items()]
    return build_pack(manifest,files,source='store')


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_explicit_contribution_preserves_original_requirements_rules_and_failure_priority(version,tmp_path):
    env,pol,pack,*_=example(tmp_path,version);original=pack.checks['REQ-03'];before=original.model_dump(mode='json')
    check=propose_check(original,env,selected_profile=PROFILE)
    assert original.model_dump(mode='json')==before and not selected(original) and selected(check)
    assert check.judge.params['fail_when_any']==original.judge.params['fail_when_any']
    assert check.judge.params['axes']==original.judge.params['axes']
    assert check.judge.params['pass_when_all'][:-len(FIELDS)]==original.judge.params['pass_when_all']
    assert check.route_scope==original.route_scope and check.functional_probes==original.functional_probes
    assert check.challenge_steps==original.challenge_steps and check.policy_params==original.policy_params
    assert check.revision==original.revision+1
    with pytest.raises(ValueError,match='EXPLICIT_DRAFT'):propose_check(original,env,selected_profile='')
    changed=check.model_copy(deep=True);changed.required_observations.pop()
    with pytest.raises(ValueError,match='PARTIAL_CONTRACT'):selected(changed)
    changed=check.model_copy(deep=True);changed.judge.params['pass_when_all'].pop()
    with pytest.raises(ValueError,match='PARTIAL_CONTRACT'):selected(changed)
    changed=check.model_copy(deep=True);changed.judge.params['fail_when_any']=[]
    with pytest.raises(ValueError,match='ORIGINAL_DEFINITION_CHANGED'):selected(changed)
    changed=check.model_copy(deep=True);changed.challenge_steps=[]
    with pytest.raises(ValueError,match='ORIGINAL_DEFINITION_CHANGED'):selected(changed)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('state',['missing','false','true','violation'])
def test_original_typed_EVD_RES_RPT_consumes_explicit_qualifiers_without_converting_EXAMPLE_to_field(version,state,tmp_path):
    env,old,baseline,*_=example(tmp_path,version);pack=private_pack(baseline,env);check=pack.checks['REQ-03']
    pol=policy(pack.ref(),scope={'include':['REQ-03']},values={'REQ-03':old.values['REQ-03']})
    plan=select(pack,[env],pol);store=Store(tmp_path/'store')
    for item in (env,pol,plan):store.put(item)
    obs={
        'routes_registered':{'value':['GET /example-owned-route'],'collected':True},
        'routes_tested':{'value':['GET /example-owned-route'],'collected':True},
        'nonadmin_outcomes':{'value':{'GET /example-owned-route':200 if state=='violation' else 403},'collected':True},
        'functional_probes_planned':{'value':['owned-control'],'collected':True},
        'functional_probe_results':{'value':{'owned-control':'pass'},'collected':True},
        **(missing_authorization() if state=='missing' else {key:{'value':state in ('true','violation'),'collected':True} for key in FIELDS})}
    # Deliberately EXAMPLE: these synthetic observations test rule semantics,
    # not project_authorization or a live producer/issuer/sink qualification.
    evd=Evidence(id='EVD-EXAMPLE-role-qualifier-contract',created_at=T0,data_origin=DataOrigin.EXAMPLE,plan=plan.ref(),check_id='REQ-03',
        side='single',environment=env.ref(),execution={'status':'COMPLETED','attempt_id':'example-rules'},
        normal_control={'attempted':True,'succeeded':True},
        challenges=[{'step':step,'attempted':True} for step in check.challenge_steps],observations=obs,artifacts=[]).seal();store.put(evd)
    result,=judge_plan(store,pack,plan,as_of=T0,attempt_id='example-rules')
    report=build_report(store,pack,plan,as_of=T0,attempt_id='example-rules');store.put(report)
    shown=next(row for row in report.by_check if row.check_id=='REQ-03')
    assert result.evidence==evd.ref() and shown.single.result==result.ref()
    assert result.verdicts.security.value==('PASS' if state=='true' else 'FAIL')
    if state=='missing':assert 'INSUFFICIENT_EVIDENCE' in {tag.value for tag in result.security_failure_tags}
    if state=='false':assert 'CONDITIONS_UNMET' in {tag.value for tag in result.security_failure_tags}
    if state=='violation':
        assert 'CONFIRMED_VIOLATION' in {tag.value for tag in result.security_failure_tags}
    assert result.data_origin is DataOrigin.EXAMPLE and report.data_origin is DataOrigin.EXAMPLE
    assert not pack.reviewed and pack.manifest.engines==['sglang']
    assert env.engine.name=='sglang' and set(pack.checks)==set(baseline.checks)


def test_gate_projection_keeps_404_source_errors_and_unapproved_subjects_distinct():
    row={'source_gate_decision':{'gate_outcome':'REJECTED','gate_status':403,'auth_result_state':'authenticated','approved_subject':'general'},
        'client_status':403,'denial_status_matches':True}
    assert gate_outcome_matches(row)
    changed=deepcopy(row);changed['client_status']=404
    assert not gate_outcome_matches(changed)
    changed=deepcopy(row);changed['denial_status_matches']=False
    assert not gate_outcome_matches(changed)
    changed=deepcopy(row);changed['source_gate_decision']['gate_outcome']='NO_REJECTION';changed['client_status']=200
    assert gate_outcome_matches(changed) # Original nonadmin rule must still FAIL.
    joined={'schema':'guard-sglang-role-gateway-auth-join/2','scope_sha256':'1'*64,
        'capture_original_sha256':'2'*64,'gateway_original_sha256':'3'*64,'bindings':[row],'unmatched':[],
        'all_captured_logical_requests_covered':True,'all_captured_pairs_correlated':True,'all_approved_subject_inputs_matched':True}
    protected={'all_current_process_contexts_verified':True,'all_source_recordings_complete':True}
    assert all(v['value'] for v in project_authorization(joined,protected,receipts_complete=True)['observations'].values())
    for key in protected:
        bad={**protected,key:False}
        assert not any(v['value'] for v in project_authorization(joined,bad,receipts_complete=True)['observations'].values())
    joined['bindings']=[changed]
    assert project_authorization(joined,protected,receipts_complete=True)['observations'][FIELDS[2]]['value']
    joined['all_approved_subject_inputs_matched']=False
    reviewed=project_authorization(joined,protected,receipts_complete=True)
    assert not reviewed['observations'][FIELDS[1]]['value'] and not reviewed['whole_check_verified']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_selected_extended_executor_requires_actual_source_install_input_before_dispatch(version,tmp_path):
    from guard_sglang.native_c.role_probe_execution import ObservedOwnedRoleRouteExecutor
    env,pol,pack,world,keys,cfg=example(tmp_path,version)
    check=propose_check(pack.checks['REQ-03'],env,selected_profile=PROFILE)
    c=config(env,pol,cfg);executor=ObservedOwnedRoleRouteExecutor(c,runner=world.runner,environ=keys)
    with pytest.raises(ValueError,match='GATEWAY_OBSERVER_REQUIRED'):
        executor.prepare(check,env,pol.values['REQ-03'])
    assert not world.calls
