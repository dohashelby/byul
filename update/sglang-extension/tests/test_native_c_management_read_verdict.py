"""Synthetic EXAMPLE rule semantics and real original typed EVD/RES/RPT only."""
from copy import deepcopy
from pathlib import Path
import pytest
from guard.models import Evidence,DataOrigin,canonical_json,sha256_hex
from guard.core.select import select
from guard.core.judge import judge_plan
from guard.core.report import build_report
from guard.store import Store
from tests.builders import policy,T0
from test_native_c_role_execution import example
from test_native_c_role_authorization import private_pack
from guard_sglang.native_c.role_authorization import FIELDS as AUTH_FIELDS,selected as auth_selected
from guard_sglang.native_c.management_read_controls import prepare_controls
from guard_sglang.native_c.management_read_verdict import FIELDS,selected,strip_read_extension,project_read_observations,validate_policy


def joined(state):
    planned=prepare_controls(['/api/collectors']);rows=[]
    for p in planned:
        general=p['role_label']=='general';qualified=state!='missing' and not (state=='violation_missing_admin' and not general)
        normal=qualified and (not general or state in ('violation','violation_missing_admin')) and state!='overblocked'
        denied=qualified and not normal
        rows.append({'logical_id_sha256':sha256_hex(p['id'].encode()),'path':p['path'],
            'actual_subject_gate_handler_join_verified':qualified,'normal_read_callback_return_verified':normal,
            'denied_callback_not_executed_in_invocation':denied})
    return {'schema':'guard-sglang-gateway-read-effects-join/1','selected_logical_ids':[sha256_hex(p['id'].encode()) for p in planned],'rows':rows}


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_composed_private_definition_preserves_all_original_rules_and_requires_exact_scope(version,tmp_path):
    env,pol,base,*_=example(tmp_path,version)
    pack=private_pack(base,env,read_paths=['/api/collectors']);check=pack.checks['REQ-03']
    assert selected(check) and auth_selected(check)
    parent=strip_read_extension(check)
    assert parent==private_pack(base,env).checks['REQ-03']
    assert check.route_scope==parent.route_scope and check.challenge_steps==parent.challenge_steps
    assert check.functional_probes==parent.functional_probes and check.policy_params==parent.policy_params
    changed=check.model_copy(deep=True);changed.judge.params['fail_when_any'].pop(0)
    with pytest.raises(ValueError,match='PARENT_DEFINITION_CHANGED'):selected(changed)
    with pytest.raises(ValueError,match='EXCLUDED_BY_POLICY'):validate_policy({'general_allowed_kinds':['diagnostic']})


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('state',['normal','missing','violation','violation_missing_admin','overblocked'])
def test_original_judge_consumes_observed_read_effects_and_keeps_violation_distinct_from_missing(version,state,tmp_path):
    env,old,base,*_=example(tmp_path,version);pack=private_pack(base,env,read_paths=['/api/collectors']);check=pack.checks['REQ-03']
    pol=policy(pack.ref(),scope={'include':['REQ-03']},values={'REQ-03':old.values['REQ-03']});plan=select(pack,[env],pol)
    values=project_read_observations(joined(state),['/api/collectors'],pol.values['REQ-03'])
    observations={
        'routes_registered':{'value':['GET /EXAMPLE-original-route'],'collected':True},
        'routes_tested':{'value':['GET /EXAMPLE-original-route'],'collected':True},
        'nonadmin_outcomes':{'value':{'GET /EXAMPLE-original-route':403},'collected':True},
        'functional_probes_planned':{'value':['EXAMPLE-original-normal'],'collected':True},
        'functional_probe_results':{'value':{'EXAMPLE-original-normal':'pass'},'collected':True},
        **{key:{'value':True,'collected':True} for key in AUTH_FIELDS},**values}
    store=Store(tmp_path/'store')
    for o in (env,pol,plan):store.put(o)
    evd=Evidence(id='EVD-EXAMPLE-read-verdict-contract',created_at=T0,data_origin=DataOrigin.EXAMPLE,plan=plan.ref(),check_id='REQ-03',
        side='single',environment=env.ref(),execution={'status':'COMPLETED','attempt_id':'EXAMPLE-read-contract'},
        normal_control={'attempted':True,'succeeded':True},challenges=[{'step':s,'attempted':True} for s in check.challenge_steps],
        observations=observations,artifacts=[]).seal();store.put(evd)
    result,=judge_plan(store,pack,plan,as_of=T0,attempt_id='EXAMPLE-read-contract')
    rpt=build_report(store,pack,plan,as_of=T0,attempt_id='EXAMPLE-read-contract');store.put(rpt)
    row=next(r for r in rpt.by_check if r.check_id=='REQ-03')
    assert result.evidence==evd.ref() and row.single.result==result.ref()
    assert result.verdicts.security.value==('PASS' if state=='normal' else 'FAIL')
    tags={t.value for t in result.security_failure_tags}
    if state=='missing':assert 'INSUFFICIENT_EVIDENCE' in tags and 'CONFIRMED_VIOLATION' not in tags
    if state in ('violation','violation_missing_admin'):assert 'CONFIRMED_VIOLATION' in tags
    if state=='overblocked':assert result.verdicts.functional.value=='FAIL' and 'CONFIRMED_VIOLATION' not in tags
    assert evd.data_origin is result.data_origin is rpt.data_origin is DataOrigin.EXAMPLE
    assert not pack.reviewed and pack.manifest.engines==['sglang']
