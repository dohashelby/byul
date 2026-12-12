"""Explicit DRAFT rule and sealed original graph, never field qualification."""
from copy import deepcopy
from pathlib import Path
import pytest
from guard.models import Evidence,DataOrigin,canonical_json,sha256_hex
from guard.models.checkdef import build_pack
from guard.core.select import select
from guard.core.judge import judge_plan
from guard.core.report import build_report
from guard.store import Store
from tests.builders import policy,T0
from test_native_c_role_execution import example
from test_native_c_role_authorization import private_pack
from guard_sglang.native_c.role_authorization import FIELDS as AUTH_FIELDS,selected as auth_selected
from guard_sglang.native_c.native_handler_verdict import PROFILE,FIELD,propose_check,selected,strip_extension,project_observation,normal_inputs

def native_pack(base,env,*,read=False,logical_id_sha256=None):
    parent=private_pack(base,env,read_paths=['/api/collectors'] if read else None)
    check=propose_check(parent.checks['REQ-03'],env,selected_profile=PROFILE,
        logical_id_sha256=logical_id_sha256 or normal_inputs(parent.checks['REQ-03'])[0]['logical_id_sha256'])
    files={item.path:(base.path/item.path).read_bytes() for item in base.manifest.files_sha256}
    files['checks/REQ-03.yaml']=canonical_json(check.model_dump(mode='json'))
    manifest=parent.manifest.model_dump(mode='json');manifest['files_sha256']=[{'path':name,'sha256':sha256_hex(raw)} for name,raw in files.items()]
    manifest.update(pack_id='PACK-SGLANG-EXAMPLE-NATIVE-HANDLER',revision=1)
    return build_pack(manifest,files,source='store'),parent

@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_optional_native_definition_composes_and_preserves_all_parent_requirements(version,tmp_path):
    env,pol,base,*_=example(tmp_path,version)
    for read in (False,True):
        pack,parent=native_pack(base,env,read=read);check=pack.checks['REQ-03']
        assert selected(check) and auth_selected(check) and strip_extension(check)==parent.checks['REQ-03']
        from guard_sglang.native_c.management_read_verdict import selected as read_selected
        assert read_selected(check)==read
        assert check.functional_probes==parent.checks['REQ-03'].functional_probes and check.route_scope==parent.checks['REQ-03'].route_scope
        changed=check.model_copy(deep=True);changed.challenge_steps=[]
        with pytest.raises(ValueError,match='PARENT_CHANGED'):selected(changed)
        changed=check.model_copy(deep=True);changed.judge.params['axes']['functional']['pass_when_all'].pop()
        with pytest.raises(ValueError,match='PARTIAL_CONTRACT'):selected(changed)
    with pytest.raises(ValueError,match='EXISTING_NORMAL_INPUT_REQUIRED'):
        propose_check(private_pack(base,env).checks['REQ-03'],env,selected_profile=PROFILE,logical_id_sha256='9'*64)

@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('state',['normal','missing','violation_missing_native'])
def test_original_typed_judge_consumes_native_source_and_keeps_existing_violation_priority(version,state,tmp_path):
    env,old,base,*_=example(tmp_path,version);pack,_=native_pack(base,env);check=pack.checks['REQ-03']
    pol=policy(pack.ref(),scope={'include':['REQ-03']},values={'REQ-03':old.values['REQ-03']});plan=select(pack,[env],pol)
    obs={'routes_registered':{'value':['GET /EXAMPLE-private-route'],'collected':True},
        'routes_tested':{'value':['GET /EXAMPLE-private-route'],'collected':True},
        'nonadmin_outcomes':{'value':{'GET /EXAMPLE-private-route':200 if state=='violation_missing_native' else 403},'collected':True},
        'functional_probes_planned':{'value':['EXAMPLE-original-normal'],'collected':True},
        'functional_probe_results':{'value':{'EXAMPLE-original-normal':'pass'},'collected':True},
        **{k:{'value':True,'collected':True} for k in AUTH_FIELDS},
        **project_observation({'schema':'guard-sglang-role-native-handler-review/1','normal_gateway_actor_to_native_handler_join_verified':state=='normal'})}
    store=Store(tmp_path/'store')
    for o in (env,pol,plan):store.put(o)
    evd=Evidence(id='EVD-EXAMPLE-native-handler-rule',created_at=T0,data_origin=DataOrigin.EXAMPLE,plan=plan.ref(),check_id='REQ-03',
        side='single',environment=env.ref(),execution={'status':'COMPLETED','attempt_id':'EXAMPLE-native-rule'},normal_control={'attempted':True,'succeeded':True},
        challenges=[{'step':s,'attempted':True} for s in check.challenge_steps],observations=obs,artifacts=[]).seal();store.put(evd)
    result,=judge_plan(store,pack,plan,as_of=T0,attempt_id='EXAMPLE-native-rule',binary_security=True)
    report=build_report(store,pack,plan,as_of=T0,attempt_id='EXAMPLE-native-rule',binary_security=True);store.put(report)
    shown=next(r for r in report.by_check if r.check_id=='REQ-03')
    assert shown.single.result==result.ref() and result.evidence==evd.ref()
    assert result.verdicts.functional.value==('PASS' if state=='normal' else 'UNKNOWN')
    if state=='violation_missing_native':assert 'CONFIRMED_VIOLATION' in {t.value for t in result.security_failure_tags}
    assert report.data_origin is DataOrigin.EXAMPLE and result.data_origin is DataOrigin.EXAMPLE
    assert not pack.reviewed and set(pack.checks)==set(base.checks)
    # The original rule-table fixture can exercise its EXAMPLE booleans, but
    # C's source review must reject them without actual source attachments.
    from guard_sglang.native_c.role_report import review_role_report
    reason='NATIVE_ORIGINALS_INCOMPLETE' if state=='normal' else 'AUTHORIZATION_ORIGINALS_INCOMPLETE'
    with pytest.raises(ValueError,match=reason):review_role_report(store,report.ref())
    # Upstream permits an omitted display axis. The explicit C source review
    # still requires the exact original projection for this native qualifier.
    changed=report.model_copy(deep=True,update={'id':'RPT-EXAMPLE-native-function-projection'})
    next(r for r in changed.by_check if r.check_id=='REQ-03').single.functional=None
    changed=changed.seal();store.put(changed)
    with pytest.raises(ValueError,match='PROJECTION_MISMATCH'):review_role_report(store,changed.ref())
    # A different verdict is already rejected by the unchanged upstream store.
    from guard.models import Verdict
    from guard.store.integrity import IntegrityError
    invalid=report.model_copy(deep=True,update={'id':'RPT-EXAMPLE-invalid-functional-projection'})
    next(r for r in invalid.by_check if r.check_id=='REQ-03').single.functional=Verdict.UNKNOWN if state=='normal' else Verdict.PASS
    with pytest.raises(IntegrityError,match='differs from the stored RES'):store.put(invalid.seal())

def test_native_observation_does_not_consume_self_asserted_authority_or_uncorrelated_result():
    value=project_observation({'schema':'guard-sglang-role-native-handler-review/1','normal_gateway_actor_to_native_handler_join_verified':False,'producer_authenticated':True})
    assert value[FIELD]=={'value':None,'collected':False}
    mismatch=project_observation({'schema':'guard-sglang-role-native-handler-review/1',
        'normal_gateway_actor_to_native_handler_join_verified':True,'source_gateway_approved_subject':'admin'},expected_subject_label='general')
    assert mismatch[FIELD]=={'value':None,'collected':False}
