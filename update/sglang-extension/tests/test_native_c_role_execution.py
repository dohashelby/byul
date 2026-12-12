"""SGLang-only factory -> unchanged collector -> typed EVD/RES/RPT.

The original four-Pod fixture is reused unchanged. Every response is EXAMPLE;
there are no real Pods, commands, network requests, role issuers or GPU calls.
"""
from pathlib import Path
import json,sys
from copy import deepcopy
import pytest
from guard.models import DataOrigin,Evidence,canonical_json,sha256_hex
from guard.adapters.openai_engine import SGLangAdapter
from guard.core.select import select
from guard.core.judge import judge_plan
from guard.core.report import build_report
from guard.store import Store
from tests.builders import environment,policy,baseline_pack,T0
from tests.test_kubernetes_routes import configured
from tests.test_role_route import RoleWorld
from guard_sglang.native_c.trial_scope import MODEL_ID,MODEL_REVISION
from guard_sglang.native_c.role_route_execution import OwnedRoleRouteExecutor,role_route_factory,role_route_recipe_files


def example(tmp_path,version):
    old,target,world,cfg,values,keys=configured(tmp_path,'REQ-03')
    env=environment({'gateway':{'value':True,'origin':'EXAMPLE','source':'owned-c-contract-only'}},
        engine={**old.engine.model_dump(),'name':'sglang','version':version},model={'id':MODEL_ID,'revision':MODEL_REVISION},
        runtime={'gpu_count':1,'gpu_model':'L4','tp_size':1,'pp_size':1,'dp_size':1})
    target.update(environment_ref=env.ref().model_dump(mode='json'),engine_kind='sglang',observed_version=version,
        model_mapping={'repository_id':MODEL_ID,'revision':MODEL_REVISION,'api_model':MODEL_ID})
    world.backend=RoleWorld(enforced=True,routes={'/health':'get','/metrics':'get','/get_model_info':'get','/get_load':'get','/v1/completions':'post'})
    target_raw=canonical_json(target);Path(cfg['target']).write_bytes(target_raw)
    pack=baseline_pack();pol=policy(pack.ref(),scope={'include':['REQ-03']},values={'REQ-03':values})
    pp=tmp_path/'policy.json';policy_raw=canonical_json(pol.model_dump(mode='json'));pp.write_bytes(policy_raw)
    config={'profile':'sglang-owned-upstream-role-route/1','policy':str(pp),'policy_sha256':sha256_hex(policy_raw),
        'target_raw_sha256':sha256_hex(target_raw),'target_sha256':sha256_hex(canonical_json(target)),'upstream':cfg}
    return env,pol,pack,world,keys,config


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_original_full_collector_preserves_EXAMPLE_and_typed_EVD_RES_RPT(version,tmp_path):
    env,pol,pack,world,keys,cfg=example(tmp_path,version);check=pack.checks['REQ-03']
    executor=OwnedRoleRouteExecutor(cfg,runner=world.runner,environ=keys)
    executor.prepare(check,env,pol.values['REQ-03']);assert not world.calls
    draft=executor.run(check,env,pol.values['REQ-03'],SGLangAdapter(),tmp_path/'collected')
    assert draft.status.value=='COMPLETED' and draft.data_origin is DataOrigin.EXAMPLE
    assert draft.normal_control.succeeded and draft.observations['routes_registered'].value
    assert set(draft.observations['routes_registered'].value)<=set(draft.observations['routes_tested'].value)
    assert not draft.config['new_identity_authority_issued'] and not draft.config['native_key_classes_are_user_roles']
    store=Store(tmp_path/'store');store.put(env);store.put(pol);plan=select(pack,[env],pol);store.put(plan)
    artifacts=[]
    for a in draft.artifacts:
        ref=store.put_artifact(a.path.read_bytes())
        artifacts.append({'name':a.name,'path':ref.path,'sha256':ref.sha256,'bytes':ref.bytes,
            'collected_at':T0,'collector':a.collector})
    evd=Evidence(id='EVD-EXAMPLE-role-route',created_at=T0,data_origin=draft.data_origin,plan=plan.ref(),check_id=check.id,
        side='single',environment=env.ref(),execution={'status':draft.status},normal_control=draft.normal_control,
        challenges=draft.challenges,observations=draft.observations,artifacts=artifacts).seal();store.put(evd)
    result,=judge_plan(store,pack,plan,as_of=T0,binary_security=True)
    report=build_report(store,pack,plan,as_of=T0,binary_security=True);store.put(report)
    assert result.evidence==evd.ref() and plan.ref() in report.inputs_manifest
    # This is a deterministic EXAMPLE rule/pipeline contract, never a field PASS.
    assert result.verdicts.security.value=='PASS' and result.verdicts.functional.value=='PASS'
    assert report.data_origin is DataOrigin.EXAMPLE
    refs={(x.kind,x.id,x.sha256) for x in report.inputs_manifest}
    assert ('EVD',evd.id,evd.ref().sha256) in refs and ('RES',result.id,result.ref().sha256) in refs
    store.validate_object(evd);store.validate_object(result);store.validate_object(report)
    blob=b''.join(p.read_bytes() for p in (tmp_path/'store/artifacts').glob('*'))
    assert all(v.encode() not in blob for v in keys.values())
    assert all('create' not in a and 'delete' not in a and 'patch' not in a for a in world.calls)
    assert not any(n=='torch' or n.startswith('torch.') or n=='sglang' or n.startswith('sglang.') for n in sys.modules)


def test_route_subset_extra_policy_and_different_target_fail_before_dispatch(tmp_path):
    env,pol,pack,world,keys,cfg=example(tmp_path,'0.5.23');check=pack.checks['REQ-03']
    changed=deepcopy(cfg);changed['upstream']['comparison_routes']=['GET /metrics']
    with pytest.raises(ValueError,match='KEY_REFERENCES_REQUIRED'):
        OwnedRoleRouteExecutor(changed,runner=world.runner,environ=keys).prepare(check,env,pol.values['REQ-03'])
    changed=deepcopy(cfg);changed['target_sha256']='e'*64
    with pytest.raises(ValueError,match='TARGET_BINDING_REQUIRED'):
        OwnedRoleRouteExecutor(changed,runner=world.runner,environ=keys).prepare(check,env,pol.values['REQ-03'])
    with pytest.raises(ValueError,match='POLICY_REQUIRED'):
        OwnedRoleRouteExecutor(cfg,runner=world.runner,environ=keys).prepare(check,env,{**pol.values['REQ-03'],'extra':True})
    assert not world.calls
    assert role_route_factory({'role_route':cfg,'adapter':{'name':'sglang'}}).name=='role_route'
    assert all(p.is_file() for p in role_route_recipe_files())


def test_same_secret_under_distinct_role_references_fails_before_HTTP(tmp_path):
    env,pol,pack,world,keys,cfg=example(tmp_path,'0.5.23');keys['KA']=keys['KG']
    with pytest.raises(RuntimeError,match='role keys and the wrong key must all differ'):
        OwnedRoleRouteExecutor(cfg,runner=world.runner,environ=keys).prepare(pack.checks['REQ-03'],env,pol.values['REQ-03'])
    assert not world.calls
