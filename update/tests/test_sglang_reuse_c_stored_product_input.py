"""Saved normal originals reach the actual product observations and rule table."""
from pathlib import Path
from types import SimpleNamespace

import pytest

from guard.adapters.sglang_audit_auth_stored_originals import read_product_normal
from guard.core.judge import judge_evidence
from guard.executors import kubernetes_stored_response_source as product
from guard.executors.stored_response_contract import reviewed_sources
from guard.judges.rule_table import RuleTableJudge
from guard.models import canonical_json, sha256_hex, utcnow, load_pack
from tests.builders import evidence, policy
from tests.test_sglang_reuse_c_stored_lifetime import fixture, response
from tools.sglang_reuse_c_stored_lifetime import OwnedNormalResponseFixture


def inputs(tmp_path, version, *, bodies=True):
    _, env, scope, binding = fixture(version)
    side = 'baseline' if version == '0.5.22' else 'candidate'
    target = {'lab':False,'environment_ref':env.ref().model_dump(mode='json')}
    target_sha = sha256_hex(canonical_json(target))
    policy = {'schema':'byul-owned-environment-s-operating-policy/1',
        'scope':{'versions':{side:version},'environment_refs':{side:env.ref().model_dump(mode='json')}}}
    scope['decision_sha256'] = sha256_hex(canonical_json(policy))
    scope['target_sha256'] = target_sha
    binding['target_sha256'] = target_sha
    obj = OwnedNormalResponseFixture(env=env, scope=scope, api_model=env.model.id)
    plan = obj.create_request(); raw = response(plan, env.model.id)
    obj.accept_create(raw, status=200, **binding); obj.get_request()
    proof = obj.accept_get(raw, status=200, **binding)
    saved_originals = obj.save_originals(tmp_path/'captured') if bodies else None
    proof['owned_pod_generation'] = {'pod_uid':'EXAMPLE-owned-pod'}
    proof_raw = canonical_json(proof)
    batch = {'stored_owner_trials':[{'side':side,'version':version,
        'proof_sha256':sha256_hex(proof_raw),'own_create_and_get_observed':True,
        'whole_scope_verified':False,'dedicated_pod_uid':'EXAMPLE-owned-pod',
        'pod_absent_after':True,'gpu_idle_after':True,'recorded_at':utcnow().isoformat()}]}
    def saved(name, value):
        content = value if type(value) is bytes else canonical_json(value)
        path = tmp_path/name; path.write_bytes(content)
        return {'path':str(path),'sha256':sha256_hex(content)}
    bundle = {'schema':'guard-owned-stored-normal-originals/1','side':side,
        'trial_policy':saved('policy',policy),'proof':saved('proof',proof_raw),
        'batch':saved('batch',batch),'gpu_state':None,
        'create_body':saved_originals['originals']['create_body'] if bodies else None,
        'get_body':saved_originals['originals']['get_body'] if bodies else None}
    declaration = saved('bundle',bundle); target_ref = saved('target',target)
    saved('prepared',{})
    values = {'stored_environment_sha256':env.ref().sha256,'stored_target_sha256':target_sha,
        'stored_session':scope['session'],'stored_identity_policy_sha256':scope['identity_policy_sha256'],
        'stored_validity_start':scope['validity_start'],'stored_validity_end':scope['validity_end'],
        'stored_origins':['direct'],'stored_operations':['read'],'stored_retention':'retain-owned-lab-objects'}
    values.update({'stored_'+k+'_source_sha256':v for k,v in reviewed_sources(env).items()})
    return env, values, target_ref, declaration


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('bodies',[False,True])
def test_normal_originals_flow_through_existing_executor_into_rule_table(tmp_path, monkeypatch, version, bodies):
    env, values, target, bundle = inputs(tmp_path,version,bodies=bodies)
    cfg = {'stored_source_metadata_only':True,'target':target['path'],'prepared':str(tmp_path/'prepared'),
        'owned_normal_originals':bundle['path'],'owned_normal_originals_sha256':bundle['sha256']}
    check = load_pack(Path(__file__).resolve().parents[1]/'packs/PACK-BASELINE').checks['REQ-06']
    executor = product.KubernetesStoredResponseSourceExecutor(cfg,expected_target_sha256=target['sha256'])
    executor.validate_policy(check,values)
    monkeypatch.setattr(executor,'prepared_sources',lambda *a:('e'*64,{}))
    class Transport:
        binding = {'EXAMPLE':'owned'}
        process_observation_origin = 'EXAMPLE'
        def __init__(self,*a,**kw): pass
        def report(self): return {'cleanup_errors':[],'collection_gap':False}
    monkeypatch.setattr(product,'KubernetesHTTP',Transport)
    monkeypatch.setattr(product,'verify_sources',lambda *a,**kw:{'binding_sha256':sha256_hex(canonical_json(Transport.binding))})
    real_provider = product.get_provider(env.engine.name)
    def contract(key,*args):
        # Main owns this single provider registration; no alternate native
        # producer or source authorization is introduced by the test seam.
        return read_product_normal if key=='stored_response_saved_normal' else real_provider.evidence_contract(key,*args)
    monkeypatch.setattr(product,'get_provider',lambda name:SimpleNamespace(evidence_contract=contract))
    draft = executor.run(check,env,values,None,tmp_path/'work')
    assert draft.observations['stored_trials'].collected
    assert len(draft.observations['stored_trials'].value)==2
    assert draft.observations['stored_effects'].value[0]['original_HTTP_bytes_reverified'] is bodies
    assert all(draft.observations[k].value is False for k in ('stored_producer_authenticated',
        'stored_object_owner_verified','stored_worker_effect_verified','stored_scope_complete'))
    assert not draft.normal_control.attempted and draft.data_origin.value=='EXAMPLE'
    evd = evidence(check_id=check.id,observations=draft.observations,
        normal=draft.normal_control.model_dump(),attempted=False)
    result = RuleTableJudge().judge(check,evd,check.judge.params,values)
    assert result.verdicts['security'].value=='UNKNOWN'
    assert any('stored_object_owner_verified' in reason for reason in result.reasons)
    final = judge_evidence(check,evd,policy(values={check.id:values}),utcnow(),binary_security=True)
    assert final.verdicts.security.value=='FAIL'
    assert 'INSUFFICIENT_EVIDENCE' in {tag.value for tag in final.security_failure_tags}
    assert 'CONFIRMED_VIOLATION' not in {tag.value for tag in final.security_failure_tags}
    assert final.data_origin.value=='EXAMPLE'
    assert draft.artifacts[0].path.name=='stored_response_sources.json'


def test_saved_normal_scope_cannot_be_rebound_to_another_session(tmp_path):
    env,values,target,bundle = inputs(tmp_path,'0.5.23')
    values['stored_session']='2'*32
    with pytest.raises(ValueError,match='STORED_NORMAL_EXECUTION_SCOPE_MISMATCH'):
        read_product_normal(bundle['path'],bundle['sha256'],env=env,values=values,target_sha256=target['sha256'])


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_separate_post_cleanup_originals_do_not_relabel_the_old_snapshot(tmp_path,version):
    import json
    from datetime import datetime,timedelta
    env,values,target,bundle=inputs(tmp_path,version)
    manifest=json.loads(Path(bundle['path']).read_bytes())
    proof_raw=Path(manifest['proof']['path']).read_bytes();proof=json.loads(proof_raw)
    at=utcnow().isoformat();scope=proof['declared_scope']
    def saved(name,value):
        raw=value if type(value) is bytes else canonical_json(value)
        p=tmp_path/name;p.write_bytes(raw);return {'path':str(p),'sha256':sha256_hex(raw)}
    old_at=(datetime.fromisoformat(proof['history'][0]['at'])-timedelta(milliseconds=10)).isoformat()
    old={'engine_pod_uid':'EXAMPLE-owned-pod','observed_at':old_at,'active_process_count':2}
    # A real three-field pre-state stays in its original time domain.
    manifest['gpu_state']=saved('old-state',old)
    post={'schema':'guard-owned-stored-post-cleanup-originals/1','proof_sha256':sha256_hex(proof_raw),
        **{k:scope[k] for k in ('environment_sha256','target_sha256','session')},
        'pod_uid':'EXAMPLE-owned-pod','gpu_uuid_sha256':sha256_hex(b'GPU-EXAMPLE'),
        'source_binding_sha256':'f'*64,'cleanup_completed_at':at,'observed_at':at,
        'pod_list':saved('pods',{'kind':'PodList','metadata':{'resourceVersion':'EXAMPLE-1'},'items':[]}),
        'process_state':saved('post-state',{'engine_pod_uid':'EXAMPLE-owned-pod','observed_at':at,'active_process_count':0}),
        'gpu_processes':saved('gpu.csv',b'pid, gpu_uuid\n')}
    manifest['post_cleanup']=saved('post-cleanup',post)
    ref=saved('bundle-post',manifest)
    report=read_product_normal(ref['path'],ref['sha256'],env=env,values=values,target_sha256=target['sha256'])
    row,=report['observations']['stored_cleanup']
    assert row['saved_state']['timestamp_relative_to_fixture']=='before_create'
    assert row['saved_state']['gpu_idle_reported'] is False
    separate=row['separate_post_cleanup_originals']
    assert separate['pod_uid_absent_in_saved_list'] and separate['saved_selected_GPU_process_count']==0
    assert not separate['process_scope_verified'] and not row['actual_cleanup_verified']
