"""Exact own approval/observer originals -> old Guard, EXAMPLE only."""
import json,os,tempfile
from pathlib import Path
import pytest
from guard.models import canonical_json,sha256_hex,load_pack,ExecStatus
from guard_sglang.native_b import config_approval_originals as subject,config_executor,artifacts,original_inputs
from test_native_b_config_replay import originals
from test_native_b_config_decision_approval import approval


def source_bundle(version,environment_ref,missing=None):
    args=approval(version,missing);args['probe_config']['environment_sha256']=environment_ref['sha256']
    args['probe_envelope']['packet']['environment_sha256']=environment_ref['sha256']
    args['probe_envelope']['stdin_sha256']=sha256_hex(artifacts.canonical(args['probe_config']))
    bundle={k:args[k] for k in ('approved_raw','approved_sha256','modules_raw','modules_sha256',*subject.LIMITS)}
    for n in ('probe_config','probe_envelope'):
        bundle[n+'_raw']=canonical_json(args[n]);bundle[n+'_sha256']=sha256_hex(bundle[n+'_raw'])
    return bundle


def selected(tmp_path,monkeypatch,version='0.5.23',missing=None):
    from tests.builders import environment
    from guard_sglang.native_b.startup_inputs import MODEL,REVISION
    env=environment(engine={'name':'sglang','version':version},model={'id':MODEL,'revision':REVISION})
    ref=env.ref().model_dump(mode='json');args,_,_=originals(tmp_path,monkeypatch,version,environment_ref=ref)
    args['decision_source_bundle']=source_bundle(version,ref,missing)
    executor=config_executor.ConfigUseReplayExecutor(**args)
    pack=load_pack(Path(__file__).resolve().parents[2]/'packs/PACK-BASELINE')
    return env,args,executor,pack


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_source_originals_fixed_factory_and_Guard_report_preserve_scope_and_missing_parent(version,tmp_path,monkeypatch):
    from tests.builders import policy,T0
    from guard.models import Evidence
    from guard.executors.base import DraftArtifact
    from guard.store import Store
    from guard.core.select import select
    from guard.core.run import _normalize
    from guard.core.judge import judge_plan
    from guard.core.report import build_report
    check_id='SUP-05'
    env,args,executor,pack=selected(tmp_path,monkeypatch,version);check=pack.checks[check_id]
    result=executor.prepare(check,env,{})
    assert result['decision_source_originals']['preparation']['required_source_selection_inputs_present']
    assert not result['decision_source_originals']['actual_import_or_policy_effect_verified'] and not result['whole_check_verified']
    assert result['decision_policy_sha256'] == sha256_hex(canonical_json(result['decision_source_originals']['policy']))
    public,private=executor._payloads(result)
    restored=original_inputs.make_original_executor(kind='config_use',manifest_sha256=sha256_hex(public[executor.artifact_name]),
        payloads={**public,**private},environment_ref=args['environment_ref'],target_sha256='b'*64,binding_sha256='c'*64,
        capture_attempt_sha256='d'*64)
    assert restored.inputs==args and restored.prepare(check,env,{})==result
    manifest=json.loads(public[executor.artifact_name])
    assert {*(f'decision_source_{n}_raw' for n in subject.PAIRS),'decision_source_limits'}<=set(manifest['originals'])
    with tempfile.TemporaryDirectory(prefix='byul-b121-') as directory:
        actual=restored.run(check,env,{},None,Path(directory)/'draft')
        assert actual.config['originals_persisted']==(os.name=='posix')
    def save(result,workdir):
        a,b=restored._payloads(result);Path(workdir).mkdir(exist_ok=True);items=[]
        for n,raw in {**a,**b}.items():
            p=Path(workdir)/n;p.write_bytes(raw);items.append(DraftArtifact(name=n,path=p,collector='EXAMPLE-B121-IO-calibration'))
        return items
    monkeypatch.setattr(restored,'_persist',save)
    pol=policy(pack.ref(),scope={'include':[check_id],'exclude':[]},values={check_id:{}})
    store=Store(tmp_path/'store');store.put(env);store.put(pol);plan=select(pack,[env],pol);store.put(plan)
    draft=restored.run(check,env,{},None,tmp_path/'draft');assert draft.status==ExecStatus.ABORTED
    saved=[]
    for a in draft.artifacts:
        record=store.put_artifact(a.path.read_bytes());saved.append({'name':a.name,'path':record.path,'sha256':record.sha256,'bytes':record.bytes,'collector':a.collector,'collected_at':T0})
    ev=Evidence(id='EVD-B121-'+check_id+'-'+version.replace('.',''),created_at=T0,data_origin=draft.data_origin,
        plan=plan.ref(),check_id=check_id,side='single',environment=env.ref(),execution={'status':draft.status,'abort_reason':draft.abort_reason},
        artifacts=saved,**_normalize(check,draft)).seal();store.put(ev)
    judged=judge_plan(store,pack,plan,T0,evidence=[ev]);report=build_report(store,pack,plan,T0,evidence=[ev],judged=judged)
    assert ev.hash_ok() and report.hash_ok() and ev.ref() in report.inputs_manifest
    assert judged[0].verdicts.security.value!='PASS' and 'CONFIRMED_VIOLATION' not in judged[0].security_failure_tags


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_missing_independent_source_mapping_survives_into_existing_declared_missing_field(version,tmp_path,monkeypatch):
    from guard_sglang.native_b.config_import_observation import AUTO
    env,_,executor,pack=selected(tmp_path,monkeypatch,version,missing=AUTO)
    result=executor.prepare(pack.checks['SUP-05'],env,{})
    assert result['decision_source_originals']['policy']['auto_config_source_sha256'] is None
    assert 'decision_source_approval:independent_source_approval_unavailable:'+AUTO in result['observations']['supply_boot_missing']['value']
    assert not result['whole_check_verified']


@pytest.mark.parametrize('damage',['policy','hash','scope','extra','missing-pair'])
def test_wrong_explicit_policy_scope_and_originals_are_not_replaced_or_repaired(damage,tmp_path,monkeypatch):
    env,args,_,pack=selected(tmp_path,monkeypatch);bundle=args['decision_source_bundle']
    if damage=='policy':
        kwargs={k:args[k] for k in ('environment_ref','target_sha256','binding_sha256','capture_attempt_sha256')}
        p=subject.select_config_approval_originals(bundle,version=env.engine.version,**kwargs)['policy'];p['resolver_source_sha256']='0'*64;args['decision_policy']=p
    elif damage=='hash':bundle['approved_sha256']='0'*64
    elif damage=='scope':args['capture_attempt_sha256']='0'*64
    elif damage=='extra':bundle['saved_assessment']={}
    else:bundle.pop('modules_sha256')
    with pytest.raises(ValueError):config_executor.ConfigUseReplayExecutor(**args).prepare(pack.checks['SUP-05'],env,{})
