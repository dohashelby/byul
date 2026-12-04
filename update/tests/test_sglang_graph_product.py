"""Original CLI/owned collection paths with explicit EXAMPLE graph recordings."""
import base64
from copy import deepcopy
import json

import pytest

from guard.adapters import sglang_graph_sensor as sensor
from guard.adapters.sglang_graph_collection import contract,SCHEMA
from guard.adapters.sglang_combined_preparation import candidate_session
from guard.models import canonical_json,sha256_hex
from tests.test_sglang_graph_observation import native,framed,wire,CONTEXT
from tests.test_sglang_request_identity_collection import setup,packet


def world(tmp_path,monkeypatch,version,damage=None,side=None):
    native_dir=tmp_path/'native';native_dir.mkdir()
    _,m,events=native(native_dir,monkeypatch,version)
    owner=m[sensor.BACKEND].FullCudaGraphBackend();key=m[sensor.SHAPE].ShapeKey(1)
    owner.capture_one(key,object);owner.can_run(m[sensor.BATCH].ForwardBatch(1),key);owner.replay(key,m[sensor.BATCH].ForwardBatch(1))
    assets,private,prepared=candidate_session(version,include_cuda_graph=True)
    env,target,_,_,_,fallback,calls=setup(tmp_path,version,'req12',prepared=prepared)
    if side is not None:
        from guard.executors.kubernetes_normal_startup_load import capture_startup_log_prefix
        env.id='ENV-EXAMPLE-'+side.upper()
        image='lmsysorg/sglang@sha256:'+('a' if side=='baseline' else 'b')*64
        env.engine.image_digest=image;env=env.seal()
        target['environment_ref']=env.ref().model_dump(mode='json')
        target['model_mapping']['environment_ref']=env.ref().model_dump(mode='json')
        target['engine']['image_digest']=image
        target['kubernetes']['engine'].update(image=image,image_id=image)
        if side=='candidate':target['kubernetes']['engine'].update(namespace='candidate-engine',
            namespace_uid='00000000-0000-0000-0000-000000000006',pod_uid='10000000-0000-0000-0000-000000000009',
            container_id='containerd://'+'3'*64)
        target['startup_log_prefix']=capture_startup_log_prefix(target,env,runner=fallback)
    strategy=contract(env,prepared,'seal')
    records=framed(prepared['cuda_graph'],events)
    if damage=='missing-capture':records=[(e,p) for e,p in records if not(e=='SG_CUDA_GRAPH' and p['point'].endswith('.capture_one'))]
    raw=wire(records)
    document=packet(prepared,'req12','seal');selected=prepared['cuda_graph']
    document.update(schema=SCHEMA,session=selected['session'],settings_sha256=selected['assets']['graph-settings.json']['sha256'],
        reader_context={**CONTEXT,'pid':9999,'start_ticks':100})
    document['files'][0].update(name='pid-1234-11.jsonl',wire_b64=base64.b64encode(raw).decode(),bytes=len(raw),sha256=sha256_hex(raw),
        context_before=deepcopy(CONTEXT),context_after=deepcopy(CONTEXT))
    document['files'][0]['identity'][4]=len(raw)
    if damage=='hash':document['files'][0]['sha256']='0'*64
    if damage=='process':document['files'][0]['context_after']['start_ticks']+=1
    calls['graph_records']=calls['graph_sources']=0

    def runner(argv,**kwargs):
        if 'exec' in argv and argv[-1]==strategy['source_profile']['inventory_script']:
            from tests.test_sglang_installed_sources import inventory
            calls['graph_sources']+=1
            value=inventory(strategy['source_profile'])
            if damage=='source':next(r for r in value['sources'] if r['path']==sensor.BACKEND.replace('.','/')+'.py')['sha256']='0'*64
            return {'returncode':0,'stdout_bytes':canonical_json(value),'stderr_bytes':b'','capture':{'complete':True}}
        if 'exec' in argv and argv[-1]==strategy['reader_source']:
            calls['graph_records']+=1
            (tmp_path/'original-graph-recording.jsonl').write_bytes(raw)
            (tmp_path/'original-graph-capture.json').write_bytes(canonical_json(document))
            return {'returncode':0,'stdout_bytes':canonical_json(document),'stderr_bytes':b'','capture':{'complete':True}}
        return fallback(argv,**kwargs)
    return env,target,prepared,runner,calls


def test_paired_cli_graph_metadata_keeps_both_versions_original_bundle_and_rejudge(tmp_path,monkeypatch):
    from typer.testing import CliRunner
    from guard.cli import app
    from guard.store import Store
    from guard.models import utcnow
    from guard.executors import kubernetes_source_bound_graph_capture as product
    from tests.builders import policy
    from tests.test_sglang_record_consumers import PACK
    from tools.campaign_config import dumps_toml
    worlds={};sides={};env_paths={}
    for side,version in (('baseline','0.5.22'),('candidate','0.5.23')):
        directory=tmp_path/side;directory.mkdir()
        worlds[side]=world(directory,monkeypatch,version,side=side)
        env,target,prepared,runner,calls=worlds[side]
        for name,value in (('env.json',env.to_dict()),('target.json',target),('prepared.json',prepared)):
            (directory/name).write_bytes(canonical_json(value))
        env_paths[side]=directory/'env.json'
        sides[side]={'engine_sensor':{'target':str(directory/'target.json'),'prepared':str(directory/'prepared.json')}}
    pol=policy(PACK.ref(),scope={'include':['REQ-20']},values={'REQ-20':{}})
    (tmp_path/'policy.json').write_bytes(canonical_json(pol.to_dict()))
    config=tmp_path/'guard.toml'
    cfg={'executors':{'engine_sensor':'kubernetes'},'adapter':{'name':'sglang'},
        'update':{'mode':'external','allowed_checks':['REQ-20'],'kubernetes_candidate_binding':'prebound',
            'reviewed_normal_campaign':True,'review_all_selected_checks':True},
        'check_config':{'REQ-20':{'normal_graph_capture_only':True}},'sides':sides}
    config.write_text(dumps_toml(cfg),encoding='utf-8')
    ordinary_logs,ordinary_reader=product.normal_startup_load_transport,product.KubernetesHTTP
    def logs(target,env,**kw):return ordinary_logs(target,env,**{**kw,'runner':worlds['baseline' if env.engine.version=='0.5.22' else 'candidate'][3]})
    def reader(target,env,**kw):return ordinary_reader(target,env,**{**kw,'runner':worlds['baseline' if env.engine.version=='0.5.22' else 'candidate'][3]})
    monkeypatch.setattr(product,'normal_startup_load_transport',logs)
    monkeypatch.setattr(product,'KubernetesHTTP',reader)
    cli=CliRunner();common=['--config',str(config),'--store',str(tmp_path/'store')]
    def command(args):
        result=cli.invoke(app,args)
        assert result.exit_code==0,(args,result.output,repr(result.exception))
        return result.output
    as_of=utcnow().isoformat()
    command(['update','--pack',str(PACK.path),'--baseline',str(env_paths['baseline']),'--candidate',str(env_paths['candidate']),
        '--policy',str(tmp_path/'policy.json'),'--output',str(tmp_path/'updates'),'--as-of',as_of,*common])
    command(['verify',*common])
    store=Store(tmp_path/'store');evds=store.find_latest('EVD',lambda o:True);results=store.find_latest('RES',lambda o:True);rpt,=store.find_latest('RPT',lambda o:True);plan,=store.find_latest('PLAN',lambda o:True)
    assert len(evds)==len(results)==2 and rpt.official is False
    for evd in evds:
        assert evd.execution.status.value=='COMPLETED' and evd.data_origin.value=='EXAMPLE'
        assert evd.observations['engine_sensor_violation'].collected is False and evd.observations['engine_sensor_full_scope'].value is False
    assert all({t.value for t in r.security_failure_tags}=={'CONDITIONS_UNMET','INSUFFICIENT_EVIDENCE'} for r in results)
    assert all(w[4]['graph_records']==1 and w[4]['graph_sources']==2 for w in worlds.values())
    summaries=[json.loads(p.read_bytes()) for p in (tmp_path/'store/work').glob('**/normal_graph_capture.json')]
    assert len(summaries)==2
    for summary in summaries:
        graph=summary['native_graph_collection']
        assert graph['data_origin']=='EXAMPLE' and graph['projection']['capture_call_metadata_collected']
        calls=graph['projection']['recordings'][0]['summary']['calls']
        assert len(calls)==3 and all(c['source_pair_verified'] and not c['actual_gpu_capture_verified'] and not c['actual_gpu_replay_verified'] for c in calls)
        assert next(c for c in calls if c['point'].endswith('.replay'))['returned_native_output_object']
    bundle=tmp_path/'bundle.zip'
    command(['evidence','export','--store',str(tmp_path/'store'),'--output',str(bundle)])
    command(['evidence','restore','--bundle',str(bundle),'--destination',str(tmp_path/'restored')])
    restored=Store(tmp_path/'restored')
    assert all(restored.resolve(e.ref()).to_dict()==e.to_dict() for e in [*evds,rpt])
    command(['judge','--plan',plan.id,'--pack',str(PACK.path),'--as-of',as_of,'--store',str(tmp_path/'restored'),'--config',str(config)])
    assert {r.ref().sha256 for r in restored.find_latest('RES',lambda o:True)}=={r.ref().sha256 for r in results}


@pytest.mark.parametrize('damage',['hash','process','source','missing-capture'])
def test_unbound_or_missing_capture_keeps_partial_artifact_and_aborts(tmp_path,monkeypatch,damage):
    from guard.executors.registry import build_executor
    from tests.test_sglang_record_consumers import PACK
    env,target,prepared,runner,calls=world(tmp_path,monkeypatch,'0.5.23',damage=damage)
    tp,pp=tmp_path/'target.json',tmp_path/'prepared.json'
    tp.write_bytes(canonical_json(target));pp.write_bytes(canonical_json(prepared))
    cfg={'engine_sensor':{'target':str(tp),'prepared':str(pp),'normal_graph_capture_only':True},
        '_kubernetes_target_sha256':sha256_hex(canonical_json(target))}
    executor=build_executor('engine_sensor','kubernetes',cfg,engine='sglang',version='0.5.23');executor.runner=runner
    draft=executor.run(PACK.checks['REQ-20'],env,{},None,tmp_path/'work')
    summary=json.loads(draft.artifacts[0].path.read_bytes())
    assert draft.status.value=='ABORTED' and summary['gap']=='GRAPH_NATIVE_COLLECTION_UNAVAILABLE'
    assert draft.observations['engine_sensor_violation'].collected is False and draft.observations['engine_sensor_full_scope'].value is False
    if damage in {'process','missing-capture'}:
        assert summary['native_graph_collection'] is not None
        assert summary['native_graph_collection']['projection']['capture_call_metadata_collected'] is False
    if damage=='source':assert calls['graph_records']==0


@pytest.mark.parametrize(('version', 'fault'), [
    ('0.5.22', None), ('0.5.23', None), ('0.5.23', 'boot-prefix-drift'), ('0.5.23', 'no-boot-log'),
])
def test_staged_graph_uses_same_ready_window_on_the_unmodified_target(tmp_path, monkeypatch, version, fault):
    from guard.configuration import OWNED_GRAPH_BOOT_LOG_OPTION
    from guard.core.reviewed_normal_dispatch import eligible
    from guard.executors.registry import build_executor
    from tests.test_sglang_graph_capture import READY
    from tests.test_sglang_record_consumers import PACK

    env, target, prepared, original, _ = world(tmp_path, monkeypatch, version)
    sealed = target.pop('startup_log_prefix')
    target_path, prepared_path = tmp_path / 'target.json', tmp_path / 'prepared.json'
    original_target = canonical_json(target)
    target_path.write_bytes(original_target)
    prepared_path.write_bytes(canonical_json(prepared))
    settings = {'target': str(target_path), 'prepared': str(prepared_path),
                'normal_graph_capture_only': True, OWNED_GRAPH_BOOT_LOG_OPTION: True}
    executor = build_executor('engine_sensor', 'kubernetes', {'engine_sensor': settings,
        '_kubernetes_target_sha256': sha256_hex(original_target)}, engine='sglang', version=version)
    reads = 0
    after_ready = READY.removesuffix('Z').encode() + b'.000000001Z later output\n'

    def runner(argv, **kwargs):
        nonlocal reads
        result = original(argv, **kwargs)
        if 'logs' in argv:
            reads += 1
            assert 30 < kwargs['timeout'] <= 150
            raw = result['stdout_bytes']
            if fault == 'boot-prefix-drift' and reads == 2:
                raw = raw.replace(b'elapsed=1.25', b'elapsed=1.26')
            if fault == 'no-boot-log':
                raw = b''
            result['stdout_bytes'] = raw + after_ready * reads
        return result

    executor.runner = runner
    check = PACK.checks['REQ-20']
    assert eligible(check, settings, executor, env=env)
    executor.prepared_declaration(check, env, {})
    executor.prepared_normal_graph_capture(check, env, {})
    assert reads == 0
    draft = executor.run(check, env, {}, None, tmp_path / 'work')
    summary = json.loads(draft.artifacts[0].path.read_bytes())
    assert summary['boot_prefix_basis'] == 'same_owned_pod_through_ready'
    assert target_path.read_bytes() == original_target
    assert draft.data_origin.value == 'EXAMPLE'
    assert draft.observations['engine_sensor_violation'].collected is False
    assert draft.observations['engine_sensor_full_scope'].value is False
    if fault is None:
        assert draft.status.value == 'COMPLETED' and reads == 2
        assert summary['fixed_boot_prefix'] == sealed
        assert summary['observation']['reported_capture_batch_sizes'] == [1, 2, 4]
        assert summary['observation']['actual_gpu_capture_verified'] is False
        assert summary['native_graph_collection']['projection']['capture_call_metadata_collected'] is True
    else:
        assert draft.status.value == 'ABORTED'
        assert summary['gap'] == 'GRAPH_REPORT_PREFIX_UNVERIFIED'
        assert summary['observation'] is None
