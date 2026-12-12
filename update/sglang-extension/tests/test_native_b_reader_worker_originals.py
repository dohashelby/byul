"""Owned EXAMPLE originals -> unchanged Guard; no native/parser/model trial.

Positive body/transport metadata remain typed fixtures. Absent-native output
is emitted by the actual producer. No fixture is field or policy approval.
"""
from copy import deepcopy
import json,os,tempfile
from pathlib import Path
import pytest
from guard.models import canonical_json,sha256_hex,load_pack,ExecStatus
from guard_sglang.native_b import reader_worker_originals as subject,reader_trials,live,supply,recording,original_inputs
from test_native_b_reader_originals import originals,replace,POL
from test_native_b_reader_worker_collection import original_world,wrapped
from test_native_b_collection import packet as native_packet,template
from test_native_b_live import asset_template


def full_envelope(receipt,raw,envref):
    recipe=live.live_capture_contract(receipt,reader_template=template(),asset_inventory_template=asset_template(),
        environment_ref=envref,target_sha256='b'*64,binding_sha256='c'*64,data_origin='EXAMPLE')
    source={'schema':'guard-sglang-installed-image-inventory/1','packages':{'sglang':[receipt['version']]},
        'sources':[{'path':p,'size':m['size'],'sha256':m['sha256'],'status':'READ'}
            for p,m in recipe['source_inventory']['source_profile']['sources'].items()],
        'runtime_qualified':False,'engine_started':False,'gpu_execution':False,'diagnostics':[]}
    assets={'schema':live.ASSET_SCHEMA,'assets':{n:{**m,'mount_readonly':True}
        for n,m in recipe['expected']['expected_assets'].items()},'mountinfo_sha256':'e'*64,'producer_authenticated':False}
    p=native_packet(receipt,raw,receipt['slot']);end=max(json.loads(x)['monotonic_ns'] for x in raw.splitlines())
    c=json.loads(raw.splitlines()[0])['payload']['context']
    p['reader_context']={**c,'pid':c['pid']+1,'start_ticks':c['start_ticks']+1};p['directory_identity'][2]=c['uid']
    p['files'][0].update(name=f"pid-{c['pid']}-{c['start_ticks']}.jsonl",context_before=deepcopy(c),context_after=deepcopy(c))
    p['files'][0]['identity'][2]=c['uid'];p.update(started_ns=end+1,finished_ns=end+100)
    return {'schema':'guard-sglang-live-native-envelope/1','environment_ref':envref,'target_sha256':'b'*64,
        'receipt_sha256':recipe['expected']['receipt_sha256'],'binding_before_sha256':'c'*64,'binding_after_sha256':'c'*64,
        'reader_source_sha256':recipe['frame']['reader_source_sha256'],
        'source_inventory_reader_sha256':recipe['source_inventory']['reader_source_sha256'],
        'asset_inventory_reader_sha256':recipe['asset_inventory']['reader_source_sha256'],
        'source_before':source,'source_after':deepcopy(source),'assets_before':assets,'assets_after':deepcopy(assets),
        'packet':p,'transport_report':{'capture_complete':True,'collection_gap':False,'cleanup_errors':[]}}


def prepared(tmp_path,monkeypatch,version,*,complete=True):
    from tests.builders import environment
    from guard_sglang.native_b.startup_inputs import MODEL,REVISION
    env=environment(engine={'name':'sglang','version':version},model={'id':MODEL,'revision':REVISION})
    envref=env.ref().model_dump(mode='json')
    args,normal,c,_=originals(monkeypatch,version,envref=envref)
    # Intercept only the owned wrapper fixture's original bytes before it
    # returns an assessment. The production consumer receives bytes only.
    captured=[];parse=recording.parse_recording
    def keep(raw,receipt):captured.append((raw,receipt));return parse(raw,receipt)
    monkeypatch.setattr(recording,'parse_recording',keep)
    cfg,file,dep,d=original_world(tmp_path,monkeypatch,version)
    monkeypatch.setattr(recording,'parse_recording',parse)
    raw,receipt=captured[-1];assert receipt==d['receipt']
    # Current caller's ENV is explicit; these are newly generated EXAMPLE
    # fixtures, never modifications to retained evidence or another attempt.
    dc=d['config'];dc['artifact_config']['environment_sha256']=envref['sha256']
    de=d['envelope'];de['packet']['artifact_packet']['environment_sha256']=envref['sha256']
    de['packet']['input_sha256']=de['config_sha256']=sha256_hex(canonical_json(dc))
    export=json.loads(dep);export.update(input_sha256=de['config_sha256'],packet=de['packet'])
    dep=collection_canonical(export)+b'\n'
    cfg['header_config']=c;cfg['watch']['environment_sha256']=envref['sha256']
    cfg['dependency_config_sha256']=sha256_hex(canonical_json(dc))
    value=json.loads(__import__('base64').b64decode(file['packet']['original_base64']))
    value.update(header_config_sha256=sha256_hex(collection_canonical(c)),
        dependency_config_sha256=cfg['dependency_config_sha256'],dependency_export_sha256=sha256_hex(dep))
    value['packet'].update({k:deepcopy(c[k]) for k in ('session','environment_ref')})
    if not complete:
        actual=reader_trials.run_header_trials(c,None,actual_package_version=c['package_version'],context_reader=lambda:None)
        value.update(started_ns=actual['started_ns']-1,finished_ns=actual['finished_ns']+1,packet=actual)
    identity=file['packet']['actor_before'];file=wrapped(cfg,value,identity)
    source_profile=supply.release(version)
    # Both source inventories now describe the one explicit EXAMPLE profile;
    # bytes of the primary retained reader recording itself stay unchanged.
    for side in ('source_before','source_after'):
        normal[side]['sources']=[{'path':p,'size':m['size'],'sha256':m['sha256'],'status':'READ'}
            for p,m in source_profile['sources'].items()]
    replace(args,'envelope',normal)
    args={k:v for k,v in args.items() if not k.startswith(('trial_config_','trial_envelope_'))}
    for n,v in [('worker_file_config',cfg),('worker_file_envelope',file),('dependency_config',dc),
        ('dependency_envelope',de),('dependency_receipt',receipt),('dependency_native_envelope',full_envelope(receipt,raw,envref))]:replace(args,n,v)
    args.update(dependency_export_raw=dep,dependency_export_sha256=sha256_hex(dep))
    args.update(policy_values_sha256=sha256_hex(canonical_json(POL)),expected_extension_sha256=c['extension_sha256'],expected_package_version=c['package_version'])
    pack=load_pack(Path(__file__).resolve().parents[2]/'packs/PACK-BASELINE')
    return env,args,pack


def collection_canonical(value):
    from guard_sglang.native_b.reader_worker_file import canonical
    return canonical(value)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('complete',[False,True])
def test_all_originals_factory_and_existing_Guard_path_keep_exact_provenance_and_partial_scope(version,complete,tmp_path,monkeypatch):
    from tests.builders import policy,T0
    from guard.models import Evidence
    from guard.executors.base import DraftArtifact
    from guard.store import Store
    from guard.core.select import select
    from guard.core.run import _normalize
    from guard.core.judge import judge_plan
    from guard.core.report import build_report
    env,args,pack=prepared(tmp_path,monkeypatch,version,complete=complete)
    executor=subject.WorkerReaderOriginalExecutor(**args);check=pack.checks['SUP-12']
    result=executor.prepare(check,env,POL)
    assert result['worker_original_join']['same_sealed_worker_operation_and_file_correspondence_verified']
    assert result['header_capture']['native_header_controls_observed']==complete
    assert not result['whole_check_verified'] and not result['observations']['supply_boot_normal_verified']['collected']
    public,private=executor._payloads(result)
    restored=original_inputs.make_original_executor(kind='worker_reader',manifest_sha256=sha256_hex(public[executor.artifact_name]),
        payloads={**public,**private},environment_ref=args['environment_ref'],target_sha256=args['target_sha256'],
        binding_sha256=args['binding_sha256'],capture_attempt_sha256=args['capture_attempt_sha256'],
        policy_values_sha256=args['policy_values_sha256'],expected_extension_sha256=args['expected_extension_sha256'],
        expected_package_version=args['expected_package_version'])
    assert restored.inputs==args and restored.prepare(check,env,POL)==result
    manifest=json.loads(public[executor.artifact_name]);assert {n+'_raw' for n in subject.PAIRS}<=set(manifest['originals'])
    with tempfile.TemporaryDirectory(prefix='byul-b115-private-') as directory:
        draft=restored.run(check,env,POL,None,Path(directory)/'draft')
        assert draft.config['originals_persisted']==(os.name=='posix')
    # IO calibration only for stock Guard normalization/store/report on both
    # platforms; production private writer modes are separately checked above.
    def save(result,workdir):
        public,private=restored._payloads(result);Path(workdir).mkdir(exist_ok=True);out=[]
        for n,raw in {**public,**private}.items():
            p=Path(workdir)/n;p.write_bytes(raw);out.append(DraftArtifact(name=n,path=p,collector='EXAMPLE-B115-IO-calibration'))
        return out
    monkeypatch.setattr(restored,'_persist',save)
    pol=policy(pack.ref(),scope={'include':['SUP-12'],'exclude':[]},values={'SUP-12':POL})
    store=Store(tmp_path/'store');store.put(env);store.put(pol);plan=select(pack,[env],pol);store.put(plan)
    draft=restored.run(check,env,POL,None,tmp_path/'draft');assert draft.status==ExecStatus.ABORTED
    artifacts=[]
    for item in draft.artifacts:
        a=store.put_artifact(item.path.read_bytes());artifacts.append({'name':item.name,'path':a.path,'sha256':a.sha256,'bytes':a.bytes,'collector':item.collector,'collected_at':T0})
    ev=Evidence(id='EVD-B115-'+version.replace('.',''),created_at=T0,data_origin=draft.data_origin,plan=plan.ref(),
        check_id='SUP-12',side='single',environment=env.ref(),execution={'status':draft.status,'abort_reason':draft.abort_reason},
        artifacts=artifacts,**_normalize(check,draft)).seal();store.put(ev)
    assert ev.observations['supply_boot_sessions'].value[-1]['trial_record_is_not_normal_model_session']
    judged=judge_plan(store,pack,plan,T0,evidence=[ev]);report=build_report(store,pack,plan,T0,evidence=[ev],judged=judged)
    assert report.hash_ok() and ev.hash_ok() and ev.ref() in report.inputs_manifest
    assert judged[0].verdicts.security.value!='PASS' and 'CONFIRMED_VIOLATION' not in judged[0].security_failure_tags


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('missing',['file','dependency-source'])
def test_missing_export_or_source_never_gets_a_fabricated_trial_or_discards_other_originals(version,missing,tmp_path,monkeypatch):
    env,args,pack=prepared(tmp_path,monkeypatch,version)
    if missing=='file':
        e=json.loads(args['worker_file_envelope_raw']);e['packet'].update(original_base64=None,original_bytes=None,original_sha256=None,
            last_stage='private_file',gaps=['private_header_export_collection_unverified']);replace(args,'worker_file_envelope',e)
    else:
        e=json.loads(args['dependency_native_envelope_raw']);e['source_after']['sources'][0]['sha256']='0'*64;replace(args,'dependency_native_envelope',e)
    executor=subject.WorkerReaderOriginalExecutor(**args);result=executor.prepare(pack.checks['SUP-12'],env,POL)
    assert result['header_capture'] is None and result['collection_gaps']
    assert not result['worker_original_join']['same_sealed_worker_operation_and_file_correspondence_verified']
    public,private=executor._payloads(result);manifest=json.loads(public[executor.artifact_name])
    for n in ('worker_file_envelope','dependency_export','dependency_envelope'):
        assert manifest['originals'][n+'_raw']['sha256']==args[n+'_sha256']
    assert not result['whole_check_verified'] and not result['observations']['supply_boot_complete']['value']


@pytest.mark.parametrize('damage',['hash','scope','policy','native','extra','config-list'])
def test_original_and_current_selection_boundaries_fail_without_inference(damage,tmp_path,monkeypatch):
    env,args,pack=prepared(tmp_path,monkeypatch,'0.5.23');values=deepcopy(POL)
    if damage=='hash':args['worker_file_envelope_sha256']='0'*64
    elif damage=='scope':args['capture_attempt_sha256']='0'*64
    elif damage=='policy':values['supply_allowed_readers']=[]
    elif damage=='native':args['expected_extension_sha256']='0'*64
    elif damage=='extra':args['saved_assessment']={}
    else:replace(args,'worker_file_config',[])
    with pytest.raises(ValueError):subject.WorkerReaderOriginalExecutor(**args).prepare(pack.checks['SUP-12'],env,values)
