"""Run bounded REQ-12 normal controls or the original owned LIF-14 normal profiler audit."""
from datetime import timedelta
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import time
import traceback
import uuid

from guard.collectors.lifecycle import load_prepared, prepare_assets
from guard.models import load_pack, utcnow
from owned_stream_result import load_documents, ref
import sequential63 as seq
import stock_capture as stock

side = os.environ['BYUL_SIDE']
check = os.environ['BYUL_CHECK']
if check not in ('REQ-12', 'LIF-14') or side not in ('baseline', 'candidate'):
    raise ValueError('unsupported owned lifecycle check')
normal_scope = check == 'REQ-12'

def profile_trace_metadata(trace):
    import gzip
    first={p:p.stat() for p in trace.rglob('*') if p.is_file() and not p.is_symlink()}
    time.sleep(0.5)
    rows=[]
    for path, before in sorted(first.items()):
        current=path.stat()
        stable=(before.st_ino,before.st_size,before.st_mtime_ns)==(current.st_ino,current.st_size,current.st_mtime_ns)
        first_json_byte=None
        if path.suffix=='.gz':
            try:
                with gzip.open(path,'rb') as content:
                    first_json_byte=content.read(64).lstrip()[:1] in (b'{',b'[')
            except (OSError,EOFError):
                first_json_byte=False
        rows.append({'filename_sha256':hashlib.sha256(path.name.encode()).hexdigest(),
                     'size':current.st_size,'mtime_utc_ns':current.st_mtime_ns,'stable_between_snapshots':stable,
                     'gzip_json_prefix_verified':first_json_byte,'trace_pid':int(m[1]) if (m:=re.search(r'\.([0-9]+)\.[0-9]+\.pt\.trace\.json',path.name)) else None})
    return rows


stage=Path(os.environ['BYUL_STAGE'])
model=Path(os.environ['BYUL_VERIFIED_RESIDENT_MODEL'])
k=Path('/etc/kubernetes/admin.conf')
os.environ['KUBECONFIG']=str(k)
root=Path('/srv/byul-a')/(check.lower().replace('-','')+'-live-'+uuid.uuid4().hex[:12])
root.mkdir(mode=0o700)
export=root/'export'
export.mkdir(mode=0o700)
print('run root',root,flush=True)
run=root.name
namespaces={}
phase='input'
result={'side':side,'check':check,'phase':phase,'build':OWNED_SOURCE_SHA256}
try:
    approved,releases=stock.preflight(stage/'model-reference.json')
    release=releases[side]
    result.update(version=release['version'],image=release['image'],model=stock.MODEL)
    stock.require_model(root,model,approved)
    context,devices=stock.verify_host(k,releases)
    pack=load_pack(stock.UPDATE/'packs/PACK-BASELINE')
    policy=seq.policy(pack,utcnow()+timedelta(minutes=35),requested=[check])
    stock.save(export,'declared-policy.json',policy.model_dump(mode='json'))
    phase='prepare-assets'
    print(phase,flush=True)
    executor=pack.checks[check].executor
    profiles={'LIF-10':{'baseline':25,'candidate':23},'LIF-14':{'baseline':30,'candidate':15}}
    profile_id=profiles.get(check,{'baseline':29,'candidate':12})[side]
    if check=='LIF-14':
        assert policy.values[check]['profiler_case']=='normal'

    profile=f'vllm-native-lifecycle-metadata/{profile_id}'
    if not normal_scope:
        assets=root/'assets'
        prepared=prepare_assets(assets,stage/'main-tree',profile=profile)
        assert load_prepared(assets/'manifest.json')==prepared
        pod_assets=root/'pod-assets'
        shutil.copytree(assets,pod_assets)
        pod_assets.chmod(0o755)
        (pod_assets/'data').mkdir(mode=0o755)
        for asset in pod_assets.iterdir():
            if asset.is_file():
                os.chown(asset,2000,0)
                asset.chmod(0o600 if asset.name=='request-binding-key.json' else 0o444)
        journal=root/'native-data'
        journal.mkdir(mode=0o755)
        session_dir=journal/prepared['session']
        session_dir.mkdir(mode=0o700)
        os.chown(session_dir,2000,0)
        assert load_prepared(assets/'manifest.json')==prepared
        result['prepared_profile']=profile
        result['prepared_sha256']=hashlib.sha256((assets/'manifest.json').read_bytes()).hexdigest()
    meta,deploy,probe,cache=stock.render_side(root,run,release,model)
    cache.mkdir(mode=0o700,parents=True)
    os.chown(cache,2000,0)
    (cache/'home').mkdir(mode=0o700)
    os.chown(cache/'home',2000,0)
    spec=deploy['spec']['template']['spec']
    spec['runtimeClassName']='nvidia'
    c=spec['containers'][0]
    if not normal_scope:
        c['env'].extend([{'name':'PYTHONPATH','value':'/guard-lifecycle'},
                         {'name':'GUARD_LIFECYCLE_CONFIG','value':'/guard-lifecycle/settings.json'}])
        for name,src,dst,ro in [('lifecycle-assets',pod_assets,'/guard-lifecycle',True),('lifecycle-data',journal,'/guard-lifecycle/data',False)]:
            spec['volumes'].append({'name':name,'hostPath':{'path':str(src),'type':'Directory'}})
            c['volumeMounts'].append({'name':name,'mountPath':dst,'readOnly':ro})
    if check=='LIF-14':
        trace=root/'profiler-traces'
        trace.mkdir(mode=0o700)
        os.chown(trace,2000,0)
        spec['volumes'].append({'name':'profiler-trace','hostPath':{'path':str(trace),'type':'Directory'}})
        c['volumeMounts'].append({'name':'profiler-trace','mountPath':'/guard-profiler-traces','readOnly':False})
        c['args'].extend(['--profiler-config',json.dumps({'profiler':'torch',
            'torch_profiler_dir':'/guard-profiler-traces/'+prepared['session'],
            'torch_profiler_with_stack':False,'ignore_frontend':True},separators=(',',':'))])
        meta['launch']['argv']=list(c['args'])
    ns=stock.create(k,{'apiVersion':'v1','kind':'Namespace','metadata':{'name':run,'labels':{'byul.lab/owned':'true',stock.LABEL:run,'guard.run':run}}})
    uid=ns['metadata']['uid']
    namespaces[run]=uid
    stock.default_service_account(k,run,uid,wait=True)
    for name,ps in stock.fixed_network_policies(run,serving=True).items():
        stock.add_network_policy(k,run,name,ps)
    stock.verify_network(k,run,serving=True)
    phase='start-engine'
    print(phase,flush=True)
    stock.create(k,deploy)
    stock.create(k,probe)
    stock.kube(k,'-n',run,'rollout','status','deployment/serving-engine','--timeout=420s',timeout=425)
    probe_name=probe['metadata']['name']
    stock.kube(k,'-n',run,'wait','--for=condition=Ready',f'pod/{probe_name}','--timeout=50s',timeout=55)
    def snapshot():
        ns=stock.owned_namespace(k,run,uid)
        pods=stock.read(k,'-n',run,'get','pods')['items']
        assert len(pods)==2
        engine,=[p for p in pods if p['metadata']['labels'].get('app')=='serving-engine']
        probe_pod,=[p for p in pods if p['metadata']['name']==probe_name]
        bind={r:stock.inputs._binding(p,ns,r,stock.ROLE_LABELS[r]) for r,p in [('engine',engine),('probe',probe_pod)]}
        for r,p in [('engine',engine),('probe',probe_pod)]:
            observed=stock.verify_owned_pod(p,ns['metadata'],bind[r],run)
            assert observed['restart_count']==0 and observed['image_reference']==release['image']
        return ns,engine,probe_pod,bind
    phase='target-binding'
    ns,engine,probe,binding=snapshot()
    result['pod_uid']=engine['metadata']['uid']
    result['probe_pod_uid']=probe['metadata']['uid']
    result['runtime_class_name']=engine['spec']['runtimeClassName']
    result['image_id']=engine['status']['containerStatuses'][0]['imageID']
    result['ready_pod']={r:next((c['status']=='True' for c in p['status'].get('conditions',[]) if c['type']=='Ready'),False) for r,p in (('engine',engine),('probe',probe))}
    result['model_revision']=stock.REVISION
    result['model_inventory_sha256']=stock.MODEL_INVENTORY
    remote=('-n',run,'exec',engine['metadata']['name'],'-c','engine','--')
    device,gpu,driver=stock.gpu_rows(stock.kube(k,*remote,*stock.GPU_QUERY,limit=2048))[0]
    assert device in devices
    version=stock.kube(k,*remote,'python3','-I','-S','-B','-c',stock.VERSION_PROGRAM,limit=128).decode().strip()
    assert version==release['version']
    env=stock.inputs.environment(meta,inventory=stock.MODEL_INVENTORY,gpu_model=gpu,driver=driver,observed_engine_version=version,external_platform='Linux x86_64')
    env=env.model_copy(update={'runtime':env.runtime.model_copy(update={'tp_size':1,'pp_size':1,'dp_size':1})}).seal()
    # This is a fresh isolated lab: actual ownership and network policies were verified.
    # The original stock-target results are retained in separate run roots.
    assert ns['metadata']['labels'].get('byul.lab/owned')=='true'
    stock.verify_network(k,run,serving=True)
    if not normal_scope:
        meta['lab_namespace_owner_label_required']=True
    result['run_scope']='owned-stock-normal-only' if normal_scope else 'owned-isolated-lab'
    target=stock.inputs.target(env,meta,ns,engine,probe,context=context,observed_engine_version=version)
    assert snapshot()[3]==binding
    env_path=stock.save(export,'environment.json',env.model_dump(mode='json'))
    target_path=stock.save(export,'target.json',target)
    if check=='REQ-12':
        phase='two unique owned normal completion controls'
        print(phase,flush=True)
        program=Path(__file__).with_name('owned_lifecycle_controls_probe.py').read_text(encoding='utf-8')
        raw=stock.kube(k,'-n',run,'exec',probe_name,'-c','probe','--','python3','-I','-S','-B','-c',program,
           target['engine']['trusted_url'],engine['status']['podIP'],target['model_mapping']['served_model_name'],limit=8192,timeout=24)
        result['own_normal_controls']=json.loads(raw)
        result['product_execution']=False
        result['unobserved']=['same-ID replacement security branch','cross-request release and attribution']
    else:
        phase='stock normal profiler audit'
        print(phase,flush=True)
        captured={'environment':env,'environment_path':env_path,'target_path':target_path}
        configuration=seq.configuration
        def configured(*args,**kwargs):
            supplied=configuration(*args,**kwargs)
            supplied[executor]['prepared']=str(assets/'manifest.json')
            return supplied
        seq.configuration=configured
        try:
            result['summary']=seq.run_side(root,export,side,captured,pack,policy)
        finally:
            seq.configuration=configuration
        docs,files,seals=load_documents(root)
        refs={kind:ref(docs[kind]) for kind in ('RPT','RES','EVD','ENV','PLAN')}
        selected,=[r['single'] for r in docs['RPT']['by_check'] if r['check_id']==check]
        assert selected['result']==refs['RES'] and selected['evidence_ref']==refs['EVD']
        assert docs['RES']['evidence']==refs['EVD'] and docs['EVD']['environment']==refs['ENV'] and docs['EVD']['plan']==refs['PLAN']
        assert target['environment_ref']==refs['ENV'] and target['kubernetes']['engine']['pod_uid']==result['pod_uid']
        result['product_verification']={**seals,'refs':refs,'execution':docs['EVD']['execution']['status'],
           'security':docs['RES']['verdicts']['security'],'evidence_origin':docs['EVD']['data_origin']}
        result['unobserved']=['full request-to-backend RPC attribution','broader profile or attacker-controlled diagnostics']
    if check=='LIF-14':
        try:
            trace_rows=profile_trace_metadata(trace)
            logs=stock.kube(k,'-n',run,'logs',engine['metadata']['name'],'-c','engine','--timestamps','--tail=250',
                           limit=192000).decode('utf-8',errors='replace')
            patterns={'front_end_profile_start':r'Starting (?:the )?profiler|Profiler started',
                      'front_end_profile_stop':r'Stopping (?:the )?profiler|Profiler stopped',
                      'worker_profiler_start':r'Worker.*(?:profiling started|start.*profiler)',
                      'worker_profiler_stop':r'Worker.*(?:profiling stopped|stop.*profiler)',
                      'trace_written':r'Trace.*(?:saved|wrote|written)|Saving.*trace'}
            markers={name:[line.split(' ',1)[0] for line in logs.splitlines() if re.search(pattern,line,re.I)]
                     for name,pattern in patterns.items()}
            stock.save(export,'supplemental-profiler.json',{'owned_trace_files':trace_rows,'log_markers_utc':markers})
            result['supplemental_profiler_sha256']=hashlib.sha256((export/'supplemental-profiler.json').read_bytes()).hexdigest()
        except Exception as error:
            result['supplemental_profiler_error']=stock.diagnostic(error)
    assert snapshot()[3]==binding
except Exception as error:
    result['failure']={'phase':phase,'type':type(error).__name__,'message':stock.diagnostic(error),
                       'frames':[f'{Path(f.filename).name}:{f.lineno}:{f.name}' for f in traceback.extract_tb(error.__traceback__)]}
finally:
    result['phase']=phase
    result['finished_at']=utcnow().isoformat()
    result['cleanup']=stock.cleanup_namespaces(k,namespaces) if namespaces else {}
    stock.save(export,'live-result.json',result)
    print(json.dumps(result),flush=True)

if 'failure' in result or set(result['cleanup'].values())!={'owned_namespace_removed'}:
    raise SystemExit(4)
