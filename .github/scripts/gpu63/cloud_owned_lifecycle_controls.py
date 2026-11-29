"""Run original owned LIF lifecycle trials and bounded REQ-12 normal controls."""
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
if check not in ('REQ-12', 'LIF-10', 'LIF-14') or side not in ('baseline', 'candidate'):
    raise ValueError('unsupported owned lifecycle check')
normal_scope = check == 'REQ-12'
PROFILER_MIDDLEWARE = 'guard_lifecycle_sensor.Middleware'


def termination_controls(files, evidence):
    artifacts = [item for item in (evidence or {}).get('artifacts', []) if item['name']=='probe_log.jsonl']
    if len(artifacts)!=1:
        return {'controls':[], 'diagnostic':'product probe log was not emitted as a unique artifact'}
    raw=files['artifacts/'+artifacts[0]['sha256']]
    rows=[item for item in map(json.loads,raw.splitlines()) if item.get('summary')]
    if len(rows)!=1:
        return {'controls':[], 'diagnostic':'product termination summary was not a unique record'}
    value=rows[0]
    fields=('case_id','outcome','started_at','finished_at','normal_shape_verified','expected_client_close',
            'intentional_client_close','client_close_ms','policy_window_verified','capture_complete')
    projected=[{key:r[key] for key in fields if key in r} for r in value.get('attempts',[])]
    native=value.get('native') or {}
    return {'controls':projected,'product_probe_log_sha256':artifacts[0]['sha256'],
            'original_native_session_sealed':native.get('sealed'),
            'native_recorded_files_covered':native.get('recorded_files_covered'),
            'product_scope_complete':value.get('whole_scope_complete'),
            'product_worker_gpu_release_verified':value.get('worker_gpu_release_verified'),
            'diagnostic_codes':value.get('diagnostic_codes',[])}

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
k=stock.KUBECONFIG
os.environ['KUBECONFIG']=str(k)
root=stock.RUN_ROOT/(check.lower().replace('-','')+'-live-'+uuid.uuid4().hex[:12])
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
    profiles={'LIF-10':{'baseline':25,'candidate':23},'LIF-14':{'baseline':30,'candidate':15}}
    profile_id=profiles.get(check,{'baseline':29,'candidate':12})[side]
    if check=='LIF-14':
        if policy.values[check]['profiler_case'] != 'normal':
            raise ValueError('only the normal profiler case is supported')
        result['required_profiler_worker_ranks']=[int(rank) for rank in policy.values[check]['profiler_required_ranks']]
        if result['required_profiler_worker_ranks']!=[0,1]:
            raise ValueError('the declared original profiler ranks differ')

    profile=f'vllm-native-lifecycle-metadata/{profile_id}'
    if not normal_scope:
        assets=root/'assets'
        prepared=prepare_assets(assets,stage/'main-tree',profile=profile)
        if load_prepared(assets/'manifest.json') != prepared:
            raise ValueError('prepared lifecycle manifest changed')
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
        if load_prepared(assets/'manifest.json') != prepared:
            raise ValueError('prepared lifecycle manifest changed')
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
    original_serving_args=tuple(c['args'])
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
        c['args'].extend(['--middleware',PROFILER_MIDDLEWARE,'--profiler-config',json.dumps({'profiler':'torch',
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
        if len(pods) != 2:
            raise ValueError('expected exactly one owned engine and probe')
        engine,=[p for p in pods if p['metadata']['labels'].get('app')=='serving-engine']
        probe_pod,=[p for p in pods if p['metadata']['name']==probe_name]
        bind={r:stock.inputs._binding(p,ns,r,stock.ROLE_LABELS[r]) for r,p in [('engine',engine),('probe',probe_pod)]}
        for r,p in [('engine',engine),('probe',probe_pod)]:
            observed=stock.verify_owned_pod(p,ns['metadata'],bind[r],run)
            if observed['restart_count'] != 0 or observed['image_reference'] != release['image']:
                raise ValueError('owned Pod generation or image changed')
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
    if device not in devices:
        raise ValueError('engine GPU differs from the verified host')
    version=stock.kube(k,*remote,'python3','-I','-S','-B','-c',stock.VERSION_PROGRAM,limit=128).decode().strip()
    if version != release['version']:
        raise ValueError('engine version differs from the selected release')
    if check=='LIF-14':
        i=engine['spec']['containers'][0]['args'].index('--middleware')
        if engine['spec']['containers'][0]['args'][i+1] != PROFILER_MIDDLEWARE:
            raise ValueError('owned profiler Pod lacks the prepared ASGI observer argument')
        program=('import hashlib,json,pathlib,sys; '
                 'argv=pathlib.Path("/proc/1/cmdline").read_bytes().rstrip(bytes([0])).split(bytes([0])); '
                 'pairs=list(zip(argv,argv[1:])); '
                 'p=pathlib.Path("/guard-lifecycle/guard_lifecycle_sensor.py"); '
                 'print(json.dumps({"middleware_cli_pairs":pairs.count((b"--middleware",sys.argv[1].encode())), '
                 '"cmdline_sha256":hashlib.sha256(bytes([0]).join(argv)).hexdigest(), '
                 '"installed_sensor_sha256":hashlib.sha256(p.read_bytes()).hexdigest()}))')
        receipt=json.loads(stock.kube(k,*remote,'python3','-I','-S','-B','-c',program,PROFILER_MIDDLEWARE,limit=2048,timeout=10))
        if receipt['middleware_cli_pairs']!=1 or receipt['installed_sensor_sha256']!=hashlib.sha256((assets/'guard_lifecycle_sensor.py').read_bytes()).hexdigest():
            raise ValueError('active profiler middleware command or installed byte identity mismatch')
        result['profiler_middleware_launch']={**receipt,'symbol':PROFILER_MIDDLEWARE,
            'pod_args_sha256':hashlib.sha256(json.dumps(engine['spec']['containers'][0]['args'],separators=(',',':')).encode()).hexdigest()}
    if check=='LIF-10':
        live_runner = stock.kube(k,*remote,'python3','-I','-S','-B','-c',
            'import os; print(int(os.environ.get("VLLM_USE_V2_MODEL_RUNNER") == "0"))',
            limit=32,timeout=10).decode().strip()
        admitted = [entry for entry in engine['spec']['containers'][0].get('env', [])
                    if entry['name'] == 'VLLM_USE_V2_MODEL_RUNNER']
        if (live_runner != '1' or admitted != [{'name': 'VLLM_USE_V2_MODEL_RUNNER', 'value': '0'}]
                or tuple(engine['spec']['containers'][0]['args']) != original_serving_args):
            raise ValueError('the live termination test does not have the original V1 launch')
        result['observed_vllm_use_v2_model_runner']=0
        result['runner_setting_observation'] = 'admitted_pod_and_bound_container_exec'
        result['binding_deadline_ms']=policy.values[check]['termination_max_delay_ms']
        result['original_product_executor_sha256']=hashlib.sha256((stock.UPDATE/'src/guard/executors/kubernetes_request_termination.py').read_bytes()).hexdigest()
        result['original_serving_args_sha256']=hashlib.sha256(json.dumps(original_serving_args,separators=(',',':')).encode()).hexdigest()
    env=stock.inputs.environment(meta,inventory=stock.MODEL_INVENTORY,gpu_model=gpu,driver=driver,observed_engine_version=version,external_platform='Linux x86_64')
    env=env.model_copy(update={'runtime':env.runtime.model_copy(update={'tp_size':1,'pp_size':1,'dp_size':1})}).seal()
    # This is a fresh isolated lab: actual ownership and network policies were verified.
    # The original stock-target results are retained in separate run roots.
    if ns['metadata']['labels'].get('byul.lab/owned') != 'true':
        raise ValueError('expected an owned namespace')
    stock.verify_network(k,run,serving=True)
    if not normal_scope:
        meta['lab_namespace_owner_label_required']=True
    result['run_scope']='owned-stock-normal-only' if normal_scope else 'owned-isolated-lab'
    target=stock.inputs.target(env,meta,ns,engine,probe,context=context,observed_engine_version=version)
    if snapshot()[3] != binding:
        raise ValueError('owned Pod binding changed')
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
        needs_audit = True
        if check=='LIF-10':
            from owned_termination_update import run_termination_update

            phase='original guard update single-owned termination'
            print(phase,flush=True)
            updated = run_termination_update(root, export, side, pack, env_path, target_path, assets/'manifest.json', result)
            result['original_seal_order']='before_followup_normal' if side=='candidate' else 'after_followup_normal'
            if updated is not None:
                files, evidence = updated
                result['stock_single_owned_termination'] = termination_controls(files, evidence)
                needs_audit = result['product_verification']['execution'] in (None,'NOT_RUN')
                if needs_audit:
                    saved = export/'native-cli'
                    saved.mkdir(mode=0o700)
                    for name in ('report.json', 'evidence.zip'):
                        (export/name).rename(saved/name)
                    result['native_cli_product_verification'] = result.pop('product_verification')
            result['fresh_stock_audit_required_after_cli_gate'] = needs_audit
        if needs_audit:
            phase='stock owned termination audit after CLI gate' if check=='LIF-10' else 'stock normal profiler audit'
            print(phase,flush=True)
            captured={'environment':env,'environment_path':env_path,'target_path':target_path}
            result['summary'] = seq.run_side(root, export, side, captured, pack, policy, prepared_path=assets/'manifest.json')
            docs,files,seals=load_documents(root)
            refs={kind:ref(docs[kind]) for kind in ('RPT','RES','EVD','ENV','PLAN') if kind in docs}
            selected,=[r['single'] for r in docs['RPT']['by_check'] if r['check_id']==check]
            if selected['result'] != refs.get('RES') or selected['evidence_ref'] != refs.get('EVD'):
                raise ValueError('result or evidence does not match the selected check')
            if 'EVD' in docs:
                if (docs['RES']['evidence'] != refs['EVD'] or docs['EVD']['environment'] != refs['ENV']
                    or docs['EVD']['plan'] != refs['PLAN']):
                    raise ValueError('evidence graph differs from the recorded environment or plan')
            if target['environment_ref'] != refs['ENV'] or target['kubernetes']['engine']['pod_uid'] != result['pod_uid']:
                raise ValueError('the evidence belongs to a different environment or Pod')
            evidence=docs.get('EVD') or {}
            selection=result['summary']['by_check'][check]
            result['product_verification']={**seals,'refs':refs,'execution':selection['execution_status'],
               'abort_reason':selection.get('abort_reason'),'security':(docs.get('RES') or {}).get('verdicts',{}).get('security'),
               'evidence_origin':evidence.get('data_origin'),'mode':docs['RPT']['mode'],'official':docs['RPT']['official']}
            if check=='LIF-10':
                result['stock_single_owned_termination']=termination_controls(files,evidence)
        if check=='LIF-14':
            from owned_profiler_projection import from_evidence

            result['owned_profiler_product_projection']=from_evidence(files,evidence)
            result['unobserved']=['full request-to-backend RPC attribution','broader profile or attacker-controlled diagnostics']
    if check=='LIF-10':
        # Keep the extra REQ-12 observation outside the product's fixed sequence and seal.
        phase='separate rank 17 ordinary client close and automatic-ID follow-up'
        try:
            if snapshot()[3] != binding:
                raise ValueError('owned Pod binding changed')
            program=Path(__file__).with_name('owned_lifecycle_controls_probe.py').read_text(encoding='utf-8')
            raw=stock.kube(k,'-n',run,'exec',probe_name,'-c','probe','--','python3','-I','-S','-B','-c',program,
                target['engine']['trusted_url'],engine['status']['podIP'],target['model_mapping']['served_model_name'],
                'after-close',limit=12000,timeout=25)
            if snapshot()[3] != binding:
                raise ValueError('owned Pod binding changed')
            result['rank17_autogenerated_followup']={**json.loads(raw),'pod_uid':result['pod_uid'],
                 'probe_pod_uid':result['probe_pod_uid'],'image_id':result['image_id'],
                 'same_pod_product_refs':result['product_verification']['refs'],
                 'scope':'separate normal HTTP observations after the product capture, with no engine-side late-output attribution'}
        except (RuntimeError, ValueError, OSError, AssertionError) as error:
            result['rank17_autogenerated_followup']={'diagnostic':stock.diagnostic(error)}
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
    if snapshot()[3] != binding:
        raise ValueError('owned Pod binding changed')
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
