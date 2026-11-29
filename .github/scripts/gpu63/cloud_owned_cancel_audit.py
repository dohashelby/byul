"""Capture only one owned client termination and the assigned native ID in each image."""
from datetime import timedelta
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import traceback
import uuid

from guard.collectors.lifecycle import load_prepared, prepare_assets
from guard.models import load_pack, utcnow
import sequential63 as seq
import stock_capture as stock
from owned_observer_keys import clear_staged_keys
from read_owned_cancel_prefix import project_prefix

side = os.environ['BYUL_SIDE']
check = os.environ['BYUL_CHECK']
if check != 'LIF-10' or side not in ('baseline', 'candidate'):
    raise ValueError('Only the owned LIF-10 termination window is supported')
BODY_SOURCE_PIN = {'baseline': 'c8abd8e4e14d99929d45a7ff3b2a74898269c5e2a7fa30b826623ee85e4ce813',
                   'candidate': 'd79601e4a053a7bacb0d6a23e273348435e4ab70c6a315dcccb2d428ed57d96b'}[side]
IDENTITY_OBSERVER = Path(__file__).with_name('owned_cancel_id_sensor.py').read_bytes()
IDENTITY_PROBE = Path(__file__).with_name('owned_cancel_probe.py').read_text(encoding='utf-8')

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
    executor=pack.checks[check].executor
    profile_id={'baseline':25,'candidate':23}[side]

    profile=f'vllm-native-lifecycle-metadata/{profile_id}'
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
    c['env'].extend([{'name':'PYTHONPATH','value':'/guard-lifecycle'},
                     {'name':'GUARD_LIFECYCLE_CONFIG','value':'/guard-lifecycle/settings.json'}])
    for name,src,dst,ro in [('lifecycle-assets',pod_assets,'/guard-lifecycle',True),('lifecycle-data',journal,'/guard-lifecycle/data',False)]:
        spec['volumes'].append({'name':name,'hostPath':{'path':str(src),'type':'Directory'}})
        c['volumeMounts'].append({'name':name,'mountPath':dst,'readOnly':ro})
    import secrets
    key=secrets.token_bytes(32)
    observer=root/'id-observer'
    secret_dir=root/'id-probe-owned-key'
    observed=root/'id-observations'
    for folder in (observer,secret_dir,observed):
        folder.mkdir(mode=0o755)
    observed.chmod(0o700)
    os.chown(observed,2000,0)
    for directory in (observer,secret_dir):
        file=directory/'secret.key'
        fd=os.open(file,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o400)
        try:
            os.write(fd,key)
        finally:
            os.close(fd)
        os.chown(file,2000,0)
    (observer/'usercustomize.py').write_bytes(IDENTITY_OBSERVER)
    (observer/'usercustomize.py').chmod(0o444)
    stock.save(observer,'config.json',{'input_processor_sha256':BODY_SOURCE_PIN,'session':prepared['session']})
    (observer/'config.json').chmod(0o444)
    next(entry for entry in c['env'] if entry['name']=='PYTHONPATH')['value']+=':/guard-byul-id'
    c['env'].append({'name':'BYUL_ID_POD_UID','valueFrom':{'fieldRef':{'fieldPath':'metadata.uid'}}})
    for n,host,destination,ro in (
        ('identity-observer',observer,'/guard-byul-id',True),
        ('identity-observations',observed,'/guard-byul-id-output',False),
    ):
        spec['volumes'].append({'name':n,'hostPath':{'path':str(host),'type':'Directory'}})
        c['volumeMounts'].append({'name':n,'mountPath':destination,'readOnly':ro})
    probe_spec=probe['spec']
    probe_spec.setdefault('volumes',[]).append({'name':'owned-id-key','hostPath':{'path':str(secret_dir),'type':'Directory'}})
    probe_spec['containers'][0].setdefault('volumeMounts',[]).append({
        'name':'owned-id-key','mountPath':'/guard-byul-id-probe','readOnly':True})
    result['observer_sha256']=hashlib.sha256(IDENTITY_OBSERVER).hexdigest()
    result['boundary_input_processor_source_sha256']=BODY_SOURCE_PIN
    result['observer_session']=prepared['session']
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
    env=stock.inputs.environment(meta,inventory=stock.MODEL_INVENTORY,gpu_model=gpu,driver=driver,observed_engine_version=version,external_platform='Linux x86_64')
    env=env.model_copy(update={'runtime':env.runtime.model_copy(update={'tp_size':1,'pp_size':1,'dp_size':1})}).seal()
    # This is a fresh isolated lab: actual ownership and network policies were verified.
    # The original stock-target results are retained in separate run roots.
    if ns['metadata']['labels'].get('byul.lab/owned') != 'true':
        raise ValueError('expected an owned namespace')
    stock.verify_network(k,run,serving=True)
    meta['lab_namespace_owner_label_required']=True
    result['run_scope']='owned-isolated-lab'
    target=stock.inputs.target(env,meta,ns,engine,probe,context=context,observed_engine_version=version)
    if snapshot()[3] != binding:
        raise ValueError('owned Pod binding changed')
    env_path=stock.save(export,'environment.json',env.model_dump(mode='json'))
    target_path=stock.save(export,'target.json',target)
    import hmac
    phase='one-owned-http-request'
    print(phase,flush=True)
    url=target['engine']['trusted_url']
    if snapshot()[3] != binding:
        raise ValueError('owned Pod binding changed')
    ctrl=stock.kube(k,'-n',run,'exec',probe_name,'-c','probe','--','python3','-I','-S','-B','-c',IDENTITY_PROBE,
                   url,engine['status']['podIP'],target['model_mapping']['served_model_name'],limit=8192,timeout=24)
    result['connection']=json.loads(ctrl)
    wait=policy.values[check]['termination_max_delay_ms']
    if type(wait) is not int or not 0 <= wait <= 5000:
        raise ValueError('owned cancellation wait must be within the reviewed bound')
    result['declared_termination_wait_ms']=wait
    import time
    time.sleep(wait/1000)
    phase='seal-owned-observation'
    stock.kube(k,*remote,'python3','-I','-S','-B','/guard-lifecycle/guard_lifecycle_sensor.py','--seal',
               limit=8192,timeout=18)
    time.sleep(0.4)
    if snapshot()[3] != binding:
        raise ValueError('owned Pod binding changed')
    result['observer_loader']=[json.loads(line) for f in sorted(observed.glob('loader-*.jsonl'))
                               for line in f.read_bytes().splitlines()]
    map_path=observed/'pair.jsonl'
    pairs=[json.loads(line) for line in map_path.read_bytes().splitlines()] if map_path.is_file() else []
    result['observed_id_pairs']=pairs
    if len(pairs)==1:
        pair=pairs[0]
        expected=result['connection']['http_request_session_hash']
        if pair['pod_uid'] != result['pod_uid'] or pair['session'] != prepared['session']:
            raise ValueError('cancellation pair belongs to a different Pod or session')
        result['http_request_digest_matches_client']=pair['http_request_session_hash']==expected
        result['observer_pair_recordsha256']=hashlib.sha256(map_path.read_bytes()).hexdigest()
        native=pair['internal_request_session_hash']
        def matched(ref):
            if not isinstance(ref,str) or re.fullmatch('[a-f0-9]{64}',ref) is None:
                return False
            return hmac.compare_digest(hmac.new(key,b'byul-lif10-id-pair/1\0internal\0'+bytes.fromhex(ref),
                                                hashlib.sha256).hexdigest(),native)

        settings_sha=hashlib.sha256((assets/'settings.json').read_bytes()).hexdigest()
        sensor_sha=hashlib.sha256((assets/'guard_lifecycle_sensor.py').read_bytes()).hexdigest()
        scopes={'InputProcessor.assign_request_id','AsyncLLM.abort','OutputProcessor.abort_requests',
                'EngineCore.abort_requests','Scheduler.finish_requests','Scheduler._free_request_blocks',
                'KVCacheManager.free','BlockPool.free_blocks','InputBatch.remove_request'}
        captures=[]
        events=[]
        ref_checks=[]
        for f in sorted(session_dir.glob('pid-*.jsonl')):
            raw=f.read_bytes()
            rows=[]
            previous='0'*64
            consistent=True
            for number,line in enumerate(raw.splitlines(keepends=True)):
                row=json.loads(line)
                consistent &= row['seq']==number and row['previous_sha256']==previous
                previous=hashlib.sha256(line).hexdigest()
                rows.append(row)
            if not rows:
                continue
            start=rows[0]['payload']
            pinfo=start.get('context',{})
            sealed=(consistent and rows[0]['event']=='START' and rows[-1]['event']=='END'
                    and rows[-1]['payload'].get('reason')=='SEALED' and start.get('session')==prepared['session']
                    and start.get('settings_sha256')==settings_sha and start.get('sensor_sha256')==sensor_sha)
            captures.append({'pid':pinfo.get('pid'),'start_ticks':pinfo.get('start_ticks'),
                             'sha256':hashlib.sha256(raw).hexdigest(),'valid_sealed_chain':sealed})
            if not sealed:
                continue
            prior_pool={}
            for row in rows:
                obj=row['payload']
                point,step=obj.get('point'),obj.get('phase')
                if row['event']!='NATIVE' or point not in scopes:
                    continue
                match_rows=[a for a in obj.get('requests',[]) if matched(a.get('request_sha256'))]
                event={'pid':pinfo.get('pid'),'start_ticks':pinfo.get('start_ticks'),'time_namespace':pinfo.get('time_namespace'),
                       'point':point,'phase':step,'seq':row['seq'],'monotonic_ns':row['monotonic_ns'],
                       'source_sha256':obj.get('source_sha256')}
                if match_rows:
                    events.append({**event,'request_states':[{field:value for field,value in rec.items()
                                                              if field!='request_sha256'} for rec in match_rows],
                                   'owned_block_counts':[
                                       len(a['block_sha256']) for a in obj.get('metadata',{}).get('ownership',{}).get('groups',[])
                                       if matched(a.get('request_sha256'))]})
                if point=='BlockPool.free_blocks':
                    pool=obj.get('metadata',{}).get('pool') or {}
                    pool_id=pool.get('pool_sha256')
                    if not pool.get('complete') or pool_id is None:
                        continue
                    seen={b['block_sha256']:b['ref_count'] for b in pool.get('blocks',[])
                          if any(matched(r) for r in b.get('observed_request_sha256',[])) and type(b.get('ref_count')) is int}
                    if step=='CALL':
                        prior_pool[pool_id]=(event,seen)
                    elif step=='RETURN':
                        prior=prior_pool.pop(pool_id,None)
                        known_chain=any(x.get('point')=='KVCacheManager.free' and any(matched(r) for r in x.get('request_sha256',[]))
                                        for x in obj.get('call_chain',[]))
                        if prior and known_chain:
                            changes=[{'before':prior[1][k],'after':seen[k]} for k in prior[1].keys() & seen.keys()]
                            if changes:
                                ref_checks.append({'entry':prior[0],'return':event,'changes':changes})
        result['journal_seals']=captures
        result['assigned_id_native_events']=events
        result['kv_reference_changes_for_assigned_id']=ref_checks
        projected = stock.save(export, 'cancel-prefix.json', project_prefix(root, result, key))
        result['cancel_prefix_sha256'] = hashlib.sha256(projected.read_bytes()).hexdigest()
    result['scope']='one-owned-SSE-lifecycle-supplement'
    result['product_run']=False
except Exception as error:
    result['failure']={'phase':phase,'type':type(error).__name__,'message':stock.diagnostic(error),
                       'frames':[f'{Path(f.filename).name}:{f.lineno}:{f.name}' for f in traceback.extract_tb(error.__traceback__)]}
finally:
    result['phase']=phase
    result['finished_at']=utcnow().isoformat()
    try:
        result['cleanup'] = stock.cleanup_namespaces(k, namespaces)
    except (OSError, RuntimeError, ValueError) as error:
        result['cleanup'] = {owned: 'owned_namespace_cleanup_unverified' for owned in namespaces}
        result['cleanup_diagnostic'] = stock.diagnostic(error)
    finally:
        result['unremoved_staged_keys'] = clear_staged_keys(root, check)
    stock.save(export,'live-result.json',result)
    print(json.dumps(result),flush=True)

if 'failure' in result or result['unremoved_staged_keys'] or set(result['cleanup'].values()) != {'owned_namespace_removed'}:
    raise SystemExit(4)
