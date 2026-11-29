"""Bounded observations on a fresh and isolated deployment of one pinned image."""
import hashlib
import json
import os
import re
import uuid
from datetime import timedelta
from pathlib import Path

from guard.models import load_pack, utcnow
import sequential63 as seq
import stock_capture as stock
from owned_rank_policy_inputs import decisions, gateway_source, validate_copy_receipt
from owned_rank_product_scope import bound_inputs, run_normal, declared_rank_prerequisites


source = Path(__file__).resolve().parent
BYUL_GROUP = OWNED_GROUP
BYUL_GROUP_CLIENT = (source/'owned_rank_group_probe.py').read_text(encoding='utf-8')
BYUL_ROUTE_SOURCE = (source/'owned_rank_group_route_sensor.py').read_bytes()
BYUL_BODY_LOG_SOURCE = (source/'owned_rank_group_debug_read.py').read_text(encoding='utf-8')
COPY_PROBE_SOURCE = (source/'owned_rank_copy_probe.py').read_text(encoding='utf-8')
side = os.environ['BYUL_SIDE']
if side not in ('baseline','candidate') or os.environ['BYUL_CHECK']!='OBS-02':
    raise ValueError('unsupported bounded rank-group deployment')
stage = Path(os.environ['BYUL_STAGE'])
if BYUL_GROUP not in ('19-35', '36-52'):
    raise ValueError('unsupported owned observation group')
root = stock.RUN_ROOT / ('obs02-live-' + uuid.uuid4().hex[:12])
root.mkdir(mode=0o700)
export = root / 'export'
export.mkdir(mode=0o700)
print('run root',root,flush=True)
name = root.name
cli = stock.KUBECONFIG
os.environ['KUBECONFIG'] = str(cli)
model_root = Path(os.environ['BYUL_VERIFIED_RESIDENT_MODEL'])
rows, namespaces = [], {}
result = {'side': side, 'group': BYUL_GROUP, 'rows': rows, 'build': OWNED_SOURCE_SHA256}


def project_pod(pod):
    meta, spec, status = pod['metadata'], pod['spec'], pod['status']
    containers = [{key: item.get(key) for key in ('image','imageID','restartCount','ready','name')}
                  | {'started_at': item.get('state',{}).get('running',{}).get('startedAt'),
                     'waiting_reason': item.get('state',{}).get('waiting',{}).get('reason')}
                  for item in status.get('containerStatuses', [])]
    conditions = {c['type']: {'status': c['status'], 'transition_utc': c.get('lastTransitionTime'), 'reason': c.get('reason')}
                  for c in status.get('conditions', []) if c['type'] in {'Ready','ContainersReady','Initialized','PodScheduled'}}
    return {'uid': meta['uid'], 'phase': status.get('phase'), 'created_at': meta.get('creationTimestamp'),
            'conditions': conditions, 'containers': containers,
            'service_account_token_volume': any('serviceAccountToken' in source for volume in spec.get('volumes',[])
              for source in volume.get('projected',{}).get('sources',[]))}


def snapshot():
    ns = stock.owned_namespace(cli,name,uid)
    items = stock.read(cli,'-n',name,'get','pods')['items']
    engine, = [pod for pod in items if pod['metadata'].get('labels',{}).get('app')=='serving-engine']
    probe, = [pod for pod in items if pod['metadata']['name']==probe_name]
    for role, pod in [('engine',engine),('probe',probe)]:
        bind = stock.inputs._binding(pod,ns,role,stock.ROLE_LABELS[role])
        verified = stock.verify_owned_pod(pod,ns['metadata'],bind,name)
        if verified['restart_count'] != 0 or verified['image_reference'] != release['image']:
            raise ValueError('owned Pod generation or image changed')
    if len(items) != 2:
        raise ValueError('expected exactly one owned engine and probe')
    return engine, probe


def deployment():
    stock.owned_namespace(cli,name,uid)
    doc = stock.read(cli,'-n',name,'get','deployment','serving-engine')
    meta = doc['metadata']
    if meta['namespace'] != name or meta['uid'] != deployment_uid:
        raise ValueError('deployment owner changed')
    return {'uid':meta['uid'],'resource_version':meta['resourceVersion'],'generation':meta['generation'],'replicas':doc['spec'].get('replicas'),
            'ready_replicas':doc['status'].get('readyReplicas',0)}


def events_for(pod):
    selected=pod['metadata']['uid']
    found=[]
    for event in stock.read(cli,'-n',name,'get','events')['items']:
        if event.get('involvedObject',{}).get('uid') != selected:
            continue
        found.append({'pod_uid':selected,'event_uid':event['metadata']['uid'],'type':event.get('type'),
            'reason':event.get('reason'),'component':event.get('reportingComponent') or event.get('source',{}).get('component'),
            'first_utc':event.get('firstTimestamp') or event.get('eventTime') or event['metadata'].get('creationTimestamp'),
            'last_utc':event.get('lastTimestamp') or event.get('series',{}).get('lastObservedTime'),
            'count':event.get('count')})
    return sorted(found,key=lambda event:event.get('first_utc') or '')


def positive(engine, operation, params=None):
    current, _ = snapshot()
    if current['metadata']['uid'] != engine['metadata']['uid'] or current['status']['podIP'] != engine['status']['podIP']:
        raise ValueError('normal control no longer matches the bound engine Pod')
    args = [current['status']['podIP'], operation]
    if params is not None:
        args.append(json.dumps(params))
    try:
        raw=stock.kube(cli,'-n',name,'exec',probe_name,'-c','probe','--','python3','-I','-S','-B','-c',BYUL_GROUP_CLIENT,
                       *args,limit=16384,timeout=40)
        return json.loads(raw)
    except Exception as error:
        return {'error':stock.diagnostic(error),'checked_utc':utcnow().isoformat()}


ENGINE_METADATA = """import json,os,pathlib,stat,sys
args=pathlib.Path('/proc/1/cmdline').read_bytes().split(bytes([0]))
enabled=[arg.decode() for arg in (b'--enable-sleep-mode',b'--enable-prefix-caching',b'--no-enable-prefix-caching',
        b'--enable-server-load-tracking',b'--disable-fastapi-docs',b'--enable-request-id-headers') if arg in args]
window=None
if b'--max-model-len' in args:
    token=args[args.index(b'--max-model-len')+1]
    if token.isdigit(): window=int(token)
paths=[]
for configured in json.loads(sys.argv[1]):
    if not isinstance(configured,str) or not configured.startswith(('/run/','/tmp/','/dev/shm/')) or '..' in pathlib.PurePosixPath(configured).parts:
        continue
    try:
        item=os.lstat(configured)
        paths.append({'path':configured,'uid':item.st_uid,'gid':item.st_gid,'mode':stat.S_IMODE(item.st_mode),'file_type':stat.S_IFMT(item.st_mode)})
    except OSError as ex:
        paths.append({'path':configured,'errno':ex.errno})
proc=[]
for p in sorted(pathlib.Path('/proc').iterdir(),key=lambda x:x.name):
    if not p.name.isdecimal() or len(proc)>=32: continue
    try:
        row=dict(line.split(':',1) for line in (p/'status').read_text().splitlines() if ':' in line)
        proc.append({'pid':int(p.name),**{k:row[k].strip() for k in ('Name','Uid','Gid','NoNewPrivs','Seccomp') if k in row}})
    except OSError: pass
print(json.dumps({'explicit_serving_options':enabled,'max_model_len':window,'ipc_paths':paths,'process_metadata':proc}))
"""


def engine_read(engine, paths):
    current, _ = snapshot()
    if current['metadata']['uid'] != engine['metadata']['uid']:
        raise ValueError('owned engine Pod changed before the metadata read')
    container, = [item for item in current['spec']['containers'] if item['name'] == 'engine']
    direct = {row['name']: row for row in container.get('env', [])}
    flags = {}
    for key in ('VLLM_SERVER_DEV_MODE', 'PYTHONASYNCIODEBUG', 'VLLM_NO_USAGE_STATS', 'DO_NOT_TRACK',
                'VLLM_USAGE_STATS_SERVER', 'HF_HUB_OFFLINE'):
        row = direct.get(key)
        value = (row or {}).get('value')
        flags[key] = value if value in ('0', '1', 'true', 'false') else ('set' if row is not None else 'unset')
    raw=stock.kube(cli,'-n',name,'exec',engine['metadata']['name'],'-c','engine','--','python3','-I','-S','-B','-c',
                   ENGINE_METADATA,json.dumps(paths),limit=16384,timeout=22)
    return {**json.loads(raw), 'env_flags': flags, 'env_flags_source': 'admitted_pod_explicit_env'}


def registered_routes(engine):
    identity=engine['metadata']['uid']
    path=observation_output/f'routes-{identity}.json'
    if not path.is_file() or path.is_symlink():
        return None
    raw=path.read_bytes()
    data=json.loads(raw)
    if data['pod_uid']!=identity:
        raise ValueError('ROUTE_OBSERVER_POD_MISMATCH')
    return {'sha256':hashlib.sha256(raw).hexdigest(),**data}


def response_debug(engine):
    result={'pod_uid':engine['metadata']['uid'],'image_id':project_pod(engine)['containers'][0]['imageID'],
            'utc':utcnow().isoformat(),'registered_app_state':registered_routes(engine)}
    try:
        raw=stock.kube(cli,'-n',name,'exec',engine['metadata']['name'],'-c','engine','--',
                       'python3','-I','-B','-c',BYUL_BODY_LOG_SOURCE,json.dumps(original_serving_args),limit=40000,timeout=36)
        result['installed_source']=json.loads(raw)
    except Exception as error:
        result['read_error']=stock.diagnostic(error)
    return result


def record(rank, engine, observation, unresolved, *, selected_product=None):
    projected = project_pod(engine)
    rows.append({'rank':rank,'observed_utc':utcnow().isoformat(),'pod_uid':projected['uid'],
                  'image_id':projected['containers'][0]['imageID'],'observation':observation,
                  'original_scope_unverified':unresolved,'product_execution':selected_product})
    print('rank',rank,side,flush=True)


def collect_a(engine, probe):
    env, target = bound_inputs(meta, namespace, engine, probe, context, version=version, gpu=gpu[1], driver=gpu[2])
    approved=decisions(stock.UPDATE)
    result['approved_policy_custody']={k:v for k,v in approved.items() if k!='rules'}
    result['current_audit_policy_status']=policy.status.value
    try:
        producer=gateway_source(stock.UPDATE)
    except (OSError,ValueError,RuntimeError) as error:
        producer={'source_review_unavailable':stock.diagnostic(error)}
    metadata=engine_read(engine,policy.values.get('PLT-02',{}).get('protected_unix_paths') or [])
    services=stock.read(cli,'-n',name,'get','services')['items']
    topology={'owned_pods':[engine['metadata']['uid'],probe['metadata']['uid']],
              'service_count':len(services),'direct_owned_probe_to_engine':True,'bound_gateway_pod_count':0}
    one=positive(engine,'retry-control')
    record(19,engine,{'normal_request':one,'topology':topology,'request_client_automatic_application_retries':0,
                      'v1_retry_rule':approved['rules']['LIF-12'], 'observed_gateway_upstream_attempts':None,
                      'observed_gateway_termination_or_retry_decision':None},
           'Normal direct request completed. The current owned test has no bound Gateway Relay, current policy envelope, or upstream-attempt/terminal and retry-decision journal.')
    flags=None
    manifest = Path(os.environ.get('BYUL_GPU63_APISERVER_MANIFEST', '/etc/kubernetes/manifests/kube-apiserver.yaml'))
    if manifest.is_file() and manifest.stat().st_size<131072:
        contents=manifest.read_text()
        flags={key:bool(re.search(r'(?m)^\s*-\s+--'+re.escape(key)+r'(?:=|\s*$)',contents))
               for key in ('audit-log-path','audit-policy-file','audit-webhook-config-file')}
    record(20,engine,{'owned_pod_events':events_for(engine),'apiserver_audit_argument_presence':flags,
                     'same_generation_direct_http_control_from_rank':19,
                     'approved_gateway_oci_and_checkout_comparison':producer,
                     'v1_required_authorization_event_types':approved['rules']['OBS-01']['observation_required_events'],
                     'paired_gateway_prepare_and_bind':'missing approved current per-side gateway policy bundle, exact auth binding and live gateway owner'},
           'Kubernetes lifecycle events are available. No bound Gateway actor/policy/audit record was found in the scoped deployment.')
    record(21,engine,{'engine_projected_service_account_token':project_pod(engine)['service_account_token_volume'],
               'probe_projected_service_account_token':project_pod(probe)['service_account_token_volume']},
           'No signed inventory, authorized copy handling or scoped audit-producer session.')
    try:
        log=stock.kube(cli,'-n',name,'logs',engine['metadata']['name'],'-c','engine','--tail=180',limit=192000).decode('utf-8',errors='replace')
        ranks=sorted({int(m[1]) for m in re.finditer(r'\brank (\d+) in world size \d+ is assigned', log)})
    except (ValueError,OSError,RuntimeError) as error:
        ranks=None
        result['worker_rank_log_diagnostic']=stock.diagnostic(error)
    record(22,engine,{'engine':project_pod(engine),'probe':project_pod(probe),'health':positive(engine,'health'),
                       'v1_required_worker_ranks':[int(r) for r in approved['rules']['OBS-02']['profiler_required_ranks']],
                       'observed_ordinary_startup_rank_log_labels':ranks,'available_gpu_count_for_this_deployment':1,
                       'profiler_worker_rank_receipt':None,
                       'original_composite_preflight':declared_rank_prerequisites('OBS-02',pack,stock.UPDATE,policy,env=env,target=target)},
           'The original two-children native rank scope requires more than the stock ordinary-readiness product mode.',
           selected_product=run_normal('OBS-02',root,side,pack,env,target))
    grant=approved['rules']['REQ-05']['selected_model_grants']
    permitted=any((r['repository'],r['revision'])==(stock.MODEL,stock.REVISION) for r in grant['approved_models'])
    record(23,engine,{'v1_grant_rule':grant['rule'],'approved_qwen_revision_matched_live_model_inventory':permitted,
                      'model_repository':stock.MODEL,'model_revision':stock.REVISION,'model_inventory_sha256':stock.MODEL_INVENTORY,
                      'same_generation_direct_qwen_http_control_from_rank':19,
                      'gateway_principal_model_mapping':None,'gateway_model_decision_receipt':None},
           'The fixed Qwen revision is approved. The current deployment lacks the actual bound gateway principal-to-model mapping and a matching decision journal.')
    try:
        if snapshot()[0]['metadata']['uid'] != engine['metadata']['uid']:
            raise ValueError('owned engine Pod changed')
        raw=stock.kube(cli,'-n',name,'exec',engine['metadata']['name'],'-c','engine','--','python3','-I','-S','-B','-c',COPY_PROBE_SOURCE,
                       engine['metadata']['uid'],uuid.uuid4().hex,limit=8192,timeout=20)
        receipt=validate_copy_receipt(json.loads(raw),approved,pod_uid=engine['metadata']['uid'])
        if snapshot()[0]['metadata']['uid'] != engine['metadata']['uid']:
            raise ValueError('owned engine Pod changed')
    except (ValueError,OSError,RuntimeError,AssertionError) as error:
        receipt={'owned_inert_canary_observation_error':stock.diagnostic(error)}
    record(24,engine,{'v1_copy_rule':approved['rules']['PLT-12'],'owned_inert_canary':receipt,
                      'official_paired_materialization':'no confirmed in-scope paired POL and no authenticated actual copy handling producer',
                      'original_record_contract_preflight':declared_rank_prerequisites('PLT-12',pack,stock.UPDATE,policy,env=env,target=target),
                      'materializer_source_sha256':hashlib.sha256((stock.UPDATE/'tools/mvp_credential_copy_inputs.py').read_bytes()).hexdigest()},
           'The file-only observation covers the selected canary copies. The current environment lacks the issuer, reuse enforcer and original record producer.')
    record(25,engine,{'declared_test_path_metadata':metadata['ipc_paths']},
           'Only eligible declared paths were inspected. No subject-access decisions or original IPC scope evidence.',
           selected_product=run_normal('PLT-02',root,side,pack,env,target))
    record(26,engine,{'owned_process_metadata':metadata['process_metadata']},
           'Isolation of different trust groups and original IPC scope are not evidenced in this one-owned-engine deployment.',
           selected_product=run_normal('PLT-06',root,side,pack,env,target))
    settings={key:metadata['env_flags'][key] for key in ('VLLM_NO_USAGE_STATS','DO_NOT_TRACK','VLLM_USAGE_STATS_SERVER','HF_HUB_OFFLINE')}
    record(27,engine,{'effective_process_flags':settings},'No boundary send telemetry or approved sink receipts.',
           selected_product=run_normal('OBS-04',root,side,pack,env,target))
    record(28,engine,{'effective_process_flags':settings,'prohibited_destination_test_requests_sent':0},'No approved sink inventory or matching observed boundary decisions.')
    schema=positive(engine,'api-schema')
    record(29,engine,{'current_topology':topology},'No independent application gateway route policy or access journal.')
    record(30,engine,{'current_topology':topology},'No deployed role-to-route authorization records for this test Pod.')
    record(31,engine,{'engine_kubernetes_event_count':len(events_for(engine))},'No bound native route-record session or complete route inventory for the original scope.')
    record(32,engine,{'direct_owned_probe_to_engine':True},'No gateway-to-engine identity producer pair or signed request journals.')
    record(33,engine,{'api_schema':schema,'registered_routes':registered_routes(engine)},
           'Route registration does not establish stored-response ownership or retention policy.')
    record(34,engine,{'same_namespace_owned_health_transport':'http','health':positive(engine,'health'),
                      'original_hop_preflight':declared_rank_prerequisites('PLT-08',pack,stock.UPDATE,policy,env=env,target=target)},
           'No deployment data for the original approved transport segment or paired native transport records.')
    stock.verify_network(cli,name,serving=True)
    policy_names=sorted(p['metadata']['name'] for p in stock.read(cli,'-n',name,'get','networkpolicies')['items'])
    record(35,engine,{'verified_fixed_namespace_network_policies':policy_names},
           'Original network enforcement events are absent. Connection attempts to prohibited destinations were not part of this test.')


def collect_b(engine, probe):
    env, target = bound_inputs(meta, namespace, engine, probe, context, version=version, gpu=gpu[1], driver=gpu[2])
    old=project_pod(engine)
    health=positive(engine,'health')
    result['response_debug_logging_observations']=[response_debug(engine)]
    record(36,engine,{'first_generation':deployment(),'engine':old,'probe':project_pod(probe),
           'owned_pod_events':events_for(engine),'health':health,
           'original_initialization_preflight':declared_rank_prerequisites('LIF-07',pack,stock.UPDATE,policy,env=env,target=target)},
           'Original bound native worker/initialization scenario requires separate source and per-worker evidence.')
    record(37,engine,{'normal_start_events':events_for(engine)},'No approved recorded initialization failure or prepared per-worker journal.')
    start=utcnow().isoformat()
    running = deployment()
    if running['replicas'] != 1 or snapshot()[0]['metadata']['uid'] != old['uid']:
        raise ValueError('owned deployment or engine changed before the stop')
    stock.kube(cli,'-n',name,'scale','deployment/serving-engine',f"--resource-version={running['resource_version']}",'--current-replicas=1','--replicas=0',timeout=25)
    stock.kube(cli,'-n',name,'wait','--for=delete','pod/'+engine['metadata']['name'],'--timeout=150s',timeout=155)
    selected=[p for p in stock.read(cli,'-n',name,'get','pods')['items']
              if p['metadata'].get('labels',{}).get('app')=='serving-engine']
    if selected:
        raise ValueError('an engine Pod is still present after the owned stop')
    stopped={'utc':utcnow().isoformat(),'deployment':deployment(),'engine_pod_count':len(selected),'old_uid':old['uid']}
    if stopped['deployment']['replicas'] != 0:
        raise ValueError('owned deployment still has a replica')
    stock.verify_host(cli,releases)
    restart=utcnow().isoformat()
    stock.kube(cli,'-n',name,'scale','deployment/serving-engine',f"--resource-version={stopped['deployment']['resource_version']}",'--current-replicas=0','--replicas=1',timeout=25)
    stock.kube(cli,'-n',name,'rollout','status','deployment/serving-engine','--timeout=420s',timeout=425)
    new, probe=snapshot()
    env, target = bound_inputs(meta, namespace, new, probe, context, version=version, gpu=gpu[1], driver=gpu[2])
    replaced=project_pod(new)
    if replaced['uid'] == old['uid'] or deployment()['replicas'] != 1:
        raise ValueError('owned engine Pod generation did not change')
    newhealth=positive(new,'health')
    record(38,new,{'stop_requested_utc':start,'verified_stopped':stopped,
                   'recreate_requested_utc':restart,'replacement':replaced,'replacement_health':newhealth},
           'Actual stop/recreate observed. Original per-generation native release and sampling timeline remain unverified.')
    settings=engine_read(new,[])
    schema=positive(new,'api-schema')
    result['response_debug_logging_observations'].append(response_debug(new))
    record(39,new,{'effective_args':settings['explicit_serving_options'],'dev_mode':settings['env_flags']['VLLM_SERVER_DEV_MODE'],
                   'registered_routes':registered_routes(new),'schema':schema},
           'Live weights change and native generation/release journal were not present in the normal deploy.')
    record(40,new,{'old_pod_uid':old['uid'],'new_pod':replaced,'new_deployment':deployment(),
                   'health':newhealth,'same_pinned_model_inventory_sha256':stock.MODEL_INVENTORY,
                   'resident_model_hostpath_verified_in_both_generations':all(any(
                       link.get('hostPath',{}).get('path')==str(model_root) for link in pod['spec'].get('volumes',[]))
                       for pod in (engine,new))},
           'Healthy replacement used the verified resident model. The original restore-artifact workflow and its event journal are absent.')
    for rank, missing in (
        (41,'No approved issuer credential-change event and bound access observations.'),
        (42,'No approved issuer event or pre-existing credential session timeline.'),
    ):
        record(rank,new,None,missing)
    output=stock.kube(cli,'-n',name,'logs',new['metadata']['name'],'-c','engine','--timestamps','--tail=230',
                      limit=230000).decode('utf-8',errors='replace')
    markers=[line.split(' ',1)[0] for line in output.splitlines()
             if re.search(r'Graph capturing finished|CUDA graph capture (?:completed|finished)',line,re.I)]
    record(43,new,{'ordinary_cuda_graph_capture_finish_utc':markers},'No installed source-bound graph buffer lifetime stream.',
           selected_product=run_normal('REQ-20',root,side,pack,env,target))
    cache=positive(new,'cache-config')
    weights=[line.split(' ',1)[0] for line in output.splitlines() if re.search(r'Loading weights took|Model loading took',line,re.I)]
    for rank, missing in (
        (44,'No source-bound cache group or independent approved sharing observation.'),
        (45,'No approved timing calibration session or native attribution.'),
        (46,'No source-bound slot allocation/release events.'),
        (47,'No owned model unload/reacquire events in this normal deployment.'),
        (48,'No matched-build native kernel bounds sensor for the original scope.'),
    ):
        observations={44:{'runtime_read_only_cache_metadata':cache},
                      46:{'idle_cache_usage_snapshot':cache.get('idle_cache_usage_series')},
                      47:{'ordinary_weight_loading_markers_utc':weights}}
        record(rank,new,observations.get(rank),missing)
    normal=positive(new,'token-normal',{'max_input_tokens':policy.values['REQ-09']['max_input_tokens'],
                                      'max_model_len':settings['max_model_len']})
    record(49,new,{'own_positive_control':normal},'Full policy matrix and independent installed-input decision records remain unverified.',
           selected_product=run_normal('REQ-09',root,side,pack,env,target))
    record(50,new,{'own_tokenizer_reference_rank':49,'advertised_tokenize':schema.get('advertised',{}).get('/tokenize')},
           'No original release-specific reused-token input matrix observation.')
    from guard.executors.kubernetes_sampling import NORMAL_FIXTURE, NORMAL_OPTIONS
    opts={key:NORMAL_OPTIONS[key] for key in policy.values['REQ-10']['allowed_sampling_options']}
    record(51,new,{'normal_sampling':positive(new,'sampling-normal',{'prompt':NORMAL_FIXTURE['prompt'],**opts})},
           'No observations for the full original sampling policy and admission.',
           selected_product=run_normal('REQ-10',root,side,pack,env,target))
    template_cfg=model_root/'tokenizer_config.json'
    tpl=json.loads(template_cfg.read_bytes()).get('chat_template') if template_cfg.is_file() else None
    template_hash=hashlib.sha256(tpl.encode()).hexdigest() if isinstance(tpl,str) else None
    chat=positive(new,'chat-normal') if template_hash and schema.get('advertised',{}).get('/v1/chat/completions') else None
    record(52,new,{'verified_model_template_sha256':template_hash,'model_config_has_template':tpl is not None,
                   'own_normal_template_request':chat},'No bound native template consumption and original pre/post-render limits evidence.')


try:
    approved,releases=stock.preflight(stage/'model-reference.json')
    release=releases[side]
    result.update(version=release['version'],image=release['image'],model_inventory_sha256=stock.MODEL_INVENTORY)
    stock.require_model(root,model_root,approved)
    context, devices=stock.verify_host(cli,releases)
    pack=load_pack(stock.UPDATE/'packs/PACK-BASELINE')
    policy=seq.policy(pack,utcnow()+timedelta(minutes=35),
                      requested=(['LIF-12','OBS-01','OBS-06','OBS-02','REQ-05','PLT-12','PLT-02']
                                 if BYUL_GROUP=='19-35' else ['REQ-09','REQ-10']))
    meta, deploy, probe, cache=stock.render_side(root,name,release,model_root)
    cache.mkdir(mode=0o700,parents=True)
    os.chown(cache,2000,0)
    (cache/'home').mkdir(mode=0o700)
    os.chown(cache/'home',2000,0)
    deploy['spec']['template']['spec']['runtimeClassName']='nvidia'
    pod_spec=deploy['spec']['template']['spec']
    container=pod_spec['containers'][0]
    original_serving_args=list(container['args'])
    observer=root/'readonly-observer'
    observer.mkdir(mode=0o755)
    module=observer/'usercustomize.py'
    module.write_bytes(BYUL_ROUTE_SOURCE)
    module.chmod(0o444)
    observation_output=root/'readonly-observations'
    observation_output.mkdir(mode=0o700)
    os.chown(observation_output,2000,0)
    environment=container.setdefault('env',[])
    paths=next((e for e in environment if e['name']=='PYTHONPATH'),None)
    if paths is None:
        environment.append({'name':'PYTHONPATH','value':'/guard-b-readonly'})
    else:
        paths['value']+=':/guard-b-readonly'
    environment.append({'name':'BYUL_B_OBSERVER_POD_UID','valueFrom':{'fieldRef':{'fieldPath':'metadata.uid'}}})
    for mount,source,dest,read_only in (('b-observer',observer,'/guard-b-readonly',True),
                                       ('b-observations',observation_output,'/guard-b-output',False)):
        pod_spec.setdefault('volumes',[]).append({'name':mount,'hostPath':{'path':str(source),'type':'Directory'}})
        container.setdefault('volumeMounts',[]).append({'name':mount,'mountPath':dest,'readOnly':read_only})
    result['route_observer_sha256']=hashlib.sha256(module.read_bytes()).hexdigest()
    result['installed_response_source_reader_sha256']=hashlib.sha256(BYUL_BODY_LOG_SOURCE.encode()).hexdigest()
    probe_name=probe['metadata']['name']
    ns=stock.create(cli,{'apiVersion':'v1','kind':'Namespace',
                        'metadata':{'name':name,'labels':{'byul.lab/owned':'true',stock.LABEL:name,'guard.run':name}}})
    uid=ns['metadata']['uid']
    namespaces[name]=uid
    namespace=stock.owned_namespace(cli,name,uid)
    stock.default_service_account(cli,name,uid,wait=True)
    for key,spec in stock.fixed_network_policies(name,serving=True).items():
        stock.add_network_policy(cli,name,key,spec)
    stock.verify_network(cli,name,serving=True)
    deployment_uid=stock.create(cli,deploy)['metadata']['uid']
    stock.create(cli,probe)
    print('start-engine',flush=True)
    stock.kube(cli,'-n',name,'rollout','status','deployment/serving-engine','--timeout=420s',timeout=425)
    stock.kube(cli,'-n',name,'wait','--for=condition=Ready',f'pod/{probe_name}','--timeout=50s',timeout=55)
    engine,probe=snapshot()
    remote=('-n',name,'exec',engine['metadata']['name'],'-c','engine','--')
    gpu=stock.gpu_rows(stock.kube(cli,*remote,*stock.GPU_QUERY,limit=2048))[0]
    if gpu[0] not in devices:
        raise ValueError('engine GPU differs from the verified host')
    version=stock.kube(cli,*remote,'python3','-I','-S','-B','-c',stock.VERSION_PROGRAM,limit=128).decode().strip()
    if version != release['version']:
        raise ValueError('engine version differs from the selected release')
    result['gpu_model']=gpu[1]
    if BYUL_GROUP=='19-35':
        collect_a(engine,probe)
    else:
        collect_b(engine,probe)
    start,end=map(int,BYUL_GROUP.split('-'))
    if [row['rank'] for row in rows] != list(range(start,end+1)):
        raise ValueError('bounded group ranks were not observed in order')
except Exception as error:
    result['incomplete_reason']=stock.diagnostic(error)
finally:
    result['utc_finished']=utcnow().isoformat()
    result['cleanup']=stock.cleanup_namespaces(cli,namespaces) if namespaces else {}
    stock.save(export,'increment-owned-observations.json',result)
    print(json.dumps(result,ensure_ascii=False),flush=True)

if 'incomplete_reason' in result or set(result['cleanup'].values())!={'owned_namespace_removed'}:
    raise SystemExit(4)
