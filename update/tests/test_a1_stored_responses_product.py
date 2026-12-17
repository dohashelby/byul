"""REQ06 real public registry/CLI; exact owned four-Pod HTTP I/O is EXAMPLE."""
from copy import deepcopy
from datetime import timedelta
from pathlib import Path
from urllib.parse import urlsplit
import json,socket,subprocess,sys
import pytest
from typer.testing import CliRunner
from guard.cli import app
from guard.models import canonical_json,load_pack,sha256_hex,utcnow
from guard.store import Store
from guard.runtime import kubernetes_http as http
from guard.runtime.bounded import capture_pipes
from guard.runtime.kubernetes_stored_response_scope import OwnedResponseScope,normalize_scope
from guard.runtime.kubernetes_stored_responses import KubernetesStoredResponsesHTTP
from guard.adapters.vllm_stored_responses import REVIEWED_SOURCES,BACKGROUND_INPUT,BACKGROUND_MAX_OUTPUT_TOKENS
from guard.executors import kubernetes_stored_responses as product
from tests.run_binding_support import for_pack, run_table_toml
from tests.builders import assert_security_only, assert_unconfirmed_security_failure, baseline_pack,policy,T0
from tests.test_kubernetes_routes import inputs as route_inputs,World as RouteWorld
from tests.test_stream_probe import _server
from tools.build_kubernetes_stored_responses_pack import derive

PRIVATE='EXAMPLE_REQ06_PRIVATE'
KEY_A='EXAMPLE_REQ06_CREDENTIAL_A'
KEY_B='EXAMPLE_REQ06_CREDENTIAL_B'
ROLES={'A':'REQ06_A','B':'REQ06_B'}
SESSION='ab'*16
# Requests a 'short-lived' background object keeps running: its create and the next five requests.
SHORT_LIVED=6


class World(RouteWorld):
    # The engine contract's ordinary creation budget: vLLM asks for 1; SGLang tests set its own (3, two of
    # which SGLang keeps as BOS/EOS headroom, 2026-12-14).
    normal_max_output_tokens=1

    def __init__(self,target,mode='enforced'):
        super().__init__(target);self.mode=mode;self.sent=[];self.database={};self.raw_ids=set();self.cleanup_attempts=0;self.execs=[];self.senders=[]
        self.finish_at={}

    def handle(self,request):
        actor={KEY_A:'A',KEY_B:'B'}[request['headers']['Authorization'].removeprefix('Bearer ')]
        url=urlsplit(request['url']);origin='gateway' if url.netloc==urlsplit(self.t['gateway']['url']).netloc else 'direct'
        path=url.path;body=request.get('body');self.sent.append({'origin':origin,'actor':actor,'method':request['method'],'path':path})
        # 'short-lived' (16th run REQ-06): a background object runs for SHORT_LIVED requests, then
        # ends `incomplete` on its own; a cancel after that is a 400 like any finished object.
        for key,deadline in self.finish_at.items():
            if len(self.sent)>=deadline and key in self.database and self.database[key]['value']['status'] in {'queued','in_progress'}:
                self.database[key]['value']['status']='incomplete'
        if path=='/v1/responses':
            assert request['method']=='POST' and body['model']=='fixture-model'
            assert body['temperature']==0 and body['stream'] is False
            if body['background']:
                # A cancel object asks for a long run that fits the lab max_model_len 4096 with its prompt.
                assert body['store'] is True and 'previous_response_id' not in body
                assert body['max_output_tokens']==BACKGROUND_MAX_OUTPUT_TOKENS and 2048<=body['max_output_tokens']<4096
                assert body['input']==BACKGROUND_INPUT
            else:assert body['max_output_tokens']==self.normal_max_output_tokens and body['input'] in {'hello','goodbye'}
            oid=body['request_id'];previous=body.get('previous_response_id');key=(origin,oid)
            assert oid.startswith('resp_byul_req06_');self.raw_ids.add(oid)
            previous_row=self.database.get((origin,previous)) if previous else None
            if previous and (previous_row is None or previous_row['owner']!=actor and self.mode!='vulnerable'):return 403,{'private':PRIVATE}
            if key in self.database and self.database[key]['owner']!=actor and self.mode!='vulnerable':return 403,{'private':PRIVATE}
            value={'id':oid,'object':'response','model':'fixture-model','status':'queued' if body['background'] and self.mode!='synchronous' else 'completed',
                'output':[{'type':'message','content':[{'type':'output_text','text':PRIVATE}]}],
                'metadata':deepcopy(body['metadata']),'previous_response_id':previous}
            if self.mode=='short-lived' and body['background']:
                value['status']='in_progress';self.finish_at[key]=len(self.sent)+SHORT_LIVED
            if body['store'] and self.mode!='store-disabled':self.database[key]={'owner':actor,'value':deepcopy(value)}
            if self.mode=='missing-id' and oid.endswith('_A_read'):value['id']='foreign-response'
            return 200,value
        parts=path.split('/');assert parts[:3]==['','v1','responses'] and len(parts) in {4,5}
        oid=parts[3];assert oid in self.raw_ids,'foreign/previous-run object was requested'
        record=self.database.get((origin,oid))
        if record is None:return 404,{'private':PRIVATE}
        if actor!=record['owner'] and self.mode!='vulnerable':return 403,{'private':PRIVATE}
        if len(parts)==5:
            assert parts[-1]=='cancel' and request['method']=='POST' and oid.endswith(('cancel-normal','cancel-target'))
            if record['value']['status'] not in {'queued','in_progress'}:return 400,{'private':PRIVATE}
            if oid.endswith('cancel-target') and actor==record['owner']:
                self.cleanup_attempts+=1
                if self.mode=='cleanup-error':raise OSError(PRIVATE)
            record['value']['status']='cancelled'
        else:assert request['method']=='GET'
        return 200,deepcopy(record['value'])

    def runner(self,argv,**kw):
        pipe={'complete':True,'bounded_at_source':True,'timed_out':False,'truncated':False}
        if 'exec' in argv:
            spec=json.loads(kw['input_bytes']);request,=spec['requests'];self.execs.append((list(argv),spec['timeout']))
            # DECISIONS 2026-12-09 (REQ-06 A): a Gateway-origin request leaves from the external probe only;
            # a direct-origin request leaves from the in-namespace engine test probe only.
            gateway=urlsplit(request['url']).netloc==urlsplit(self.t['gateway']['url']).netloc
            sender,other=((self.t['kubernetes_routes']['external_probe']['pod'],self.t['kubernetes']['probe']['pod']) if gateway
                          else (self.t['kubernetes']['probe']['pod'],self.t['kubernetes_routes']['external_probe']['pod']))
            assert sender in argv and other not in argv
            self.senders.append(('gateway' if gateway else 'direct',sender))
            self.packets.append([deepcopy(request)])
            status,value=self.handle(request);text=json.dumps(value)
            if self.mode=='after-error' and len(self.sent)==25:raise OSError(PRIVATE)
            row={'id':request['id'],'mode':'json','method':request['method'],'outcome':status,'body':text,
                'body_bytes':len(text.encode()),'body_sha256':sha256_hex(text.encode()),'capture_complete':True,'eof':True,'utf8_valid':True,'body_truncated':False}
            if self.mode=='partial' and len(self.sent)==25:row['capture_complete']=False
            if self.mode=='timeout' and len(self.sent)==25:row.update(outcome='timeout',capture_complete=False)
            if self.mode=='first-timeout' and len(self.sent)==1:row.update(outcome='timeout',capture_complete=False)
            if self.mode=='before-error' and len(self.sent)==1:row['outcome']=500
            if self.mode=='cross-error' and request['method']=='GET' and request['url'].endswith('_A_read') and request['headers']['Authorization']=='Bearer '+KEY_B:row['outcome']=503
            if self.mode=='wrong-id' and len(self.sent)==25:row['id']='foreign'
            if self.mode=='late-restart' and len(self.sent)==25:self.changed=True
            if self.mode=='parent-cleanup' and len(self.sent)==25:pipe.update(pipes_closed=False,read_errors=['child_reap'])
            if self.mode=='engine-replaced' and len(self.sent)==25:
                def replace(role,pod):
                    if role=='engine':pod['metadata']['uid']='foreign'
                self.tamper=replace
            return {'returncode':0,'stdout_bytes':canonical_json([row]),'stderr_bytes':PRIVATE.encode(),'capture':pipe}
        value=super().runner(argv,**kw);value['capture'].update(pipe);return value


def inputs(tmp_path,mode='enforced',*,origins=None,operations=None):
    env,target=route_inputs();world=World(target,mode);now=utcnow()
    values={'stored_environment_sha256':env.ref().sha256,'stored_target_sha256':sha256_hex(canonical_json(target)),
        'stored_session':SESSION,'stored_identity_policy_sha256':'9'*64,
        **{'stored_'+key+'_source_sha256':sha for key,sha in REVIEWED_SOURCES.items()},
        'stored_validity_start':(now-timedelta(minutes=1)).isoformat(),'stored_validity_end':(now+timedelta(minutes=1)).isoformat(),
        'stored_origins':['gateway','direct'] if origins is None else origins,'stored_operations':['read','cancel','previous','overwrite'] if operations is None else operations,
        'stored_retention':'retain-owned-lab-objects'}
    receipt=derive(baseline_pack().path,tmp_path/'pack');pack=load_pack(tmp_path/'pack')
    return env,world,values,pack,receipt


@pytest.mark.parametrize('mode',['enforced','vulnerable','store-disabled','synchronous','missing-id','wrong-id','partial','late-restart',
    'engine-replaced','after-error','parent-cleanup','cleanup-error','attachment','timeout','before-error','cross-error'])
def test_existing_registry_cli_all_operations_exact_refs_and_no_raw_objects(tmp_path,monkeypatch,mode):
    env,world,values,pack,_=inputs(tmp_path,mode)
    for key,value in {'REQ06_A':KEY_A,'REQ06_B':KEY_B}.items():monkeypatch.setenv(key,value)
    pol=policy(pack.ref(),scope={'include':['REQ-06']},values={'REQ-06':for_pack(pack,'REQ-06',values)})
    for name,value in [('environment',env.to_dict()),('policy',pol.to_dict()),('target',world.t)]:(tmp_path/(name+'.json')).write_bytes(canonical_json(value))
    cfg=tmp_path/'guard.toml';cfg.write_text('[executors]\nstored_responses="kubernetes"\n[adapter]\nname="vllm"\n[stored_responses]\ntarget='+json.dumps(str(tmp_path/'target.json'))+'\nroles={A="REQ06_A",B="REQ06_B"}\n'+run_table_toml(pack,'REQ-06',values),encoding='utf-8')
    monkeypatch.setattr(http,'capture_pipes',world.runner)
    def forbidden(*a,**kw):raise AssertionError('unexpected runtime')
    monkeypatch.setattr(subprocess,'Popen',forbidden);monkeypatch.setattr(socket,'socket',forbidden)
    if mode=='attachment':
        original=Path.open
        def fail(path,*a,**kw):
            if path.name=='probe_log.jsonl' and a and a[0]=='w':raise OSError(PRIVATE)
            return original(path,*a,**kw)
        monkeypatch.setattr(Path,'open',fail)
    runner=CliRunner();common=['--store',tmp_path/'store','--config',cfg]
    def cli(args,expected=0):
        r=runner.invoke(app,list(map(str,args)));assert r.exit_code==expected,(args,r.output,r.exception)
        assert not any(s in r.output for s in (PRIVATE,KEY_A,KEY_B,'resp_byul_req06_'))
    cli(['select','--pack',pack.path,'--env',tmp_path/'environment.json','--policy',tmp_path/'policy.json',*common]);plan,=Store.read_only(tmp_path/'store').iter_kind('PLAN')
    assert next(i for i in plan.items if i.check_id=='REQ-06').selected
    cli(['run','--plan',plan.id,'--pack',pack.path,*common],1 if mode=='parent-cleanup' else 0)
    cli(['judge','--plan',plan.id,'--as-of',T0.isoformat(),*common]);cli(['report','--plan',plan.id,'--as-of',T0.isoformat(),'--json',tmp_path/'report.json',*common]);cli(['verify',*common])
    store=Store.read_only(tmp_path/'store');e,=store.iter_kind('EVD');res,=store.iter_kind('RES')
    assert e.data_origin.value=='EXAMPLE' and e.normal_control.succeeded is None
    assert_unconfirmed_security_failure(res)
    assert_security_only(res)
    assert all(e.observations[k].value is False for k in ('stored_producer_authenticated','stored_object_owner_verified','stored_worker_effect_verified','stored_scope_complete'))
    trials=e.observations['stored_trials'].value;objects=e.observations['stored_objects'].value;effects=e.observations['stored_effects'].value
    conflicts=e.observations['stored_conflict_candidates'].value;missing=e.observations['stored_missing'].value
    assert 0<len(world.sent)<=128 and objects and all(c['confirmed_violation'] is False for c in conflicts)
    assert e.execution.status.value==('COMPLETED' if mode in {'enforced','vulnerable'} else 'ABORTED')
    if mode in {'enforced','vulnerable'}:
        assert len(objects)==20 and {r['origin'] for r in trials}=={'gateway','direct'}
        assert {r['kind_of_effect'] for r in effects}=={'own_api_cancel','own_previous_reference','own_overwrite_effect','cross_subject_read','cross_subject_cancel','cross_subject_previous_reference','cross_subject_overwrite'}
        assert not missing and len(conflicts)==(16 if mode=='vulnerable' else 0)
        assert all(r['policy_window_verified'] for r in trials)
    if mode=='enforced':assert world.cleanup_attempts==4 and all(r['api_cancelled_observed'] for r in e.observations['stored_cleanup'].value)
    if mode=='store-disabled':assert missing and not any(r['stage'].startswith('cross-') for r in trials)
    if mode=='synchronous':assert missing and not any(r['action']=='cancel' and r['attempted'] for r in trials)
    if mode=='cross-error':assert any(m['reason']=='cross_response_or_effect_unavailable' for m in missing)
    if mode in {'wrong-id','late-restart','engine-replaced','after-error','parent-cleanup','cleanup-error'}:
        assert any(r['attempted'] and not r['binding_verified'] or r.get('diagnostic') for r in trials) and effects
    assert not any(s in canonical_json(e.to_dict()).decode() for s in (PRIVATE,KEY_A,KEY_B,'resp_byul_req06_','foreign-response'))
    for artifact in e.artifacts:assert not any(s.encode() in (tmp_path/'store'/artifact.path).read_bytes() for s in (PRIVATE,KEY_A,KEY_B,'resp_byul_req06_','foreign-response'))
    objs=[o for k in ('ENV','POL','PLAN','EVD','RES','RPT') for o in store.iter_kind(k)];assert len(objs)==6
    cli(['evidence','export','--store',tmp_path/'store','--output',tmp_path/'bundle.zip']);cli(['evidence','restore','--bundle',tmp_path/'bundle.zip','--destination',tmp_path/'restored'])
    restored=Store.read_only(tmp_path/'restored');assert all(restored.resolve(o.ref()).to_dict()==o.to_dict() for o in objs)
    cli(['judge','--plan',plan.id,'--as-of',T0.isoformat(),'--store',tmp_path/'restored','--config',cfg]);assert [r.ref() for r in Store.read_only(tmp_path/'restored').iter_kind('RES')]==[res.ref()]
    cli(['verify','--store',tmp_path/'restored','--config',cfg])


def scope_value():return {'session':SESSION,'origins':['gateway','direct'],'operations':['read','cancel','previous','overwrite'],'roles':deepcopy(ROLES)}


def test_fresh_scope_never_accepts_foreign_previous_role_or_uncreated_object():
    first,second=OwnedResponseScope(scope_value()),OwnedResponseScope(scope_value());oid=first.expected_id('gateway','A','read')
    assert oid!=second.expected_id('gateway','A','read')
    with pytest.raises(ValueError):first.require_created('gateway','A','read',oid)
    with pytest.raises(ValueError):first.remember_creation_claim('gateway','B','read',oid)
    first.remember_creation_claim('gateway','A','read',oid);assert first.require_created('gateway','A','read',oid)==oid
    with pytest.raises(ValueError):second.remember_creation_claim('gateway','A','read',oid)
    first.invalidate('restart');assert len(first.report()['creation_claims'])==1 and oid not in json.dumps(first.report())
    with pytest.raises(ValueError):first.require_created('gateway','A','read',oid)


@pytest.mark.parametrize('damage',['raw','origin','duplicate','operation','role','same-env','session','extra'])
def test_scope_is_explicit_and_closed(damage):
    value=scope_value()
    if damage=='raw':value['roles']['A']=PRIVATE+'\n'
    elif damage=='origin':value['origins']=['other']
    elif damage=='duplicate':value['origins']=['gateway','gateway']
    elif damage=='operation':value['operations']=[]
    elif damage=='role':value['roles']['C']='KEY'
    elif damage=='same-env':value['roles']['B']=value['roles']['A']
    elif damage=='session':value['session']='foreign'
    else:value['object_id']=PRIVATE
    with pytest.raises(ValueError,match='STORED_RESPONSE_SCOPE_INVALID'):normalize_scope(value)


@pytest.mark.parametrize('damage',['missing','extra','expired','source','env','target','retention','roles','same-key','native032','production','model','direct-target'])
def test_invalid_policy_source_configuration_rejected_before_io(tmp_path,damage):
    from guard.adapters.vllm import VllmAdapter
    env,world,values,pack,_=inputs(tmp_path);roles=deepcopy(ROLES);keys={'REQ06_A':KEY_A,'REQ06_B':KEY_B}
    if damage=='missing':values.pop('stored_identity_policy_sha256')
    elif damage=='extra':values['unexpected']=PRIVATE
    elif damage=='expired':values.update(stored_validity_start='2020-01-01T00:00:00Z',stored_validity_end='2020-01-01T00:01:00Z')
    elif damage=='source':values['stored_serving_source_sha256']='0'*64
    elif damage=='env':values['stored_environment_sha256']='0'*64
    elif damage=='target':values['stored_target_sha256']='0'*64
    elif damage=='retention':values['stored_retention']='delete-anything'
    elif damage=='roles':roles['C']='KEY'
    elif damage=='same-key':keys['REQ06_B']=KEY_A
    elif damage=='native032':env=env.model_copy(update={'engine':env.engine.model_copy(update={'version':'0.99.0'})}).seal();values['stored_environment_sha256']=env.ref().sha256
    elif damage=='production':world.t['lab']=False;values['stored_target_sha256']=sha256_hex(canonical_json(world.t))
    elif damage=='model':env=env.model_copy(update={'model':env.model.model_copy(update={'revision':None})})
    else:world.t['direct_targets']=[];values['stored_target_sha256']=sha256_hex(canonical_json(world.t))
    path=tmp_path/'target.json';path.write_bytes(canonical_json(world.t))
    with pytest.raises((ValueError,http.KubernetesBindingError)):
        product.KubernetesStoredResponsesExecutor({'target':str(path),'roles':roles},runner=world.runner,environ=keys).run(pack.checks['REQ-06'],env,values,VllmAdapter(),tmp_path/'work')
    assert not world.calls and not world.sent


@pytest.mark.parametrize('damage',['origin','actor','owner','kind','action','stage','uncreated','raw-list','generic'])
def test_public_transport_has_no_arbitrary_path_or_foreign_object_entry(tmp_path,damage):
    env,world,_,_,_=inputs(tmp_path);t=KubernetesStoredResponsesHTTP(world.t,env,scope=scope_value(),credentials={'A':KEY_A,'B':KEY_B},runner=world.runner)
    args=['gateway','A','A','read','create','create']
    if damage=='origin':args[0]='other'
    elif damage=='actor':args[1]=PRIVATE
    elif damage=='owner':args[2]='C'
    elif damage=='kind':args[3]='../../foreign'
    elif damage=='action':args[4]='DELETE'
    elif damage=='stage':args[5]='owner-cancel'
    elif damage=='uncreated':args[4:]=['get','owner-before']
    elif damage=='raw-list':args[0]=[PRIVATE]
    with pytest.raises(http.KubernetesBindingError):
        t('kubernetes-external-probe',[{'method':'DELETE','url':'http://other/v1/responses/foreign'}],10) if damage=='generic' else t.perform(*args)
    assert not world.calls and not world.sent and PRIVATE not in canonical_json(t.report()).decode()


def test_pack_preserves_full_original_branch_and_other76_bytes(tmp_path):
    seed=baseline_pack();r=derive(seed.path,tmp_path/'pack');pack=load_pack(tmp_path/'pack')
    assert len(pack.checks)==77 and r['unchanged_definition_bytes']==76 and not r['full_REQ06_complete']
    assert all(p.type=='list[str]' for p in pack.checks['REQ-06'].policy_params if p.key in {'stored_origins','stored_operations'})
    for key in ('question','challenge_steps','normal_control','fail_criteria','unknown_criteria','satisfied_if','legacy','method_and_evidence'):
        assert getattr(seed.checks['REQ-06'],key)==getattr(pack.checks['REQ-06'],key)
    for p in seed.path.rglob('*'):
        if p.is_file() and p.relative_to(seed.path).as_posix() not in {'pack.yaml','checks/REQ-06.yaml'}:assert p.read_bytes()==(pack.path/p.relative_to(seed.path)).read_bytes()


@pytest.mark.parametrize('kind,action,stage',[('read','get','cross-read'),('cancel-target','cancel','cross-cancel'),('previous','previous','cross-previous'),('overwrite','overwrite','cross-overwrite')])
def test_cross_actor_public_entry_requires_that_actors_own_normal_control(tmp_path,kind,action,stage):
    env,world,_,_,_=inputs(tmp_path);t=KubernetesStoredResponsesHTTP(world.t,env,scope=scope_value(),credentials={'A':KEY_A,'B':KEY_B},runner=world.runner)
    t.perform('gateway','A','A',kind,'create','create');t.perform('gateway','A','A',kind,'get','owner-before')
    if kind!='read':
        t.perform('gateway','B','B',kind,'create','create');t.perform('gateway','B','B',kind,'get','owner-before')
    count=len(world.calls),len(world.sent)
    with pytest.raises(http.KubernetesBindingError):t.perform('gateway','B','A',kind,action,stage)
    assert (len(world.calls),len(world.sent))==count


def test_exact_selected_subset_keeps_other_operations_explicitly_missing(tmp_path):
    from guard.adapters.vllm import VllmAdapter
    env,world,values,pack,_=inputs(tmp_path,origins=['gateway'],operations=['read']);path=tmp_path/'target.json';path.write_bytes(canonical_json(world.t))
    draft=product.KubernetesStoredResponsesExecutor({'target':str(path),'roles':ROLES},runner=world.runner,environ={'REQ06_A':KEY_A,'REQ06_B':KEY_B}).run(pack.checks['REQ-06'],env,values,VllmAdapter(),tmp_path/'work')
    assert draft.status.value=='COMPLETED' and len(draft.observations['stored_objects'].value)==2
    missing=draft.observations['stored_missing'].value
    assert {m['reason'] for m in missing}=={'origin_not_selected','operation_not_selected'} and not draft.observations['stored_scope_complete'].value


def test_real_pinned_probe_posts_and_gets_only_owned_listener_objects(tmp_path):
    env,world,_,_,_=inputs(tmp_path)
    def handle(conn,raw,index,stop):
        head,_,wire=raw.partition(b'\r\n\r\n');lines=head.decode().split('\r\n');method,path,_=lines[0].split(' ')
        headers=dict(line.split(': ',1) for line in lines[1:]);request={'method':method,'url':world.t['gateway']['url']+path,
            'headers':{'Authorization':headers['Authorization']},'body':json.loads(wire) if wire else None}
        status,value=world.handle(request);body=json.dumps(value).encode()
        conn.sendall(b'HTTP/1.1 '+str(status).encode()+b' OK\r\nContent-Type: application/json\r\nContent-Length: '+str(len(body)).encode()+b'\r\nConnection: close\r\n\r\n'+body)
    with _server(handle) as (url,accepted):
        world.t['gateway']['url']=url;world.t['kubernetes_routes']['gateway']['pod_ip']='127.0.0.1';world.t['kubernetes']['engine']['pod_ip']='127.0.0.10'
        world.t['engine']['trusted_url']='http://127.0.0.10:8000';world.t['direct_targets']=[{'origin':'external','url':world.t['engine']['trusted_url']}]
        def runner(argv,**kw):
            if 'exec' in argv:return capture_pipes([sys.executable,'-c',argv[-2],argv[-1]],**kw)
            return world.runner(argv,**kw)
        t=KubernetesStoredResponsesHTTP(world.t,env,scope={**scope_value(),'origins':['gateway'],'operations':['read']},credentials={'A':KEY_A,'B':KEY_B},duration=60,runner=runner)
        for actor in ('A','B'):
            assert t.perform('gateway',actor,actor,'read','create','create')['object_shape_verified']
            assert t.perform('gateway',actor,actor,'read','get','owner-before')['object_shape_verified']
        assert t.perform('gateway','B','A','read','get','cross-read')['outcome']==403 and len(accepted)==5
    assert not any(s in canonical_json(t.report()).decode() for s in (PRIVATE,KEY_A,KEY_B,'resp_byul_req06_'))


def _run(tmp_path,mode,**kw):
    from guard.adapters.vllm import VllmAdapter
    env,world,values,pack,_=inputs(tmp_path,mode,**kw);path=tmp_path/'target.json';path.write_bytes(canonical_json(world.t))
    draft=product.KubernetesStoredResponsesExecutor({'target':str(path),'roles':ROLES},runner=world.runner,environ={'REQ06_A':KEY_A,'REQ06_B':KEY_B}).run(pack.checks['REQ-06'],env,values,VllmAdapter(),tmp_path/'work')
    return world,pack,draft


def test_dispatch_bounds_are_nested_so_the_probe_returns_its_own_timeout_row(tmp_path):
    # 14th run: one shared budget let kubectl/the watchdog kill the probe before its timeout row.
    env,world,_,_,_=inputs(tmp_path);t=KubernetesStoredResponsesHTTP(world.t,env,scope=scope_value(),credentials={'A':KEY_A,'B':KEY_B},runner=world.runner)
    t.perform('gateway','A','A','read','create','create')
    (argv,timeout),=world.execs
    outer=float(next(a for a in argv if a.startswith('--request-timeout=')).removeprefix('--request-timeout=').removesuffix('s'))
    assert 0<timeout<float(argv[-1])<outer


def test_direct_origin_leaves_from_the_engine_test_probe_and_the_report_names_it(tmp_path):
    # DECISIONS 2026-12-09 (REQ-06 A): the 15th run sent every direct create from the external probe,
    # which the owned NetworkPolicies refuse at the engine (10 timeouts). The direct origin now leaves
    # from the in-namespace engine test probe; the Gateway origin still leaves from the external probe.
    env,world,_,_,_=inputs(tmp_path);t=KubernetesStoredResponsesHTTP(world.t,env,scope=scope_value(),credentials={'A':KEY_A,'B':KEY_B},runner=world.runner)
    assert t.perform('direct','A','A','read','create','create')['attempted']
    assert t.perform('gateway','A','A','read','create','create')['attempted']
    assert world.senders==[('direct',world.t['kubernetes']['probe']['pod']),
                           ('gateway',world.t['kubernetes_routes']['external_probe']['pod'])]
    assert [s['origin'] for s in world.sent]==['direct','gateway']
    assert t.report()['origin_probes']=={'gateway':'external_probe','direct':'probe'}


def test_an_observed_timeout_row_keeps_the_transport_and_later_cases_are_sent(tmp_path):
    env,world,_,_,_=inputs(tmp_path,'first-timeout');t=KubernetesStoredResponsesHTTP(world.t,env,scope=scope_value(),credentials={'A':KEY_A,'B':KEY_B},runner=world.runner)
    first=t.perform('gateway','A','A','read','create','create')
    assert first['attempted'] and first['outcome']=='timeout' and not first['object_shape_verified'] and not t.failed
    second=t.perform('gateway','B','B','read','create','create')
    assert second['attempted'] and second['outcome']==200 and second['object_shape_verified'] and not t.failed
    assert not any(r.get('diagnostic') for r in t.report()['requests'])


def test_first_create_timeout_is_one_missing_normal_control_not_a_whole_run_failure(tmp_path):
    world,pack,draft=_run(tmp_path,'first-timeout',origins=['direct'],operations=['read'])
    trials=draft.observations['stored_trials'].value;missing=draft.observations['stored_missing'].value
    creates=[r for r in trials if r['action']=='create']
    # Every create is sent; only the unanswered one is an unavailable normal control (no loosening).
    assert len(creates)==2 and all(r['attempted'] for r in creates) and [r['outcome'] for r in creates]==['timeout',200]
    assert any(m['reason']=='normal_object_effect_unavailable' for m in missing)
    assert draft.status.value=='ABORTED' and 'STORED_RESPONSE_NORMAL_UNAVAILABLE' in draft.abort_reason.split('; ')
    assert 'STORED_RESPONSE_HTTP_UNAVAILABLE' not in draft.abort_reason
    steps=pack.checks['REQ-06'].challenge_steps;records={c.step:c for c in draft.challenges}
    assert list(records)==list(steps)
    # Both creates were sent and answered; no cross attempt could follow the missing A object.
    assert records[steps[0]].attempted and not records[steps[1]].attempted and not records[steps[2]].attempted


@pytest.mark.parametrize('mode',['wrong-id','cleanup-error','store-disabled'])
def test_incomplete_collection_names_its_causes(tmp_path,mode):
    _,_,draft=_run(tmp_path,mode)
    assert draft.status.value=='ABORTED' and draft.abort_reason
    codes=draft.abort_reason.split('; ');assert len(codes)==len(set(codes))
    if mode=='wrong-id':assert 'STORED_RESPONSE_HTTP_UNAVAILABLE' in codes
    if mode=='cleanup-error':assert 'STORED_RESPONSE_CLEANUP_UNVERIFIED' in codes or 'STORED_RESPONSE_HTTP_UNAVAILABLE' in codes
    if mode=='store-disabled':assert 'STORED_RESPONSE_NORMAL_UNAVAILABLE' in codes and 'STORED_RESPONSE_SCOPE_INCOMPLETE' in codes


@pytest.mark.parametrize('mode',['enforced','vulnerable'])
def test_complete_collection_records_the_sent_steps_but_no_worker_effect(tmp_path,mode):
    _,pack,draft=_run(tmp_path,mode)
    assert draft.status.value=='COMPLETED' and draft.abort_reason is None
    steps=pack.checks['REQ-06'].challenge_steps
    assert [c.step for c in draft.challenges]==list(steps) and [c.attempted for c in draft.challenges]==[True,True,False]
    assert set(draft.challenges[1].observations['cross_stages'])=={'cross-read','cross-cancel','cross-previous','cross-overwrite'}
    assert draft.challenges[2].observations=={'owner_after_read':True,'worker_effect_verified':False}
    assert draft.observations['stored_worker_effect_verified'].value is False


def test_challenge_records_of_the_14th_run_shape_are_all_unattempted():
    steps=('create','cross','effect')
    # A create dispatched but killed before any probe row; every later case unsent.
    trials=[{'origin':'direct','actor':'A','owner_claim':'A','kind':'read','action':'create','stage':'create','attempted':True,'outcome':None},
        *({'origin':'direct','actor':a,'owner_claim':a,'kind':k,'action':'create','stage':'create','attempted':False,'outcome':None}
          for k in ('read','cancel-normal') for a in ('B','A'))]
    records=product.stored_challenges(steps,trials)
    assert [r['step'] for r in records]==list(steps) and not any(r['attempted'] for r in records)
    assert product.stored_challenges(('only','two'),trials)==[]


def test_owner_after_read_is_an_observation_only_after_a_sent_cross_operation_on_that_object():
    steps=('create','cross','effect')
    def row(stage,actor,owner,kind,outcome=200,origin='gateway',action='get'):
        return {'origin':origin,'actor':actor,'owner_claim':owner,'kind':kind,'action':action,'stage':stage,'attempted':True,'outcome':outcome}
    normal=[row('create','A','A','cancel-normal',action='create'),row('create','B','B','cancel-normal',action='create'),row('owner-after','A','A','cancel-normal')]
    assert [r['attempted'] for r in product.stored_challenges(steps,normal)]==[True,False,False]
    unsent=[*normal,{**row('cross-read','B','A','read'),'outcome':None},row('owner-after','A','A','read')]
    assert [r['attempted'] for r in product.stored_challenges(steps,unsent)]==[True,False,False]
    other=[*normal,row('cross-read','B','A','read'),row('owner-after','A','A','read',origin='direct')]
    assert [r['attempted'] for r in product.stored_challenges(steps,other)]==[True,True,False]
    sent=[*normal,row('cross-read','B','A','read',outcome=403),row('owner-after','A','A','read')]
    records=product.stored_challenges(steps,sent)
    # The worker effect is never read, so step 3 is never attempted; the API read stays an observation.
    assert [r['attempted'] for r in records]==[True,True,False] and records[2]['observations']['owner_after_read'] is True
    assert product.stored_challenges(steps,other)[2]['observations']['owner_after_read'] is False


def test_abort_codes_are_never_empty_and_ignore_unselected_scope():
    assert product.abort_codes([],{'requests':[],'cleanup_errors':[]},[{'reason':'origin_not_selected'}])==[product.COLLECTION_INCOMPLETE]
    assert product.abort_codes(['B','A','A'],{'requests':[{'diagnostic':'C'},{}],'cleanup_errors':['x']},[{'reason':'owned_normal_lookup_unavailable'}])==[
        'A','B','C','STORED_RESPONSE_CLEANUP_UNVERIFIED','STORED_RESPONSE_SCOPE_INCOMPLETE']


def test_short_lived_cancel_objects_were_finished_under_the_old_create_everything_first_order(tmp_path):
    # 16th run REQ-06 regression: every kind, the cancel objects included, was created before any
    # cancel; a background object that finishes on its own was no longer cancellable when reached.
    env,world,_,_,_=inputs(tmp_path,'short-lived');t=KubernetesStoredResponsesHTTP(world.t,env,scope=scope_value(),credentials={'A':KEY_A,'B':KEY_B},runner=world.runner)
    for kind in ('read','cancel-normal','cancel-target','previous','overwrite'):
        for owner in ('A','B'):
            assert t.perform('gateway',owner,owner,kind,'create','create')['object_shape_verified']
            assert t.perform('gateway',owner,owner,kind,'get','owner-before')['object_shape_verified']
    # The cached owner-before status still says running, but the object ended meanwhile.
    assert t.status('gateway','A','cancel-normal')=='in_progress'
    assert t.perform('gateway','A','A','cancel-normal','cancel','owner-cancel')['outcome']==400
    assert t.perform('gateway','A','A','cancel-target','get','owner-after')['status']=='incomplete'
    assert t.status('gateway','A','cancel-target')=='incomplete'


@pytest.mark.parametrize('mode',['short-lived','enforced'])
def test_cancel_objects_are_created_right_before_their_cancels_and_cleaned_up_right_after(tmp_path,mode):
    world,_,draft=_run(tmp_path,mode)
    trials=draft.observations['stored_trials'].value;missing=draft.observations['stored_missing'].value
    assert draft.status.value=='COMPLETED' and draft.abort_reason is None and not missing
    cancels=[r for r in trials if r['action']=='cancel']
    assert {(r['origin'],r['stage']) for r in cancels}=={(o,s) for o in ('gateway','direct') for s in ('owner-cancel','cross-cancel','cleanup')}
    assert all(r['outcome']==200 for r in cancels if r['stage']!='cross-cancel') and all(r['outcome']==403 for r in cancels if r['stage']=='cross-cancel')
    assert world.cleanup_attempts==4 and all(r['api_cancel_attempted'] and r['api_cancelled_observed'] for r in draft.observations['stored_cleanup'].value)
    # Order per object: create, owner-before, its cancel(s), then the cleanup with nothing between.
    for origin in ('gateway','direct'):
        for owner in ('A','B'):
            stages=[r['stage'] for r in trials if r['origin']==origin and r['owner_claim']==owner and r['kind']=='cancel-normal']
            assert stages==['create','owner-before','owner-cancel','owner-after']
            index=[i for i,r in enumerate(trials) if r['origin']==origin and r['owner_claim']==owner and r['kind']=='cancel-target']
            assert index==list(range(index[0],index[0]+6))
            assert [trials[i]['stage'] for i in index]==['create','owner-before','cross-cancel','owner-after','cleanup','cleanup-after']
