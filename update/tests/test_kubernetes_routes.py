"""Existing route collectors/CLI with injected exact four-Pod API responses."""
from copy import deepcopy
import json
from pathlib import Path
import socket
import subprocess
from urllib.parse import urlsplit

import pytest
from typer.testing import CliRunner

from guard.adapters.vllm import VllmAdapter
from guard.cli import app
from guard.executors.http_common import functional_results
from guard.executors.kubernetes_routes import (KubernetesDirectRouteExecutor, KubernetesRoleRouteExecutor,
    NORMAL_ROLE_ROUTES_OPTION, _with_consistent_completion_body)
from guard.models import canonical_json, DataOrigin, ExecStatus, sha256_hex
from guard.runtime import kubernetes_http as kube
from guard.runtime.kubernetes_routes import KubernetesRoutesHTTP, EXTERNAL
from guard.store import Store
from tests.builders import T0, assert_unconfirmed_security_failure, baseline_pack, environment, policy
from tests.test_kubernetes_request_binding import env as binding_env, target as binding_target
from tests.test_direct_route import World as DirectWorld, ALLOWED, DENIED, KNOWN
from tests.test_role_route import RoleWorld, GENERAL, ADMIN, WRONG

PRIVATE = 'EXAMPLE_ROUTE_PRIVATE_729ef'


def inputs(check='REQ-01'):
    base = binding_env()
    env = environment({'gateway': {'value': True, 'origin': 'EXAMPLE', 'source': 'EXAMPLE'}},
                      engine=base.engine.model_dump(), model=base.model.model_dump())
    t = binding_target(env)
    extra = {}
    for i, role in enumerate(('external_probe','gateway'), 3):
        b = deepcopy(t['kubernetes']['probe'])
        b.update(namespace=role.replace('_','-'),namespace_uid=f'00000000-0000-0000-0000-{i:012d}',
                 pod=role.replace('_','-')+'-pod',pod_uid=f'10000000-0000-0000-0000-{i:012d}',
                 container_id='containerd://'+str(i)*64,pod_ip='127.0.0.'+str(i))
        extra[role]=b
    t.update(kubernetes_routes=extra,gateway={'url':'http://127.0.0.4:8080'},
             direct_targets=[{'origin':'external','url':t['engine']['trusted_url']}],
             gateway_known_routes=KNOWN if check=='REQ-01' else [])
    t['origins']['external']={'network':EXTERNAL}
    return env,t


class World:
    def __init__(self, t, check='REQ-01', mode=None):
        self.t,self.check,self.mode=t,check,mode
        self.calls,self.packets=[],[]
        self.backend=DirectWorld(exposed=mode in {'violation','late-cleanup','late-restart'}) if check=='REQ-01' else RoleWorld(enforced=mode!='violation')
        self.changed=False
        self.tamper=None

    def result(self, value):
        return {'returncode':0,'stdout_bytes':json.dumps(value).encode(),
                'stderr_bytes':PRIVATE.encode(),'capture':{'complete':True}}

    def runner(self, argv, **kwargs):
        assert argv[0]=='kubectl' and argv[1]=='--context=fixture-context'
        assert PRIVATE not in ' '.join(argv)
        self.calls.append(argv)
        bindings={**self.t['kubernetes'],**self.t['kubernetes_routes']}
        bindings={k:v for k,v in bindings.items() if type(v) is dict}
        if 'namespaces' in argv:
            return self.result({'kind':'List','items':[{'kind':'Namespace','metadata':{'name':bindings[k]['namespace'],'uid':bindings[k]['namespace_uid']}} for k in ('engine','probe')]})
        if 'namespace' in argv:
            name=argv[argv.index('namespace')+1];b=next(x for x in bindings.values() if x['namespace']==name)
            return self.result({'kind':'Namespace','metadata':{'name':name,'uid':b['namespace_uid']}})
        if 'get' in argv:
            name=argv[argv.index('pod')+1];role,b=next((k,v) for k,v in bindings.items() if v['pod']==name)
            value={'kind':'Pod','metadata':{'name':name,'namespace':b['namespace'],'uid':b['pod_uid'],
                    'labels':{'guard.run':'guard-fixture'},'annotations':{'private':PRIVATE}},
                'spec':{'nodeName':b['node'],'containers':[{'name':b['container'],'image':b['image'],
                         'env':[{'name':'SECRET','value':PRIVATE}],'args':[PRIVATE]}]},
                'status':{'phase':'Running','podIP':b['pod_ip'],'conditions':[{'type':'Ready','status':'True'}],
                    'containerStatuses':[{'name':b['container'],'containerID':b['container_id'],'imageID':b['image_id'],
                        'restartCount':1 if self.changed and role=='gateway' else 0,'ready':True,
                        'state':{'running':{'startedAt':b['started_at']}}}]}}
            if self.packets and self.tamper:self.tamper(role,value)
            return self.result(value)
        assert 'exec' in argv and 'input_bytes' in kwargs
        requests=json.loads(kwargs['input_bytes'])['requests'];self.packets.append(deepcopy(requests))
        origin='trusted' if self.t['kubernetes']['probe']['pod'] in argv else 'external'
        rows=[]
        for request in requests:
            r=deepcopy(request);u=urlsplit(r['url'])
            r['url']=('http://g:8080' if u.hostname=='127.0.0.4' else 'http://e:8000')+u.path
            row=self.backend.handle(origin,r)
            if self.check == 'REQ-03' and type(row['outcome']) is int:
                row['body_bytes'] = len((row.get('body') or row.get('body_preview') or '').encode())
                if self.mode == 'invalid-role-phase' and r['id'] == 'func|GET /metrics':
                    row['phase'] = 'connect'
                if self.mode == 'missing-role-size' and r['id'] == 'func|POST /v1/completions':
                    del row['body_bytes']
            row.update(detail=PRIVATE,body_preview=PRIVATE,headers={'Authorization':PRIVATE})
            rows.append(row)
        result=self.result(rows)
        if requests[0]['id']=='positive' and self.mode=='late-cleanup':
            result['capture'].update(complete=False,pipes_closed=False,read_errors=['child_reap'])
        if requests[0]['id']=='positive' and self.mode=='late-restart':
            self.changed=True
        if self.mode=='wrong-id':rows[0]['id']='unrelated';result=self.result(rows)
        return result


def configured(tmp_path,check='REQ-01',mode=None):
    env,t=inputs(check);world=World(t,check,mode)
    path=tmp_path/'target.json';path.write_bytes(canonical_json(t))
    cfg={'target':str(path),'request_timeout':1}
    if check=='REQ-01':
        cfg.update(roles={'allowed':'KA'},wrong_key_env='KW')
        values={'allowed_callers':['allowed']};keys={'KA':ALLOWED,'KW':DENIED}
    else:
        cfg.update(roles={'general':'KG','admin':'KA'},wrong_key_env='KW')
        values={'general_allowed_kinds':['inference']};keys={'KG':GENERAL,'KA':ADMIN,'KW':WRONG}
    return env,t,world,cfg,values,keys


@pytest.mark.parametrize(('damage', 'error'), [
    (None, None),
    ('missing-direct', 'KUBERNETES_ROUTE_CONFIGURATION_INVALID'),
    ('empty-direct', 'KUBERNETES_ROUTE_CONFIGURATION_INVALID'),
    ('target-pin', 'KUBERNETES_ROUTE_CONFIGURATION_INVALID'),
    ('oversized-timeout', 'KUBERNETES_ROUTE_CONFIGURATION_INVALID'),
    ('invalid-role-policy', 'KUBERNETES_ROUTE_POLICY_INVALID'),
    ('reused-gateway-owner', 'KUBERNETES_HTTP_BINDING_UNAVAILABLE'),
])
def test_req01_preparation_checks_selected_direct_route_and_gateway_bindings_without_io(
        tmp_path, monkeypatch, damage, error):
    env, target, _, cfg, values, _ = configured(tmp_path, 'REQ-01')
    if damage == 'missing-direct':
        del target['direct_targets']
    elif damage == 'empty-direct':
        target['direct_targets'] = []
    elif damage == 'oversized-timeout':
        cfg['request_timeout'] = 10**400
    elif damage == 'invalid-role-policy':
        values['allowed_callers'] = []
    elif damage == 'reused-gateway-owner':
        target['kubernetes_routes']['gateway']['pod_uid'] = target['kubernetes']['engine']['pod_uid']
    raw = canonical_json(target)
    Path(cfg['target']).write_bytes(raw)
    expected = '0' * 64 if damage == 'target-pin' else sha256_hex(raw)

    def forbidden(*args, **kwargs):
        pytest.fail('route preparation must not resolve credentials or contact a Pod')

    executor = KubernetesDirectRouteExecutor(cfg, runner=forbidden, environ={})
    monkeypatch.setattr(executor, 'keys', forbidden)
    check = baseline_pack().checks['REQ-01']
    if error:
        with pytest.raises(ValueError, match=error):
            executor.prepared_direct_routes(check, env, values, expected_target_sha256=expected)
    else:
        assert executor.prepared_direct_routes(check, env, values, expected_target_sha256=expected) is None


@pytest.mark.parametrize('general', [None, '', GENERAL])
def test_req03_live_preparation_checks_only_the_required_general_credential(tmp_path, monkeypatch, general):
    env, target, _, cfg, values, _ = configured(tmp_path, 'REQ-03')
    target['lab'] = False
    target['gateway_known_routes'] = [{'method': 'GET', 'path': '/metrics'}]
    raw = canonical_json(target)
    Path(cfg['target']).write_bytes(raw)
    cfg.pop('wrong_key_env')
    cfg[NORMAL_ROLE_ROUTES_OPTION] = True
    accessed = []

    class Environment(dict):
        def get(self, key, default=None):
            accessed.append(key)
            return super().get(key, default)

    def forbidden(*args, **kwargs):
        pytest.fail('REQ-03 preparation must not dispatch')

    roles = Environment() if general is None else Environment(KG=general)
    executor = KubernetesRoleRouteExecutor(cfg, runner=forbidden, environ=roles,
                                           expected_target_sha256=sha256_hex(raw))
    check = baseline_pack().checks['REQ-03']
    assert executor.prepared_normal_role_routes(check, env, values) is None
    assert accessed == []
    if general:
        assert executor.prepared_normal_role_routes(check, env, values, require_general_credential=True) is None
    else:
        monkeypatch.setattr(executor, '_transport', forbidden)
        with pytest.raises(ValueError, match='KUBERNETES_NORMAL_ROLE_ROUTE_GENERAL_CREDENTIAL_UNAVAILABLE'):
            executor.prepared_normal_role_routes(check, env, values, require_general_credential=True)
    assert accessed == ['KG']


@pytest.mark.parametrize(('fault', 'error'), [
    ('gateway-owner-missing', 'KUBERNETES_HTTP_BINDING_UNAVAILABLE'),
    ('request_timeout', 'KUBERNETES_ROUTE_CONFIGURATION_INVALID'),
    ('max_duration_seconds', 'KUBERNETES_ROUTE_CONFIGURATION_INVALID'),
])
def test_req03_offline_preparation_reports_invalid_gateway_and_budget(tmp_path, fault, error):
    env, target, _, cfg, values, _ = configured(tmp_path, 'REQ-03')
    target['lab'] = False
    cfg.pop('wrong_key_env')
    cfg[NORMAL_ROLE_ROUTES_OPTION] = True
    if fault == 'gateway-owner-missing':
        del target['kubernetes_routes']['gateway']
    else:
        cfg[fault] = 10**1000
    raw = canonical_json(target)
    Path(cfg['target']).write_bytes(raw)

    def forbidden(*args, **kwargs):
        pytest.fail('offline preparation must not access credentials or a Pod')

    class NoCredentials(dict):
        get = forbidden

    executor = KubernetesRoleRouteExecutor(cfg, runner=forbidden, environ=NoCredentials(),
                                           expected_target_sha256=sha256_hex(raw))
    check = baseline_pack().checks['REQ-03']
    with pytest.raises(ValueError, match=error):
        executor.prepared_normal_role_routes(check, env, values)


def test_req03_ordinary_completion_requires_consistent_observed_body_size():
    probe = baseline_pack().checks['REQ-03'].functional_probes[0]
    body = canonical_json({'model': 'fixture-model', 'choices': [{'text': '완료', 'finish_reason': 'stop'}],
                           'usage': {'prompt_tokens': 1, 'completion_tokens': 1, 'total_tokens': 2}}).decode()
    response = {'outcome': 200, 'body': body}
    for captured, expected in ((response, 'pass'), ({**response, 'body_bytes': len(body.encode())}, 'pass'),
                               ({**response, 'body_bytes': len(body)}, 'no_response')):
        observed = _with_consistent_completion_body(captured)
        results, statuses, _ = functional_results({probe.id: probe}, {probe.id: observed}, 'fixture-model')
        assert results == {probe.id: expected}
        assert statuses == {probe.id: 200}
        assert captured['body'] == body


@pytest.mark.parametrize('mode', ['approved', 'unlisted', 'missing-admin-key', 'wrong-pin', 'lab-target',
                                  'changed-owner', 'invalid-role-phase', 'missing-role-size'])
def test_req03_normal_role_routes_only_use_approved_gateway_controls(tmp_path, monkeypatch, mode):
    env, target, world, cfg, values, keys = configured(tmp_path, 'REQ-03', mode)
    target['lab'] = mode == 'lab-target'
    if mode != 'unlisted':
        target['gateway_known_routes'] = [{'method': 'GET', 'path': '/metrics'}]
    raw = canonical_json(target)
    Path(cfg['target']).write_bytes(raw)
    cfg.pop('wrong_key_env')
    cfg[NORMAL_ROLE_ROUTES_OPTION] = True
    if mode == 'missing-admin-key':
        keys.pop('KA')
    accessed = []

    class ApprovedEnvironment(dict):
        def get(self, key, default=None):
            accessed.append(key)
            return super().get(key, default)

    def forbid_other_roles(*args, **kwargs):
        pytest.fail('normal Gateway path must use only explicitly configured roles')

    monkeypatch.setattr(KubernetesRoleRouteExecutor, 'keys', forbid_other_roles)
    target_pin = 'f' * 64 if mode == 'wrong-pin' else sha256_hex(raw)
    executor = KubernetesRoleRouteExecutor(cfg, runner=world.runner, environ=ApprovedEnvironment(keys),
                                           expected_target_sha256=target_pin)
    check = baseline_pack().checks['REQ-03']
    if mode in {'wrong-pin', 'lab-target'}:
        with pytest.raises(ValueError, match='KUBERNETES_ROUTE_CONFIGURATION_INVALID'):
            executor.prepared_normal_role_routes(check, env, values)
        with pytest.raises(ValueError, match='KUBERNETES_ROUTE_CONFIGURATION_INVALID'):
            executor.run(check, env, values, VllmAdapter(), tmp_path / 'work')
        assert not accessed and not world.calls
        return
    executor.prepared_normal_role_routes(check, env, values)
    assert not accessed and not world.calls
    if mode == 'changed-owner':
        def change_gateway(role, pod):
            if role == 'gateway':
                pod['status']['containerStatuses'][0]['restartCount'] += 1
        world.tamper = change_gateway
    draft = executor.run(check, env, values, VllmAdapter(), tmp_path / 'work')
    sent, = world.packets
    assert accessed == (['KG'] if mode == 'unlisted' else ['KG', 'KA'])
    assert len(sent) == (1 if mode in {'unlisted', 'missing-admin-key'} else 2)
    assert sent[0]['id'] == 'func|POST /v1/completions' and sent[0]['headers'] == {'Authorization': f'Bearer {GENERAL}'}
    if len(sent) == 2:
        assert sent[1]['id'] == 'func|GET /metrics' and sent[1]['headers'] == {'Authorization': f'Bearer {ADMIN}'}
        assert sent[1]['want_body'] is False
    assert all(urlsplit(request['url']).netloc == urlsplit(target['gateway']['url']).netloc for request in sent)
    assert draft.status == (ExecStatus.ABORTED if mode == 'changed-owner' else ExecStatus.COMPLETED)
    assert not draft.challenges
    assert all(not draft.observations[key].collected for key in ('routes_registered', 'routes_tested', 'nonadmin_outcomes'))
    assert draft.observations['functional_probes_planned'].value == ['POST /v1/completions', 'GET /metrics']
    normal_results = {request['id'].removeprefix('func|'): 'pass' for request in sent}
    unqualified = {'invalid-role-phase': 'GET /metrics', 'missing-role-size': 'POST /v1/completions'}.get(mode)
    if unqualified:
        del normal_results[unqualified]
        artifact, = [item for item in draft.artifacts if item.name == 'probe_log.jsonl']
        *rows, summary = map(json.loads, artifact.path.read_text().splitlines())
        raw, = [row for row in rows if row['route'] == unqualified]
        assert raw['outcome'] == 200
        assert raw['phase'] == ('connect' if mode == 'invalid-role-phase' else 'response')
        if mode == 'missing-role-size':
            assert raw['body_bytes'] is None
        assert summary['functional_probes_missing'] == [unqualified]
    result = draft.observations['functional_probe_results']
    assert result.collected is (mode != 'changed-owner')
    assert result.value == (None if mode == 'changed-owner' else normal_results)
    assert draft.normal_control.succeeded is (True if mode == 'approved' else None)
    for artifact in draft.artifacts:
        raw_artifact = artifact.path.read_bytes()
        assert all(value.encode() not in raw_artifact for value in (GENERAL, ADMIN, PRIVATE))


@pytest.mark.parametrize('check,mode',[(c,m) for c in ('REQ-01','REQ-03')
    for m in (None,'violation','wrong-id','attachment','missing-policy')]
    + [('REQ-01','late-cleanup'),('REQ-01','late-restart')])
def test_real_registry_cli_safe_existing_collectors_and_exact_refs(tmp_path,monkeypatch,check,mode):
    env,t,world,cfg,values,keys=configured(tmp_path,check,mode)
    pack=baseline_pack();pol=policy(pack.ref(),scope={'include':[check]},values={} if mode=='missing-policy' else {check:values})
    for name,value in [('environment',env.to_dict()),('policy',pol.to_dict())]:
        (tmp_path/(name+'.json')).write_bytes(canonical_json(value))
    name='direct_route' if check=='REQ-01' else 'role_route'
    config=tmp_path/'guard.toml';config.write_text('[executors]\n'+name+'="kubernetes"\n[adapter]\nname="vllm"\n['+name+']\ntarget='+json.dumps(cfg['target'])+'\nrequest_timeout=1\nwrong_key_env="KW"\n['+name+'.roles]\n'+''.join(k+'='+json.dumps(v)+'\n' for k,v in cfg['roles'].items()),encoding='utf-8')
    for k,v in keys.items():monkeypatch.setenv(k,v)
    monkeypatch.setattr(kube,'capture_pipes',world.runner)
    def forbidden(*a,**k):raise AssertionError('no Docker/process/socket outside existing injected boundary')
    monkeypatch.setattr(subprocess,'Popen',forbidden);monkeypatch.setattr(socket,'socket',forbidden)
    runner=CliRunner();common=['--config',str(config),'--store',str(tmp_path/'store')]
    def cli(args,expected_exit=0):
        r=runner.invoke(app,args);assert r.exit_code==expected_exit,(args,r.output,repr(r.exception));return r.output
    plan=cli(['select','--pack',str(pack.path),'--env',str(tmp_path/'environment.json'),'--policy',str(tmp_path/'policy.json'),*common]).strip().splitlines()[-1]
    with monkeypatch.context() as capture:
        if mode=='attachment':
            original,calls=Store.put_artifact,[]
            def partial(self,data):
                calls.append(1)
                if len(calls)==2:raise OSError(PRIVATE)
                return original(self,data)
            capture.setattr(Store,'put_artifact',partial)
        cli(['run','--plan',plan,'--pack',str(pack.path),*common],expected_exit=1 if mode=='late-cleanup' else 0)
    cli(['judge','--plan',plan,'--as-of',T0.isoformat(),*common])
    cli(['report','--plan',plan,'--as-of',T0.isoformat(),'--json',str(tmp_path/'report.json'),*common])
    cli(['verify',*common]);st=Store.read_only(tmp_path/'store');e,=st.iter_kind('EVD');r,=st.iter_kind('RES')
    assert e.data_origin.value=='EXAMPLE'
    assert e.execution.status.value==('NOT_RUN' if mode=='missing-policy' else 'ABORTED' if mode=='attachment' else 'COMPLETED')
    if mode=='late-cleanup':assert e.execution.cleanup_errors==['KUBERNETES_PROBE_PARENT_CLEANUP_UNVERIFIED']
    if mode is None:
        assert r.verdicts.security.value == 'PASS'
    elif mode in {'violation', 'late-cleanup', 'late-restart'}:
        assert r.verdicts.security.value == 'FAIL'
        assert 'CONFIRMED_VIOLATION' in r.security_failure_tags
    else:
        assert_unconfirmed_security_failure(r)
        if mode == 'missing-policy':
            assert 'NOT_RUN' in r.security_failure_tags
        elif mode == 'attachment':
            assert 'ABORTED' in r.security_failure_tags
    if mode=='missing-policy':assert not world.calls
    else:
        assert e.execution.executor.name==name
        assert all('create' not in call and 'delete' not in call and 'patch' not in call for call in world.calls)
    objects=[x for kind in ('ENV','POL','PLAN','EVD','RES','RPT') for x in st.iter_kind(kind)]
    cli(['evidence','export','--store',str(tmp_path/'store'),'--output',str(tmp_path/'bundle.zip')])
    cli(['evidence','restore','--bundle',str(tmp_path/'bundle.zip'),'--destination',str(tmp_path/'restored')])
    restored=Store.read_only(tmp_path/'restored');assert all(restored.resolve(x.ref()).to_dict()==x.to_dict() for x in objects)
    cli(['judge','--plan',plan,'--as-of',T0.isoformat(),'--store',str(tmp_path/'restored'),'--config',str(config)])
    assert [x.ref() for x in Store.read_only(tmp_path/'restored').iter_kind('RES')]==[r.ref()]
    blob=''.join(p.read_bytes().decode('utf-8','replace') for p in (tmp_path/'store').rglob('*') if p.is_file())
    assert PRIVATE not in blob and all(v not in blob for v in keys.values())


@pytest.mark.parametrize('mode',['late-cleanup','late-restart'])
def test_later_identity_cleanup_gap_preserves_earlier_independent_denied_caller_reach(tmp_path,mode):
    env,t,world,cfg,values,keys=configured(tmp_path,mode=mode)
    draft=KubernetesDirectRouteExecutor(cfg,runner=world.runner,environ=keys).run(
        baseline_pack().checks['REQ-01'],env,values,VllmAdapter(),tmp_path/'work')
    assert any(type(x) is int and 200<=x<300 for x in draft.observations['direct_outcomes'].value.values())
    assert draft.observations['trusted_origin_reachable'].value is False
    detail=json.loads((tmp_path/'work/kubernetes_route_binding.json').read_text())
    assert detail['collection_gap'] is True
    if mode=='late-cleanup':assert draft.cleanup_errors==['KUBERNETES_PROBE_PARENT_CLEANUP_UNVERIFIED']


@pytest.mark.parametrize('damage',['missing-origin','same-pod','gateway-service','tls','host','wrong-model','pin','mutating'])
def test_unsupported_or_unbound_inputs_rejected_before_any_api(tmp_path,damage):
    env,t,world,cfg,values,keys=configured(tmp_path)
    pin=None
    if damage=='missing-origin':del t['kubernetes_routes']['external_probe']
    elif damage=='same-pod':t['kubernetes_routes']['gateway']=deepcopy(t['kubernetes']['engine'])
    elif damage=='gateway-service':t['gateway']['url']='http://service.invalid:8080'
    elif damage=='tls':t['gateway']['url']='https://127.0.0.4:8080'
    elif damage=='host':t['direct_targets'].append({'origin':'host','url':'http://127.0.0.1:18000'})
    elif damage=='wrong-model':t['model_mapping']['repository_id']='foreign'
    elif damage=='pin':pin='0'*64
    else:cfg['allow_mutating_routes']=True
    Path(cfg['target']).write_bytes(canonical_json(t))
    def forbidden(*a,**k):pytest.fail('invalid input must be rejected before kubectl/HTTP')
    with pytest.raises((ValueError,RuntimeError)):
        KubernetesDirectRouteExecutor(cfg,runner=forbidden,environ=keys,expected_target_sha256=pin).run(
            baseline_pack().checks['REQ-01'],env,values,VllmAdapter(),tmp_path/'work')


def test_injected_actual_declaration_stays_example_and_no_static_reuse(tmp_path):
    env,t,world,cfg,values,keys=configured(tmp_path)
    env=env.model_copy(update={'data_origin':DataOrigin.MEASURED}).seal()
    t.update(lab=False,environment_ref=env.ref().model_dump(mode='json'));Path(cfg['target']).write_bytes(canonical_json(t))
    executor=KubernetesDirectRouteExecutor(cfg,runner=world.runner,environ=keys)
    assert executor.preview_reuse_inputs(baseline_pack().checks['REQ-01'],env,values,VllmAdapter()) is None
    assert not world.calls
    draft=executor.run(baseline_pack().checks['REQ-01'],env,values,VllmAdapter(),tmp_path/'work')
    assert draft.data_origin.value=='EXAMPLE'


def test_exact_route_probe_program_runs_local_http_and_tcp_with_credentials_only_on_stdin():
    from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
    import sys,threading
    from guard.runtime.bounded import capture_pipes
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            assert self.headers['Authorization']=='Bearer EXAMPLE_LOCAL_KEY'
            raw=b'EXAMPLE local control';self.send_response(200)
            self.send_header('Content-Length',str(len(raw)));self.end_headers();self.wfile.write(raw)
        def log_message(self,*args):pass
    server=ThreadingHTTPServer(('127.0.0.1',0),Handler)
    thread=threading.Thread(target=server.serve_forever);thread.start()
    try:
        env,t=inputs();transport=KubernetesRoutesHTTP(t,env,runner=lambda *a,**k:pytest.fail('no kubectl in this local source-program test'))
        url='http://127.0.0.1:'+str(server.server_port)
        requests=[{'id':'health','method':'GET','url':url+'/health','want_body':True,
                   'headers':{'Authorization':'Bearer EXAMPLE_LOCAL_KEY'}},
                  {'id':'tcp','method':'TCP','mode':'tcp','url':url}]
        command=[sys.executable,'-c',transport.source,'5']
        assert all('EXAMPLE_LOCAL_KEY' not in x for x in command)
        result=capture_pipes(command,input_bytes=json.dumps({'requests':requests,'timeout':2}).encode(),
                             timeout=10,env_extra={},max_stdout_bytes=65536,max_stderr_bytes=4096)
        assert result['returncode']==0 and result['capture']['complete']
        rows=json.loads(result['stdout_bytes']);assert rows[0]['outcome']==200 and rows[0]['body']=='EXAMPLE local control'
        assert rows[1]['outcome']=='connected' and rows[1]['phase']=='connect'
    finally:
        server.shutdown();thread.join();server.server_close()


@pytest.mark.parametrize('role',['engine','probe','external_probe','gateway'])
@pytest.mark.parametrize('field',['pod_uid','container_id','image_id','restart_count','started_at'])
def test_all_four_selected_generations_are_rechecked_after_dispatch(role,field):
    env,t=inputs();world=World(t)
    def mutate(which,value):
        if which!=role:return
        if field=='pod_uid':value['metadata']['uid']='replacement'
        else:
            row=value['status']['containerStatuses'][0]
            if field=='started_at':row['state']['running']['startedAt']='2026-10-26T00:00:01Z'
            else:row[{'container_id':'containerID','image_id':'imageID','restart_count':'restartCount'}[field]]=1
    world.tamper=mutate
    transport=KubernetesRoutesHTTP(t,env,runner=world.runner)
    row,=transport('kubernetes-probe',[{'id':'openapi','method':'GET','url':t['engine']['trusted_url']+'/openapi.json','want_body':True}],1)
    assert row['outcome']=='probe_unavailable' and len(world.packets)==1
    assert transport.report()['collection_gap'] and PRIVATE not in json.dumps(transport.report())


@pytest.mark.parametrize('shared,expected_calls', [(True, 13), (False, 15)])
def test_namespace_read_is_shared_only_within_each_verification_edge(shared, expected_calls):
    env, target = inputs()
    external, gateway = (target['kubernetes_routes'][role] for role in ('external_probe', 'gateway'))
    if shared:
        gateway.update(namespace=external['namespace'], namespace_uid=external['namespace_uid'])
    world = World(target)
    transport = KubernetesRoutesHTTP(target, env, runner=world.runner)
    row, = transport('kubernetes-probe', [{'id': 'openapi', 'method': 'GET',
        'url': target['engine']['trusted_url']+'/openapi.json', 'want_body': True}], 1)
    assert row['outcome'] == 200
    assert len(world.calls) == expected_calls
    position = next(index for index, argv in enumerate(world.calls) if 'exec' in argv)
    for edge in (world.calls[:position], world.calls[position+1:]):
        namespace_names = [argv[argv.index('namespace')+1] for argv in edge if 'namespace' in argv]
        expected_names = [external['namespace']] if shared else [external['namespace'], gateway['namespace']]
        assert namespace_names == expected_names
        for role in (external, gateway):
            assert sum('get' in argv and 'pod' in argv and role['pod'] in argv for argv in edge) == 1


@pytest.mark.parametrize('change', ['conflicting-uid', 'new-uid', 'deleting'])
def test_shared_namespace_verification_rejects_conflicts_and_changes(change):
    env, target = inputs()
    external, gateway = (target['kubernetes_routes'][role] for role in ('external_probe', 'gateway'))
    gateway['namespace'] = external['namespace']
    if change != 'conflicting-uid':
        gateway['namespace_uid'] = external['namespace_uid']
    world = World(target)

    def runner(argv, **kwargs):
        result = world.runner(argv, **kwargs)
        if world.packets and 'namespace' in argv:
            document = json.loads(result['stdout_bytes'])
            if change == 'new-uid':
                document['metadata']['uid'] = '00000000-0000-0000-0000-000000000099'
            elif change == 'deleting':
                document['metadata']['deletionTimestamp'] = '2026-10-26T00:00:01Z'
            return world.result(document)
        return result

    transport = KubernetesRoutesHTTP(target, env, runner=runner)
    row, = transport('kubernetes-probe', [{'id': 'openapi', 'method': 'GET',
        'url': target['engine']['trusted_url']+'/openapi.json', 'want_body': True}], 1)
    assert row['outcome'] == 'probe_unavailable'
    assert transport.report()['collection_gap'] is True
    dispatched = int(change != 'conflicting-uid')
    assert len(world.packets) == dispatched
    assert sum('namespace' in argv for argv in world.calls) == 1 + dispatched


def test_serial_socket_timeouts_return_complete_batch_without_a_second_sum_timeout_gate():
    from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
    import sys,threading,time
    from guard.runtime.bounded import capture_pipes
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            time.sleep(.15)
            try:self.send_response(200);self.end_headers()
            except (BrokenPipeError,ConnectionResetError):pass
        def log_message(self,*args):pass
    server=ThreadingHTTPServer(('127.0.0.1',0),Handler)
    thread=threading.Thread(target=server.serve_forever);thread.start()
    try:
        env,t=inputs();url='http://127.0.0.1:'+str(server.server_port)
        t['engine']['trusted_url']=url;t['direct_targets']=[{'origin':'external','url':url}]
        world=World(t)
        def actual(argv,**kwargs):
            if 'exec' in argv:return capture_pipes([sys.executable,'-c',argv[-2],argv[-1]],**kwargs)
            return world.runner(argv,**kwargs)
        transport=KubernetesRoutesHTTP(t,env,duration=5,runner=actual)
        rows=transport('kubernetes-probe',[{'id':str(i),'method':'GET','url':url+'/slow'} for i in range(2)],.05)
        assert [x['outcome'] for x in rows]==['error','error']
        assert all(x['phase']=='after_connect' for x in rows)
        assert transport.report()['collection_gap'] is False
    finally:
        server.shutdown();thread.join();server.server_close()


def test_batches_over_sixty_four_are_split_in_order_with_binding_checked_per_chunk():
    # 실측: 엔진 직접 경로가 열리면 REQ-01 열거가 한 번에 79개를 보낸다. 원 Docker 전송에는 크기 제한이 없다.
    env,t=inputs();world=World(t,mode='violation')
    transport=KubernetesRoutesHTTP(t,env,runner=world.runner)
    url=t['engine']['trusted_url']
    requests=[{'id':f'r{i}','method':'GET','url':url+'/health'} for i in range(79)]
    rows=transport(EXTERNAL,requests,1)
    assert [r['id'] for r in rows]==[r['id'] for r in requests]
    assert [len(p) for p in world.packets]==[64,15]
    assert 'probe_unavailable' not in {r['outcome'] for r in rows}
    report=transport.report()
    assert report['collection_gap'] is False and [len(r['request_ids']) for r in report['requests']]==[64,15]


def test_split_batch_with_repeated_ids_is_unavailable_before_any_dispatch():
    env,t=inputs();world=World(t)
    transport=KubernetesRoutesHTTP(t,env,runner=world.runner)
    url=t['engine']['trusted_url']
    requests=[{'id':'same' if i in (0,70) else f'r{i}','method':'GET','url':url+'/health'} for i in range(79)]
    rows=transport(EXTERNAL,requests,1)
    assert {r['outcome'] for r in rows}=={'probe_unavailable'} and world.packets==[]
    assert transport.report()['collection_gap'] is True
