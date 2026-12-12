"""Real fixed native auth + real ASGI peers, no engine/server/network.

The endpoint belongs to this EXAMPLE test. It never demonstrates an actual
SGLang model/admin handler, live issuer, independent reception or GPU effect.
"""
from pathlib import Path
import json,os,subprocess,sys,uuid
import pytest
from guard.models import Environment,Policy,canonical_json,sha256_hex
from tests.builders import environment,policy
from guard_sglang.native_c.trial_scope import MODEL_ID,MODEL_REVISION
from guard_sglang.native_c.native_auth import prepare_native_auth
from guard_sglang.native_c.auth_http import read_auth_http,join_native_auth_http

CHILD=r'''
import asyncio,hashlib,importlib,json,sys,time,types
from pathlib import Path
from guard.models import Environment,Policy,canonical_json
from guard_sglang.native_c.auth_http import prepare_auth_http,AuthHTTPWitness,SelectedAuthHTTPMiddleware,bind_native_auth_observer,auth_http_assets
cfg=json.loads(Path(sys.argv[1]).read_bytes());prepared=cfg['native'];sys.path.insert(0,sys.argv[2])
def load(name):
    raw=(Path('/guard-lifecycle')/name).read_bytes();assert hashlib.sha256(raw).hexdigest()==prepared['assets'][name]['sha256']
    m=types.ModuleType('_owned_auth_http_'+name.replace('.','_'));m.__file__=str(Path('/guard-lifecycle')/name)
    exec(compile(raw,m.__file__,'exec',dont_inherit=True,optimize=0),vars(m));return m
base=load('auth-decision-base.py');sensor=load('auth-decision-sensor.py')
sensor.configure(base,prepared['version'],prepared['assets']['auth-decision-settings.json']['sha256'])
context=base._context();stamp=time.monotonic_ns()
http=prepare_auth_http(env=Environment.model_validate(cfg['env']),policy=Policy.model_validate(cfg['policy']),native_prepared=prepared,
    plan_sha256='a'*64,target_sha256='b'*64,attempt_sha256='c'*64,context=context,
    request_header_sha256=hashlib.sha256(b'EXAMPLE-owned-one-request').hexdigest(),method='GET',path='/get_model_info',
    window_ns={'start_ns':stamp,'end_ns':stamp+10**10})
witness=AuthHTTPWitness(http,context_provider=base._context)
if cfg['mode']!='unbound':bind_native_auth_observer(base,witness,native_sensor_sha256=prepared['assets']['auth-decision-sensor.py']['sha256'])
if cfg['mode']=='bootstrap':
    # The real generated bootstrap, not just direct configure calls.
    import runpy
    # The first private observer was never installed; generated composition is
    # the only installed one. It rebuilds its own fresh private module objects.
    for name,body in auth_http_assets(http,prepared).items():(Path('/guard-lifecycle')/name).write_bytes(body)
    ns=runpy.run_path('/guard-lifecycle/auth-http-bootstrap.py');base=ns['base'];witness=ns['witness']
else:assert base.install(prepared['settings_path'],open_sink=True)
auth=importlib.import_module('sglang.srt.utils.auth')
from fastapi import FastAPI
app=FastAPI();actual_endpoint_calls=[]
level=auth.AuthLevel.ADMIN_OPTIONAL if cfg['mode']=='deny' else auth.AuthLevel.NORMAL
@app.get('/get_model_info')
@auth.auth_level(level)
async def owned_endpoint():actual_endpoint_calls.append(True);return {'EXAMPLE-owned-control':True}
auth.add_api_key_middleware(app,api_key='EXAMPLE-API-KEY',admin_api_key='EXAMPLE-ADMIN-KEY')
if cfg['mode']=='clone':
    class CopiedScopeMiddleware:
        def __init__(self,app):self.app=app
        async def __call__(self,scope,receive,send):return await self.app(dict(scope),receive,send)
    from starlette.middleware import Middleware
    app.user_middleware.insert(1,Middleware(CopiedScopeMiddleware))
if cfg['mode']=='unbound':
    # Unbound standalone ASGI observations intentionally cannot qualify.
    app.add_middleware(SelectedAuthHTTPMiddleware,witness=witness);witness.attachment_count+=1
async def run():
    messages=[]
    scope={'type':'http','http_version':'1.1','method':'GET','scheme':'http','path':'/get_model_info','raw_path':b'/get_model_info',
        'query_string':b'','root_path':'','server':('EXAMPLE.invalid',80),'client':('127.0.0.1',1),
        'headers':[(b'x-request-id',b'EXAMPLE-owned-one-request'),(b'authorization',b'Bearer EXAMPLE-API-KEY')]}
    async def receive():return {'type':'http.request','body':b'','more_body':False}
    async def send(message):messages.append(message)
    await app(scope,receive,send)
    assert messages[0]['status']==(401 if cfg['mode']=='deny' else 200)
    if cfg['mode']=='repeated':await app(scope,receive,send)
asyncio.run(run())
assert bool(actual_endpoint_calls)==(cfg['mode']!='deny')
from guard_sglang.native_c.auth_http_bridge import seal_to_private_directory
if cfg['mode']=='bootstrap':ref=ns['seal_http']()
else:ref=seal_to_private_directory(witness,base)
published=Path(prepared['data_directory'])/ref['name'];raw=published.read_bytes()
assert published.stat().st_mode&0o777==0o600 and hashlib.sha256(raw).hexdigest()==ref['sha256']
out=Path(sys.argv[3]);out.write_bytes(raw)
out.with_suffix('.prepared.json').write_bytes(canonical_json(http))
base.seal(prepared['settings_path']);deadline=time.monotonic()+2
while not base._OBSERVER.writer.closed and time.monotonic()<deadline:time.sleep(.01)
assert base._OBSERVER.writer.closed
assert not any(n=='torch' or n.startswith('torch.') for n in sys.modules)
'''


def recordings(tmp_path,version,mode):
    env=environment(engine={'name':'sglang','version':version},model={'id':MODEL_ID,'revision':MODEL_REVISION},
        runtime={'gpu_count':1,'gpu_model':'L4','tp_size':1,'pp_size':1,'dp_size':1})
    pol=policy(values={'REQ-03':{'general_allowed_kinds':['inference']}})
    assets,native=prepare_native_auth(version,uuid.uuid4().hex)
    directory=Path(native['data_directory']);directory.mkdir(parents=True,mode=0o700)
    for name,raw in assets.items():(Path('/guard-lifecycle')/name).write_bytes(raw)
    source=tmp_path/'source';p=source/'sglang/srt/utils/auth.py';p.parent.mkdir(parents=True)
    p.write_bytes(Path(__file__).with_name('test_native_c_auth_source.py.txt').read_bytes())
    cfg=tmp_path/'configuration.json';cfg.write_bytes(canonical_json({'native':native,'mode':mode,
        'env':env.model_dump(mode='json'),'policy':pol.model_dump(mode='json')}))
    out=tmp_path/'http.json'
    child=subprocess.run([sys.executable,'-X','utf8','-c',CHILD,str(cfg),str(source),str(out)],capture_output=True,timeout=15)
    assert child.returncode==0,(child.stdout+child.stderr).decode()
    original=next(directory.glob('pid-*.jsonl')).read_bytes();http_raw=out.read_bytes();prepared=json.loads(out.with_suffix('.prepared.json').read_bytes())
    for forbidden in [b'EXAMPLE-API-KEY',b'EXAMPLE-ADMIN-KEY',b'EXAMPLE-owned-control',b'EXAMPLE-owned-one-request']:
        assert forbidden not in original and forbidden not in http_raw
    return env,pol,original,native,http_raw,prepared


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('mode',['allow','deny'])
def test_real_native_middleware_decision_and_exact_ASGI_scope_send_are_correlated(version,mode,tmp_path):
    env,pol,native,prepared,raw,http=recordings(tmp_path,version,mode)
    result=join_native_auth_http(native,prepared,raw,http,env=env,policy=pol)
    assert result['same_request_decision_response_correlated']
    assert result['native_decision']['allowed']==(mode=='allow')
    assert result['observed_HTTP_status']==(200 if mode=='allow' else 401)
    assert result['denial_response_matches_native_decision']==(True if mode=='deny' else None)
    assert not result['actual_issuer_or_role_verified'] and not result['handler_effect_verified']
    assert not result['independent_receipt_verified'] and not result['whole_check_verified']


def test_same_ID_time_process_without_exact_native_scope_bridge_does_not_correlate(tmp_path):
    env,pol,native,prepared,raw,http=recordings(tmp_path,'0.5.23','unbound')
    review=read_auth_http(raw,http);assert review['selected_response_boundary_complete']
    result=join_native_auth_http(native,prepared,raw,http,env=env,policy=pol)
    assert result['matching_auth_decisions']==1 and not result['same_request_decision_response_correlated']


def test_repeated_selected_request_is_not_resolved_by_a_convenient_time_match(tmp_path):
    env,pol,native,prepared,raw,http=recordings(tmp_path,'0.5.23','repeated')
    result=join_native_auth_http(native,prepared,raw,http,env=env,policy=pol)
    assert result['matching_auth_decisions']==2 and not result['same_request_decision_response_correlated']


def test_changed_source_scope_and_false_independent_receipt_are_rejected(tmp_path):
    env,pol,native,prepared,raw,http=recordings(tmp_path,'0.5.23','allow')
    value=json.loads(raw);value['independent_receipt_verified']=True
    with pytest.raises(ValueError,match='ORIGINAL_INVALID'):read_auth_http(canonical_json(value),http)
    http['scope']['attempt_sha256']='d'*64
    with pytest.raises(ValueError,match='SCOPE_CHANGED'):join_native_auth_http(native,prepared,raw,http,env=env,policy=pol)


def test_equal_header_and_time_with_a_copied_ASGI_scope_is_not_the_same_invocation(tmp_path):
    env,pol,native,prepared,raw,http=recordings(tmp_path,'0.5.23','clone')
    result=join_native_auth_http(native,prepared,raw,http,env=env,policy=pol)
    assert result['matching_auth_decisions']==1
    assert not result['same_request_decision_response_correlated']


def test_generated_composition_bootstrap_and_private_original_publisher(tmp_path):
    env,pol,native,prepared,raw,http=recordings(tmp_path,'0.5.23','bootstrap')
    result=join_native_auth_http(native,prepared,raw,http,env=env,policy=pol)
    assert result['same_request_decision_response_correlated']
    assert read_auth_http(raw,http)['middleware_attachment_count']==1


def test_scope_cannot_be_mutated_after_preparation_and_sealed_as_original(tmp_path):
    import os,time
    from guard.adapters import vllm_lifecycle_sensor as unchanged
    from guard_sglang.native_c.auth_http import prepare_auth_http,AuthHTTPWitness
    env=environment(engine={'name':'sglang','version':'0.5.23'},model={'id':MODEL_ID,'revision':MODEL_REVISION},
        runtime={'gpu_count':1,'gpu_model':'L4','tp_size':1,'pp_size':1,'dp_size':1})
    pol=policy(values={'REQ-03':{'general_allowed_kinds':['inference']}})
    _,native=prepare_native_auth('0.5.23',uuid.uuid4().hex);context=unchanged._context();stamp=time.monotonic_ns()
    prepared=prepare_auth_http(env=env,policy=pol,native_prepared=native,plan_sha256='a'*64,target_sha256='b'*64,
        attempt_sha256='c'*64,context=context,request_header_sha256=sha256_hex(b'EXAMPLE-selected'),method='GET',path='/get_model_info',
        window_ns={'start_ns':stamp,'end_ns':stamp+10**10})
    witness=AuthHTTPWitness(prepared,context_provider=lambda:context)
    witness.prepared['scope']['target_sha256']='d'*64
    assert not witness.admit({'type':'http','method':'GET','path':'/get_model_info','headers':[(b'x-request-id',b'EXAMPLE-selected')]})
    with pytest.raises(ValueError,match='SCOPE_CHANGED'):witness.seal()
