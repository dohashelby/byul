"""Pre-installed real lightweight SGLang auth callbacks, no engine/network.

The ASGI app and client receipt are owned EXAMPLE fixtures, not a Runtime
Gateway/issuer or independent clock. Capture-before-ID and source-scope-object
binding are tested; no fixture promotes those live authority claims.
"""
from pathlib import Path
import json,subprocess,sys,uuid
import pytest
from guard.models import canonical_json,sha256_hex
from tests.builders import environment,policy
from guard_sglang.native_c.trial_scope import MODEL_ID,MODEL_REVISION
from guard_sglang.native_c.native_auth import prepare_native_auth
from guard_sglang.native_c.auth_http_observed import read_observed_auth_http,join_observed_native_auth_http,read_client_id_receipt

CHILD=r'''
import asyncio,hashlib,importlib,json,runpy,sys,time,types
from pathlib import Path
from guard.models import Environment,Policy,canonical_json
from guard_sglang.native_c.auth_http_observed import prepare_observed_auth_http,observed_auth_http_assets
cfg=json.loads(Path(sys.argv[1]).read_bytes());native=cfg['native'];sys.path.insert(0,sys.argv[2]);root=Path('/guard-lifecycle')
raw=(root/'auth-decision-base.py').read_bytes();base=types.ModuleType('_owned_context_only');base.__file__=str(root/'auth-decision-base.py')
exec(compile(raw,base.__file__,'exec',dont_inherit=True,optimize=0),vars(base));stamp=time.monotonic_ns()
http=prepare_observed_auth_http(env=Environment.model_validate(cfg['env']),policy=Policy.model_validate(cfg['policy']),native_prepared=native,
    plan_sha256='a'*64,target_sha256='b'*64,attempt_sha256='c'*64,context=base._context(),method='GET',path='/get_model_info',
    window_ns={'start_ns':stamp,'end_ns':stamp+10**10})
assert 'request_header_sha256' not in http['scope']
# Scope/assets are fixed BEFORE the fixture chooses its actual header value.
for name,body in observed_auth_http_assets(http,native).items():(root/name).write_bytes(body)
namespace=runpy.run_path('/guard-lifecycle/observed-auth-http-bootstrap.py');base=namespace['base'];witness=namespace['witness']
auth=importlib.import_module('sglang.srt.utils.auth')
from fastapi import FastAPI
app=FastAPI();entered=[]
level=auth.AuthLevel.ADMIN_OPTIONAL if cfg['mode']=='deny' else auth.AuthLevel.NORMAL
@app.get('/get_model_info')
@auth.auth_level(level)
async def owned_endpoint():entered.append(True);return {'EXAMPLE-control':True}
auth.add_api_key_middleware(app,api_key='EXAMPLE-ONLY-API-KEY',admin_api_key='EXAMPLE-ONLY-ADMIN-KEY')
if cfg['mode']=='clone':
    from starlette.middleware import Middleware
    class Copy:
        def __init__(self,app):self.app=app
        async def __call__(self,scope,receive,send):return await self.app(dict(scope),receive,send)
    app.user_middleware.insert(1,Middleware(Copy))
# The test controller chooses the value only after installation, never by a
# permit update. The eventual receipt is explicitly DECLARED test data.
request_id='7'*32;messages=[]
async def invoke(header):
    headers=[(b'authorization',b'Bearer EXAMPLE-ONLY-API-KEY')]
    if cfg['mode']!='missing':headers.append((b'x-request-id',header.encode()))
    scope={'type':'http','http_version':'1.1','method':'GET','scheme':'http','path':'/get_model_info','raw_path':b'/get_model_info',
        'query_string':b'','root_path':'','headers':headers,'server':('EXAMPLE.invalid',80),'client':('127.0.0.1',1)}
    async def receive():return {'type':'http.request','body':b'','more_body':False}
    async def send(message):messages.append(message)
    await app(scope,receive,send)
async def run():
    await invoke(request_id)
    if cfg['mode']=='extra':await invoke('8'*32)
asyncio.run(run())
assert messages[0]['status']==(401 if cfg['mode']=='deny' else 200)
assert bool(entered)==(cfg['mode']!='deny')
ref=namespace['seal_http']();raw=(Path(native['data_directory'])/ref['name']).read_bytes()
out=Path(sys.argv[3]);out.write_bytes(raw);out.with_suffix('.prepared.json').write_bytes(canonical_json(http))
body=b''.join(m['body'] for m in messages if m['type']=='http.response.body')
receipt={'gateway_request_ids':[request_id],'observed_at':'2026-12-05T00:00:00+00:00','response_body_bytes':len(body),
    'response_body_sha256':hashlib.sha256(body).hexdigest(),'status':messages[0]['status']}
out.with_suffix('.client.json').write_bytes(canonical_json(receipt))
base.seal(native['settings_path']);deadline=time.monotonic()+2
while not base._OBSERVER.writer.closed and time.monotonic()<deadline:time.sleep(.01)
assert base._OBSERVER.writer.closed
assert not any(n=='torch' or n.startswith('torch.') for n in sys.modules)
'''


def recordings(tmp_path,version,mode):
    env=environment(engine={'name':'sglang','version':version},model={'id':MODEL_ID,'revision':MODEL_REVISION},
        runtime={'gpu_count':1,'gpu_model':'L4','tp_size':1,'pp_size':1,'dp_size':1})
    pol=policy(values={'REQ-03':{'general_allowed_kinds':['inference']}})
    assets,native=prepare_native_auth(version,uuid.uuid4().hex);directory=Path(native['data_directory']);directory.mkdir(parents=True,mode=0o700)
    for name,body in assets.items():(Path('/guard-lifecycle')/name).write_bytes(body)
    source=tmp_path/'source';p=source/'sglang/srt/utils/auth.py';p.parent.mkdir(parents=True)
    p.write_bytes(Path(__file__).with_name('test_native_c_auth_source.py.txt').read_bytes())
    config=tmp_path/'configuration.json';config.write_bytes(canonical_json({'env':env.model_dump(mode='json'),'policy':pol.model_dump(mode='json'),'native':native,'mode':mode}))
    out=tmp_path/'http.json';child=subprocess.run([sys.executable,'-X','utf8','-c',CHILD,str(config),str(source),str(out)],capture_output=True,timeout=15)
    assert child.returncode==0,(child.stdout+child.stderr).decode()
    raw=out.read_bytes();original=next(directory.glob('pid-*.jsonl')).read_bytes()
    assert b'EXAMPLE-ONLY-API-KEY' not in raw and b'EXAMPLE-ONLY-ADMIN-KEY' not in raw and b'7'*32 not in raw
    return env,pol,original,native,raw,json.loads(out.with_suffix('.prepared.json').read_bytes()),out.with_suffix('.client.json').read_bytes()


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('mode',['allow','deny'])
def test_capture_is_installed_before_header_choice_and_later_exact_receipt_joins(version,mode,tmp_path):
    env,pol,native,prepared,raw,http,client=recordings(tmp_path,version,mode)
    result=join_observed_native_auth_http(native,prepared,raw,http,client,env=env,policy=pol)
    assert result['same_request_decision_response_correlated']
    assert result['native_decision']['allowed']==(mode=='allow')
    assert result['denial_response_matches_native_decision']==(True if mode=='deny' else None)
    assert not result['Gateway_ID_issuer_verified'] and not result['independent_receipt_verified']
    assert not result['actual_issuer_or_role_verified'] and not result['whole_check_verified']
    assert 'request_header_sha256' not in http['scope']


@pytest.mark.parametrize('mode',['clone','extra','missing'])
def test_copied_scope_extra_candidate_or_missing_header_does_not_prove_correlated_collection(mode,tmp_path):
    env,pol,native,prepared,raw,http,client=recordings(tmp_path,'0.5.23',mode)
    result=join_observed_native_auth_http(native,prepared,raw,http,client,env=env,policy=pol)
    assert not result['same_request_decision_response_correlated']
    if mode=='extra':assert read_observed_auth_http(raw,http)['matching_request_candidates']==2
    if mode=='missing':assert read_observed_auth_http(raw,http)['missing_header_candidates']==1


def test_different_receipt_or_forged_source_flags_and_attempt_are_rejected(tmp_path):
    env,pol,native,prepared,raw,http,client=recordings(tmp_path,'0.5.23','allow')
    changed=json.loads(client);changed['gateway_request_ids']=['9'*32]
    assert not join_observed_native_auth_http(native,prepared,raw,http,canonical_json(changed),env=env,policy=pol)['same_request_decision_response_correlated']
    changed=json.loads(raw);changed['independent_receipt_verified']=True
    with pytest.raises(ValueError,match='ORIGINAL_INVALID'):read_observed_auth_http(canonical_json(changed),http)
    http['scope']['attempt_sha256']='d'*64
    with pytest.raises(ValueError,match='SCOPE_CHANGED'):join_observed_native_auth_http(native,prepared,raw,http,client,env=env,policy=pol)


def test_client_receipt_does_not_accept_headers_body_or_an_unbounded_ID():
    good={'gateway_request_ids':['a'*32],'observed_at':'2026-12-05T00:00:00+00:00','response_body_bytes':0,'response_body_sha256':'b'*64,'status':200}
    assert not read_client_id_receipt(canonical_json(good))['issuer_verified']
    for key in ('headers','body','Authorization'):
        with pytest.raises(ValueError,match='CLIENT_RECEIPT_INVALID'):read_client_id_receipt(canonical_json({**good,key:'EXAMPLE'}))
