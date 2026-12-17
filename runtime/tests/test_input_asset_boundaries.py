"""New consumer-path tests: real Gateway HTTP and actual approved asset files."""
import base64,copy,http.client,json,threading,time
from datetime import datetime,timezone
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from pathlib import Path
import pytest
from serving_runtime.target import assets
from serving_runtime.target.launch_settings import observe,REVIEWED_IMAGES,comparison_rows
from serving_runtime.policy.revalidation import RevalidationRequests
from serving_runtime.gateway.auth import token_digest
from serving_runtime.gateway.app import GatewayApp
from serving_runtime.config.config import MVPConfig
from serving_runtime.policy.policy import load_policy

HERE=Path(__file__).parent
IMAGES=json.loads((HERE/'fixtures/valid-images.json').read_text())

def policy(path):
    path.write_text(json.dumps({'schema_version':'runtime-mvp/1.3','cache_isolation':'off','policy_id':'C-new','policy_version':'1','target_id':'test','allowed_models':['test-model'],'output_default_tokens':8,'output_max_tokens':32,'max_body_bytes':65536,'field_opening':{'multimodal':{'enabled':True},'tools':{'enabled':True,'allowed_tool_names':['read_catalog']}}}))

def test_gateway_image_containers_and_url_boundary(tmp_path):
    accepted=[]
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*args):pass
        def do_POST(self):
            body=json.loads(self.rfile.read(int(self.headers['Content-Length'])));accepted.append(body)
            raw=json.dumps({'id':'chatcmpl-'+self.headers.get('X-Request-ID',''),'object':'chat.completion','choices':[{'index':0,'message':{'role':'assistant','content':'fixture-ok'},'finish_reason':'stop'}],'usage':{'prompt_tokens':1,'completion_tokens':1,'total_tokens':2}}).encode()
            self.send_response(200);self.send_header('Content-Type','application/json');self.send_header('Content-Length',str(len(raw)));self.end_headers();self.wfile.write(raw)
    server=ThreadingHTTPServer(('127.0.0.1',0),Handler);threading.Thread(target=server.serve_forever,daemon=True).start()
    pp=tmp_path/'policy.json';policy(pp)
    ap=tmp_path/'auth.json'
    tokens=('C-local-inference-tool-fixture','C-local-inference-only-fixture')
    ap.write_text(json.dumps({'schema_version':'runtime-auth/1.0','auth_ref':'C-local','principals':[{'principal_id':'tool-user' if i==0 else 'plain-user','roles':['inference','tool_use'] if i==0 else ['inference'],'token_sha256':token_digest(t)} for i,t in enumerate(tokens)],'route_roles':{'POST /v1/chat/completions':['inference']}}));ap.chmod(0o600)
    gateway=GatewayApp(MVPConfig(data_dir=str(tmp_path/'gateway'),gateway_port=0,engine_port=0,policy_path=str(pp),auth_config_path=str(ap)),load_policy(pp),server.server_address).start()
    def send(url,model='test-model',extra=None,token=None):
        conn=http.client.HTTPConnection(*gateway.address,timeout=4)
        try:
            body={'model':model,'messages':[{'role':'user','content':[{'type':'image_url','image_url':{'url':url}}]}],'max_tokens':8}
            body.update(extra or {})
            conn.request('POST','/v1/chat/completions',json.dumps(body),{'Content-Type':'application/json','Authorization':'Bearer '+(token or tokens[0])});r=conn.getresponse();return r.status,json.loads(r.read())
        finally:conn.close()
    try:
        for mime,b64 in IMAGES.items():
            normal=send('data:image/'+mime+';base64,'+b64);assert normal[0]==200,normal
        assert len(accepted)==3
        for mime,b64 in IMAGES.items():
            raw=base64.b64decode(b64)
            damaged=raw[:33] if mime=='png' else (raw[:4]+(len(raw)+16).to_bytes(4,'little')+raw[8:] if mime=='webp' else raw[:-2])
            status,body=send('data:image/'+mime+';base64,'+base64.b64encode(damaged).decode())
            assert status==400,(mime,status,body)
            assert body['error']['code']=='IMAGE_CONTAINER_INVALID'
        for url in ('https://example.invalid/x.png','file:///etc/passwd','shm://foreign-buffer','ipc:///foreign'):
            assert send(url)[0]==400
        assert send('data:image/png;base64,'+IMAGES['png'],model='unapproved-model')[0]==403
        tool=lambda name:{'tool_choice':'none','tools':[{'type':'function','function':{'name':name,'parameters':{'type':'object','properties':{}}}}]}
        image='data:image/png;base64,'+IMAGES['png']
        assert send(image,extra=tool('read_catalog'))[0]==200
        assert send(image,extra=tool('arbitrary_executor'))[0]==403
        assert send(image,extra=tool('read_catalog'),token=tokens[1])[0]==403
        assert len(accepted)==4
    finally:gateway.stop();server.shutdown();server.server_close()

def asset_world(tmp_path):
    model=tmp_path/'models';model.mkdir();(model/'weights').write_bytes(b'approved-weight');(model/'config').write_bytes(b'approved-config')
    manifest=tmp_path/'manifest.json';manifest.write_text(json.dumps(assets.snapshot(model)));return model,assets.load_manifest(manifest)

def node_read(tmp_path,manifest,report):
    path=tmp_path/'report.json';path.write_text(json.dumps({'schema':assets.REPORT_SCHEMA,'node':'fixture-node','transport':'local-test','trust':'untrusted_observation','received_at':datetime.now(timezone.utc).isoformat(),'report':report}));path.chmod(0o600)
    return assets.read_node_report(path,manifest,max_age_s=30)

@pytest.mark.parametrize('tamper',['omitted','duplicate','foreign-path','wrong-digest','wrong-size','wrong-state'])
def test_node_report_must_cover_manifest_items(tmp_path,tamper):
    model,manifest=asset_world(tmp_path);report=assets.check(manifest)
    if tamper=='omitted':report.update(items=[],total=0,counts={k:0 for k in report['counts']})
    elif tamper=='duplicate':report['items'][1]=copy.deepcopy(report['items'][0])
    elif tamper=='foreign-path':report['items'][0]['path']='unapproved'
    elif tamper=='wrong-digest':report['items'][0]['actual_sha256']='f'*64
    elif tamper=='wrong-size':report['items'][0]['actual_size']+=1
    else:report['items'][0]['state']='changed'
    with pytest.raises(ValueError,match='ASSET_REPORT_INCONSISTENT'):node_read(tmp_path,manifest,report)

def test_asset_tamper_reaches_existing_gateway_revalidation(tmp_path):
    model,manifest=asset_world(tmp_path);manifest_path=tmp_path/'approved.json';manifest_path.write_text(json.dumps({k:v for k,v in manifest.items() if k!='manifest_sha256'}))
    pp=tmp_path/'policy.json';policy(pp)
    g=GatewayApp(MVPConfig(data_dir=str(tmp_path/'gateway'),policy_path=str(pp),asset_manifest_path=str(manifest_path)),load_policy(pp),('127.0.0.1',1))
    (model/'weights').write_bytes(b'altered')
    result,origin=g._collect_asset_integrity();assert result['counts']['changed']==1 and not result['intact']
    g._evaluate_asset_revalidation(result,origin)
    assert g._revalidation.summary()['open_count']>=1

@pytest.mark.parametrize('command', [['python3','-m','custom_launcher'], ['/opt/unknown/configure']])
def test_custom_launcher_cannot_clear_existing_setting_drift(tmp_path,command):
    requests=RevalidationRequests(tmp_path/'revalidation')
    context=dict(observation_session_id='s',target_id='target',policy={})
    def rows(command,args):
        view=observe({'command':command,'args':args},'vllm',image_digest=REVIEWED_IMAGES['vllm'])
        collected={'state':'ok','last_value':{'launch_settings':view},'data_origin':'kubernetes_api'}
        return {'rows':comparison_rows({'trust_remote_code':False},collected,'vllm')}
    requests.observe_baseline(rows(['vllm','serve'],['--trust-remote-code']),**context)
    assert requests.summary()['current_condition_count']==1
    opaque=rows(command,[])
    assert opaque['rows'][0]['state']=='unknown'
    requests.observe_baseline(opaque,**context)
    assert requests.summary()['current_condition_count']==1


@pytest.mark.parametrize('engine,command,args',[('vllm',['vllm'],['serve']),('sglang',['python3'],['-m','sglang.launch_server'])])
def test_real_split_command_args_keeps_reviewed_defaults(engine,command,args):
    result=observe({'command':command,'args':args},engine,image_digest=REVIEWED_IMAGES[engine])
    assert result['settings']['trust_remote_code']=={'state':'observed','value':False}
    assert result['settings']['enable_lora']=={'state':'observed','value':False}


def test_asset_history_reapproval_restart_and_storage_failure(tmp_path):
    model, _ = asset_world(tmp_path)
    manifest = tmp_path / "approved.json"
    manifest.write_text(json.dumps(assets.snapshot(model)))
    pp = tmp_path / "policy.json"
    policy(pp)
    config = MVPConfig(data_dir=str(tmp_path / "gateway"), policy_path=str(pp), asset_manifest_path=str(manifest))

    def collect():
        app = GatewayApp(config, load_policy(pp), ("127.0.0.1", 1))
        result = app._collect_asset_integrity()[0]
        assert "approval_history" not in result
        return dict(result, approval_history=app.asset_history_status()["entries"])

    first, = collect()["approval_history"]
    assert collect()["approval_history"] == [first]
    (model / "weights").write_bytes(b"changed")
    second, previous = collect()["approval_history"]
    assert first == previous and second["manifest"] == first["manifest"] and not second["intact"]
    item = next(f for f in second["files"] if f["name"] == "weights")
    assert item["approved"] != item["observed"]
    manifest.write_text(json.dumps(assets.snapshot(model)))
    latest, *past = collect()["approval_history"]
    assert latest["manifest"] != first["manifest"] and latest["intact"] and past == [second, first]
    assert str(model) not in json.dumps(latest)
    history = tmp_path / "gateway/asset-history.json"
    history.unlink()
    history.symlink_to(manifest)
    (model / "weights").unlink()
    result = collect()
    assert result["approval_history"] is None and not result["intact"]
    assert "schema_version" in json.loads(manifest.read_text())
