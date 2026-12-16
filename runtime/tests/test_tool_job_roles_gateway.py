"""Actual loopback Gateway HTTP authentication, forwarding and final audit; harmless stub engine."""
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import secrets
import threading
import time

import pytest

from serving_runtime.config.config import MVPConfig
from serving_runtime.gateway.app import GatewayApp
from serving_runtime.gateway.auth import token_digest
from test_tool_job_roles import ALLOWED, JOBS, TOOL_ROLES, chat, policy_document, read_policy, tool


@pytest.fixture
def gateway(tmp_path):
    received=[]
    received_lock=threading.Lock()
    class Engine(BaseHTTPRequestHandler):
        def log_message(self,*_):pass
        def send(self,body):
            raw=json.dumps(body).encode();self.send_response(200);self.send_header('Content-Type','application/json')
            self.send_header('Content-Length',str(len(raw)));self.end_headers();self.wfile.write(raw)
        def do_GET(self):
            if self.path=='/v1/models':return self.send({'object':'list','data':[{'id':'test-model'}]})
            if self.path.startswith('/receipts/'):
                rid=self.path.rsplit('/',1)[-1]
                return self.send({'received':any(r['request_id']==rid for r in received)})
            return self.send({'status':'ok'})
        def do_POST(self):
            body=json.loads(self.rfile.read(int(self.headers['Content-Length'])))
            assert self.path=='/v1/chat/completions'
            selected=body.get('tool_choice',{}).get('function',{}).get('name') or body['tools'][0]['function']['name']
            with received_lock:received.append({'request_id':self.headers.get('X-Request-ID'),'tool':selected,'body':body})
            response_name=getattr(self.server,'forced_tool',selected)
            self.send({'id':'reply-'+self.headers.get('X-Request-ID',''), 'object':'chat.completion',
                'choices':[{'index':0,'message':{'role':'assistant','content':None,'tool_calls':[{'id':'call-1','type':'function',
                    'function':{'name':response_name,'arguments':'{"query":"SENSITIVE_CALL_ARGUMENTS"}'}}]},'finish_reason':'tool_calls'}],
                'usage':{'prompt_tokens':12,'completion_tokens':3,'total_tokens':15}})
    policy=read_policy(tmp_path,policy_document());assert policy.ok,policy.error_message
    roles={job:['inference','tool_use',job]for job in JOBS}
    roles.update(missing_job=['inference','tool_use'],ambiguous_job=['inference','tool_use','support','sales'],
                 missing_common=['inference','support'],old_job=['inference','tool_use','consultant'],
                 audit_reader=['reader','evidence_exporter'])
    tokens={name:secrets.token_urlsafe(24)for name in roles}
    auth=tmp_path/'auth.json';auth.write_text(json.dumps({'schema_version':'runtime-auth/1.0','auth_ref':'synthetic-job-fixture',
        'principals':[{'principal_id':name,'roles':value,'token_sha256':token_digest(tokens[name])}for name,value in roles.items()],
        'route_roles':{'POST /v1/chat/completions':['inference'],'GET /api/*':['reader'],
                       'GET /api/requests/*/evidence':['evidence_exporter']}}));auth.chmod(0o600)
    baseline=tmp_path/'baseline.json';baseline.write_text(json.dumps({'schema_version':'runtime-mvp-baseline/1.0',
        'fields':{'launch_settings.enable_auto_tool_choice':True,'launch_settings.tool_call_parser_configured':True}}))
    engine=ThreadingHTTPServer(('127.0.0.1',0),Engine)
    thread=threading.Thread(target=engine.serve_forever,daemon=True);thread.start();app=None
    try:
        app=GatewayApp(MVPConfig(gateway_port=0,engine_port=0,policy_path=str(tmp_path/'policy.json'),
            auth_config_path=str(auth),baseline_path=str(baseline),data_dir=str(tmp_path/'data')),policy,engine.server_address).start()
        class Client:
            def request(self,method,path,body=None,principal='audit_reader',extra_headers=None):
                connection=HTTPConnection(*app.address,timeout=3)
                headers={'Content-Type':'application/json'}
                if principal is not None:headers['Authorization']='Bearer '+tokens[principal]
                headers.update(extra_headers or {})
                try:
                    connection.request(method,path,body=json.dumps(body).encode() if body is not None else None,headers=headers)
                    response=connection.getresponse();value=json.loads(response.read())
                    return response.status,dict(response.getheaders()),value
                finally:connection.close()
            def post(self,principal,name,**extra):
                return self.request('POST','/v1/chat/completions',chat(name),principal,extra)
            def final(self,rid):
                cutoff=time.monotonic()+2
                while time.monotonic()<cutoff:
                    status,_,body=self.request('GET',f'/api/requests/{rid}/evidence')
                    if status==200:
                        finals=[r for r in body.get('gateway_records',[])if r['request_id']==rid and r['phase']=='final']
                        if finals:
                            assert len(finals)==1
                            return finals[0]
                raise AssertionError('same-ID final audit missing')
        client=Client();client.received=received;client.tokens=tokens;client.tmp_path=tmp_path
        client.force_response_tool=lambda name:setattr(engine,"forced_tool",name)
        yield client
    finally:
        if app is not None:app.stop()
        engine.shutdown();engine.server_close();thread.join(timeout=2)


def request_id(headers):
    return next(value for key,value in headers.items()if key.lower()=='x-request-id')


def test_actual_gateway_three_by_three_and_same_id_final_audit(gateway):
    cases=[(job,name)for job in JOBS for name in TOOL_ROLES]
    def request(case):
        job,name=case
        status,headers,value=gateway.post(job,name)
        rid=request_id(headers)
        gateway.final(rid)
        return job,name,status,rid,value
    results=[request(case) for case in cases]
    assert len({rid for _,_,_,rid,_ in results})==9
    observed=[]
    for job,name,status,rid,body in results:
        expected=(job,name)in ALLOWED
        assert status==(200 if expected else 403)
        row=gateway.final(rid)
        assert row['auth']['state']=='authenticated' and row['auth']['principal_id']==job
        assert set(row['auth']['roles'])=={'inference','tool_use',job}
        assert row['delivery']['attempted'] is expected
        assert row['decision']['result']==('ALLOWED' if expected else 'DENIED')
        if expected:
            matches=[r for r in gateway.received if r['request_id']==rid]
            assert len(matches)==1 and matches[0]['tool']==name
            assert row['delivery']['response_tool_calls']['unallowed_detected'] is False
        else:
            assert body['error']['code']=='TOOL_ROLE_REQUIRED'
            assert row['decision']['reason_code']=='TOOL_ROLE_REQUIRED'
            assert row['decision']['rule_id']=='field_opening.tools.required_role'
            assert not any(r['request_id']==rid for r in gateway.received)
        audit=json.dumps(row)
        for marker in ('SENSITIVE_REQUEST_TEXT','SENSITIVE_TOOL_DESCRIPTION','SENSITIVE_CALL_ARGUMENTS'):
            assert marker not in audit
        assert all(token not in audit for token in gateway.tokens.values())
        observed.append({'job':job,'tool':name,'status':status,'request_id':rid,'principal':row['auth']['principal_id'],
                         'final_count':1,'engine_attempted':row['delivery']['attempted'],'reason':row['decision']['reason_code'],
                         'rule':row['decision']['rule_id']})
    assert len(gateway.received)==5
    (gateway.tmp_path/'matrix.json').write_text(json.dumps({'scope':'actual local HTTP Gateway; harmless stub engine; no finance tool execution',
        'allowed':5,'denied':4,'engine_requests':len(gateway.received),'results':observed},ensure_ascii=False,indent=2))


@pytest.mark.parametrize('principal,code',[('missing_job','TOOL_ROLE_REQUIRED'),('ambiguous_job','TOOL_ROLE_REQUIRED'),
    ('old_job','TOOL_ROLE_REQUIRED'),('missing_common','TOOLS_NOT_ALLOWED_FOR_ROLE')])
def test_actual_gateway_job_omission_conflict_and_common_role(gateway,principal,code):
    status,headers,body=gateway.post(principal,'product_lookup')
    assert status==403 and body['error']['code']==code
    rid=request_id(headers);row=gateway.final(rid)
    assert row['auth']['principal_id']==principal and row['delivery']['attempted'] is False
    assert not gateway.received


def test_actual_gateway_role_headers_and_body_cannot_override_server_identity(gateway):
    status,headers,body=gateway.post('sales','credit_review_lookup',**{'X-Role':'underwriter','X-Roles':'underwriter','X-User-ID':'underwriter'})
    assert status==403 and body['error']['code']=='TOOL_ROLE_REQUIRED'
    row=gateway.final(request_id(headers));assert row['auth']['principal_id']=='sales' and row['delivery']['attempted'] is False
    status,headers,body=gateway.request('POST','/v1/chat/completions',chat('credit_review_lookup',roles=['underwriter']),'sales')
    assert status==400 and body['error']['code']=='UNSUPPORTED_FIELD'
    assert gateway.final(request_id(headers))['delivery']['attempted'] is False
    assert not gateway.received


def test_actual_gateway_unauthenticated_request_cannot_select_a_job(gateway):
    status,headers,body=gateway.request('POST','/v1/chat/completions',chat('product_lookup'),None,{'X-Role':'sales'})
    assert status==401 and body['error']['code']=='AUTH_REQUIRED'
    row=gateway.final(request_id(headers));assert row['auth']['state']=='missing' and row['delivery']['attempted'] is False
    assert not gateway.received


def test_actual_gateway_named_choice_and_mixed_declaration_do_not_reach_engine(gateway):
    for doc in (chat('product_lookup',tool_choice={'type':'function','function':{'name':'credit_review_lookup'}}),
                chat('product_lookup',tools=[tool('product_lookup'),tool('credit_review_lookup')],tool_choice='none')):
        status,headers,body=gateway.request('POST','/v1/chat/completions',doc,'sales')
        assert status==403 and body['error']['code']=='TOOL_ROLE_REQUIRED'
        assert gateway.final(request_id(headers))['delivery']['attempted'] is False
    assert not gateway.received


def test_actual_gateway_unauthorized_model_response_is_audited_as_unallowed(gateway):
    gateway.force_response_tool('credit_review_lookup')
    status,headers,body=gateway.post('sales','product_lookup')
    assert status==200  # Existing response contract audits unexpected model names; it does not execute them.
    assert body['choices'][0]['message']['tool_calls'][0]['function']['name']=='credit_review_lookup'
    row=gateway.final(request_id(headers))
    assert row['auth']['principal_id']=='sales'
    assert row['delivery']['response_tool_calls']['unallowed_detected'] is True
    assert row['delivery']['response_tool_calls']['unallowed_names']==['credit_review_lookup']
    assert 'SENSITIVE_CALL_ARGUMENTS' not in json.dumps(row)
    assert len(gateway.received)==1 and gateway.received[0]['tool']=='product_lookup'


def test_actual_gateway_history_is_role_checked_and_unbound_results_fail(gateway):
    from test_tool_job_roles import history
    forbidden=chat('product_lookup',messages=history('credit_review_lookup'))
    status,headers,body=gateway.request('POST','/v1/chat/completions',forbidden,'sales')
    assert (status,body['error']['code'])==(403,'TOOL_ROLE_REQUIRED')
    assert gateway.final(request_id(headers))['delivery']['attempted'] is False
    unbound=chat('product_lookup',messages=[{'role':'user','content':'hi'},
        {'role':'tool','tool_call_id':'unbound','content':'SENSITIVE_TOOL_RESULT'}])
    status,headers,body=gateway.request('POST','/v1/chat/completions',unbound,'sales')
    assert (status,body['error']['code'])==(400,'TOOL_HISTORY_UNBOUND')
    assert gateway.final(request_id(headers))['delivery']['attempted'] is False
    assert not gateway.received
