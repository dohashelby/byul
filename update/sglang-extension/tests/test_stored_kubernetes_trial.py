import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from threading import Thread
from types import SimpleNamespace
from urllib.parse import urlsplit

import pytest

from guard.models import sha256_hex
from guard_sglang import stored_kubernetes_trial as subject
from guard_sglang.stored_http_wire import exchange


@pytest.mark.parametrize('version',['0.5.23','0.5.22'])
def test_owned_store_sends_a_single_bound_create_then_read_over_http(monkeypatch,version):
    owner='1'*64
    identity='2'*64
    token='Bearer private-fixture-value'
    receipt={'target_sha256':'a'*64,'owner_principal_sha256':owner,'identity_policy_sha256':identity,
             'authorization_sha256':sha256_hex(token.encode())}
    requests=[]

    class Engine(BaseHTTPRequestHandler):
        def log_message(self,*args):
            pass

        def dispatch(self):
            data=self.rfile.read(int(self.headers.get('Content-Length',0)))
            requests.append((self.command,self.path,self.headers.get('Authorization'),data))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"fixture":true}')

        do_GET=do_POST=dispatch

    with HTTPServer(('127.0.0.1',0),Engine) as server:
        thread=Thread(target=server.serve_forever,daemon=True)
        thread.start()
        snapshots=[]
        args=['--enable-response-store']

        def verify(**kwargs):
            snapshots.append(tuple(args))
            return {'engine':{'spec':{'containers':[{'name':'engine','args':args}]}}}

        def call(command,*,payload,cap,budget):
            assert token not in ' '.join(command) and command[0:4]==['--namespace=lab','exec','-i','probe']
            return exchange(json.loads(payload),budget)

        route=SimpleNamespace(target_sha256='a'*64,api_model='test-model',binding={
                'engine':{'container':'engine'},'probe':{'namespace':'lab','pod':'probe','container':'probe'}},
            endpoint=urlsplit(f'http://127.0.0.1:{server.server_port}'),deadline=100,clock=lambda:10,
            _verify=verify,_call=call)
        monkeypatch.setattr(subject,'KubernetesHTTP',lambda *args,**kwargs:route)
        env=SimpleNamespace(engine=SimpleNamespace(version=version))
        try:
            with pytest.raises(ValueError,match='APPROVAL_CHANGED'):
                subject.StoredKubernetesTransport({'lab':False},env,authorization=token,approval={},
                    owner_principal_sha256=owner,identity_policy_sha256=identity)
            sender=subject.StoredKubernetesTransport({'lab':False},env,authorization=token,approval=receipt,
                owner_principal_sha256=owner,identity_policy_sha256=identity)
            create={'method':'POST','path':'/v1/responses','owner_principal_sha256':owner,'body':{
                    'request_id':'owned_1','store':True,'stream':False,'model':'test-model'}}
            read={'method':'GET','path':'/v1/responses/owned_1','owner_principal_sha256':owner}
            with pytest.raises(ValueError,match='PATH_CHANGED'):
                sender(read)
            assert sender(create)==(b'{"fixture":true}',200)
            with pytest.raises(ValueError,match='TRIAL_CHANGED'):
                sender(create)
            with pytest.raises(ValueError,match='PATH_CHANGED'):
                sender({**read,'path':'/v1/responses/other'})
            assert sender(read)==(b'{"fixture":true}',200)
            assert [row[:3] for row in requests]==[('POST','/v1/responses',token),('GET','/v1/responses/owned_1',token)]
            assert len(snapshots)==4
            disabled=subject.StoredKubernetesTransport({'lab':False},env,authorization=token,approval=receipt,
                owner_principal_sha256=owner,identity_policy_sha256=identity)
            args.clear()
            with pytest.raises(ValueError,match='CURRENT_STORE'):
                disabled(create)
            assert len(requests)==2
        finally:
            server.shutdown()
            thread.join(timeout=5)
