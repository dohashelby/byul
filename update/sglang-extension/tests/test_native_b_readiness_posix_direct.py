"""Standalone real Linux context + local normal HTTP; no engine/core imports."""
import ast
import hashlib
import json
from pathlib import Path
import re
import sys
import threading
import time
import types
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import Request,build_opener,HTTPRedirectHandler


def run(output):
    update=Path(__file__).resolve().parents[2];native=update/'sglang-extension/src/guard_sglang/native_b'
    core=(update/'src/guard/adapters/vllm_lifecycle_sensor.py').read_bytes()
    assert hashlib.sha256(core).hexdigest()=='e537d1d1b19813f171aa30b9344c1dbb49139eed3dea60bfa6dc71744d0d4f39'
    helper=(native/'assets/sglang_request_identity_sensor.py.txt').read_bytes()
    assert hashlib.sha256(helper).hexdigest()=='294bfef6e1a15c7b8d3fb3ebc786eaf919de738256229ef3020854ddd6ff231e'
    class Resources:
        @staticmethod
        def lifecycle_base():return core
        @staticmethod
        def _resource(name):
            assert name=='sglang_request_identity_sensor.py.txt';return helper
    sha=lambda raw:hashlib.sha256(raw).hexdigest()
    def canonical(value):return json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()
    def strict(raw,*,limit):
        assert len(raw)<=limit;return json.loads(raw)
    namespace={**globals(),'supply':Resources,'canonical_json':canonical,'sha256_hex':sha,'strict_json':strict,
        'source_profile':lambda version:version=='0.5.23' or (_ for _ in ()).throw(ValueError()),
        'PHASES':('before','during','after'),'MODEL':'Qwen/Qwen2.5-VL-3B-Instruct'}
    for file,names in [(native/'collection.py',{'_integer','_context'}),
            (native/'readiness.py',{'_hash','request_fingerprint','current_probe_context_reader','_NoRedirect','_send','observe_normal_gateway_request'})]:
        tree=ast.parse(file.read_bytes())
        if file.name=='collection.py':
            constant=next(n for n in tree.body if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='CONTEXT_FIELDS' for t in n.targets))
            exec(compile(ast.Module(body=[constant],type_ignores=[]),str(file),'exec'),namespace)
        selected=[node for node in tree.body if isinstance(node,(ast.FunctionDef,ast.ClassDef)) and node.name in names]
        assert {n.name for n in selected}==names
        exec(compile(ast.Module(body=selected,type_ignores=[]),str(file),'exec'),namespace)
    ctx=namespace['current_probe_context_reader']();before=ctx();seen=[]
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*args):pass
        def do_POST(self):
            body=json.loads(self.rfile.read(int(self.headers['Content-Length'])))
            assert self.path=='/v1/chat/completions' and body['max_tokens']==1
            seen.append(True)
            raw=canonical({'model':namespace['MODEL'],'choices':[{'message':{'content':'EXAMPLE-output-not-retained'}}]})
            self.send_response(200);self.send_header('Content-Length',str(len(raw)));self.end_headers();self.wfile.write(raw)
    with ThreadingHTTPServer(('127.0.0.1',0),Handler) as server:
        thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        try:
            result=namespace['observe_normal_gateway_request'](version='0.5.23',phase='after',attempt_sha256='d'*64,
                target_sha256='b'*64,binding_sha256='c'*64,gateway_url=f'http://127.0.0.1:{server.server_port}',
                request_id='EXAMPLE-standalone',key=b'k'*32,context_reader=ctx)
        finally:server.shutdown();thread.join()
    assert seen==[True] and result['current_probe_context_stable'] and result['probe_context']==before
    assert result['normal_chat_shape_observed'] and result['response_complete'] and result['http_status']==200
    assert 'EXAMPLE-output-not-retained' not in repr(result) and not result['actual_service_admission_verified']
    report={'schema':'byul-native-b-linux-local-readiness-direct/1','runtime':sys.version.split()[0],
        'production_source_sha256':sha((native/'readiness.py').read_bytes()),'context_source_sha256':sha(core),
        'request_helper_sha256':sha(helper),'actual_context_stable':True,'local_normal_http_status':result['http_status'],
        'response_metadata_only':True,'new_engine_or_GPU_execution':False,'actual_SGLang_Gateway_or_admission_verified':False,
        'source_scope':'Exact production functions extracted without engine/core dependency imports; local own HTTP fixture and original generic Linux helper only'}
    Path(output).write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))


if __name__=='__main__':run(sys.argv[1])
