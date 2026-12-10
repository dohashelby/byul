"""Owned loopback stdlib HTTP test double; no Runtime Gateway or engine."""
from pathlib import Path
from urllib.parse import urlsplit
import contextlib,hashlib,http.server,json,subprocess,sys,threading,time,types
import pytest
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_c.role_probe import original_probe_bytes,read_probe_receipt,build_program,PROBE_SHA256
from guard_sglang.native_c.role_probe_monitor import run_original_batch
from guard.adapters import vllm_lifecycle_sensor as base


def scope(version='0.5.23'):
    return {'schema':'guard-sglang-role-probe-scope/1','engine_version':version,'environment_sha256':'a'*64,
        'policy_sha256':'b'*64,'plan_sha256':'c'*64,'target_sha256':'d'*64,'attempt_sha256':'e'*64}


@contextlib.contextmanager
def owned_server(mode='normal', *, protocol='HTTP/1.1'):
    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version=protocol
        def log_message(self,*args):pass
        def do_GET(self):
            self.send_response(200)
            if mode!='absent':self.send_header('X-Request-ID','1'*32)
            if mode=='duplicate':self.send_header('X-Request-ID','2'*32)
            body=b'EXAMPLE-own-local-response-not-observer-metadata'
            self.send_header('Content-Length',str(len(body)));self.end_headers();self.wfile.write(body)
    server=http.server.HTTPServer(('127.0.0.1',0),Handler)
    thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
    try:yield 'http://127.0.0.1:'+str(server.server_port)+'/owned-normal'
    finally:server.shutdown();server.server_close();thread.join(2)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_real_original_probe_response_line_ID_context_and_status_are_captured_without_body(version):
    with owned_server() as url:
        requests=[{'id':'owned-general-control','method':'GET','url':url,'headers':{'X-Own-EXAMPLE':'metadata-only'}}]
        rows=run_original_batch(original_probe_bytes(),source_sha256=PROBE_SHA256,base=base,scope=scope(version),spec={'requests':requests,'timeout':2})
    assert rows[0]['outcome']==200 and rows[0]['body_bytes']>0
    review=read_probe_receipt(rows[0]['sglang_auth_receipt'],scope(version));r=review['receipt']
    assert review['source_receipt_closed'] and r['header']['request_header_sha256']==sha256_hex(b'1'*32)
    assert r['header']['channel_kind']=='TCP' and r['header']['peer_endpoint_sha256']
    assert b'EXAMPLE-own-local-response' not in canonical_json(r)
    assert b'headers' not in canonical_json(r) and not review['producer_authenticated']
    assert sys.monitoring.get_tool(4) is None


@pytest.mark.parametrize('mode',['duplicate','absent'])
def test_missing_or_multiple_returned_request_IDs_are_not_guessed(mode):
    with owned_server(mode) as url:
        rows=run_original_batch(original_probe_bytes(),source_sha256=PROBE_SHA256,base=base,scope=scope(),spec={'requests':[{'id':'owned','method':'GET','url':url}],'timeout':2})
    assert rows[0]['outcome']==200
    assert not read_probe_receipt(rows[0]['sglang_auth_receipt'],scope())['source_receipt_closed']


def test_generated_standalone_program_preserves_original_probe_and_receipt_protocol():
    assert build_program(scope())==build_program(json.loads(canonical_json(scope())))
    with owned_server() as url:
        result=subprocess.run([sys.executable,'-c',build_program(scope()),'10'],input=canonical_json({'requests':[{'id':'owned','method':'GET','url':url}],'timeout':2}),capture_output=True,timeout=15)
    assert result.returncode==0,result.stderr.decode()
    rows=json.loads(result.stdout)
    assert read_probe_receipt(rows[0]['sglang_auth_receipt'],scope())['source_receipt_closed']
    assert len(build_program(scope()).encode())<128*1024


@pytest.mark.parametrize('version', ['0.5.23', '0.5.22'])
def test_selected_probe_preserves_the_original_http10_response_socket(version):
    with owned_server(protocol='HTTP/1.0') as url:
        request = {'id': 'owned-close', 'method': 'GET', 'url': url}
        payload = canonical_json({'requests': [request], 'timeout': 2})
        ordinary = build_program(scope(version), require_monitor=True)
        selected = build_program(scope(version), require_monitor=True, observe_closing_socket=True)
        headers = []
        for program in (ordinary, selected):
            result = subprocess.run([sys.executable, '-c', program, '10'], input=payload,
                                    capture_output=True, timeout=15, check=True)
            row, = json.loads(result.stdout)
            assert row['outcome'] == 200
            review = read_probe_receipt(row['sglang_auth_receipt'], scope(version))
            assert review['source_receipt_closed']
            headers.append(review['receipt']['header'])
    legacy, actual = headers
    assert legacy['peer_endpoint_sha256'] is None
    assert actual['channel_kind'] == 'TCP'
    assert actual['peer_endpoint_sha256'] == sha256_hex(canonical_json({'address': '127.0.0.1', 'port': urlsplit(url).port}))
    assert legacy['request_header_sha256'] == actual['request_header_sha256'] == sha256_hex(b'1' * 32)


def test_tool_busy_preserves_original_result_and_changed_scope_or_extra_fields_fail():
    sys.monitoring.use_tool_id(4,'owned-other-observer')
    try:
        with owned_server() as url:
            rows=run_original_batch(original_probe_bytes(),source_sha256=PROBE_SHA256,base=base,scope=scope(),spec={'requests':[{'id':'owned','method':'GET','url':url}],'timeout':2})
    finally:sys.monitoring.free_tool_id(4)
    assert rows[0]['outcome']==200 and not read_probe_receipt(rows[0]['sglang_auth_receipt'],scope())['source_receipt_closed']
    with pytest.raises(ValueError,match='ASSET_CHANGED'):
        run_original_batch(original_probe_bytes()+b'\n',source_sha256=PROBE_SHA256,base=base,scope=scope(),spec={'requests':[],'timeout':2})


def test_existing_management_read_gets_owned_request_nonce_without_claiming_server_issued_ID():
    with owned_server('absent') as url:
        url=url.rsplit('/',1)[0]+'/api/status'
        requests=[{'id':'owned-read','method':'GET','url':url}]
        rows=run_original_batch(original_probe_bytes(),source_sha256=PROBE_SHA256,base=base,scope=scope(),spec={'requests':requests,'timeout':2})
    review=read_probe_receipt(rows[0]['sglang_auth_receipt'],scope());h=review['receipt']['header']
    assert review['source_receipt_closed'] and h['request_id_origin']=='REQUEST_HEADER'
    assert h['response_header_sha256'] is None and h['header_id_count']==0
    assert 'headers' not in requests[0]  # Never mutate original caller inputs.
