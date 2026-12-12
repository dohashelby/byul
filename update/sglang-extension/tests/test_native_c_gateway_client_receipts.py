"""Owned loopback HTTP double, not Runtime/engine/issuer/independent sink."""
import contextlib
from copy import deepcopy
import http.server
import json
from pathlib import Path
import sys
import threading
import pytest
from guard.adapters import vllm_lifecycle_sensor as base
from guard.models import canonical_json, sha256_hex
from guard_sglang.native_c.gateway_client_receipts import prepare_gateway_client_receipts, run_gateway_client_probe
from test_native_c_collection_event import inputs


@contextlib.contextmanager
def server(mode, response_original=None):
    calls = []
    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.1'
        def log_message(self, *args): pass
        def do_POST(self):
            body = self.rfile.read(int(self.headers['Content-Length'])); calls.append((self.path, body))
            self.send_response(200)
            if mode != 'missing_id': self.send_header('X-Request-ID', '1' * 32)
            if mode == 'duplicate_id': self.send_header('X-Request-ID', '2' * 32)
            response = response_original if response_original is not None else b'EXAMPLE-own-local-response-not-observer-metadata'
            self.send_header('Content-Length', str(len(response) if mode != 'bounded_read' else 1000001))
            self.end_headers()
            self.wfile.write(response if mode != 'bounded_read' else b'0' * 1000001)
    instance = http.server.HTTPServer(('127.0.0.1', 0), Handler)
    worker = threading.Thread(target=instance.serve_forever, daemon=True); worker.start()
    try: yield 'http://127.0.0.1:' + str(instance.server_port) + '/v1/chat/completions', calls
    finally: instance.shutdown(); instance.server_close(); worker.join(2)


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
@pytest.mark.parametrize('mode', ['normal', 'missing_id', 'duplicate_id', 'bounded_read'])
def test_existing_probe_body_hash_and_current_receiver_clock_without_new_transport_or_authority(version, mode):
    assert sys.platform == 'linux' and sys.version_info[:2] == (3, 12)
    scope = inputs(version)['scope']; helper = sha256_hex(Path(base.__file__).read_bytes())
    with server(mode) as (url, calls):
        req = {'id': 'owned-normal', 'url': url, 'method': 'POST', 'want_body': True,
            'headers': {'Authorization': 'EXAMPLE-PRIVATE-LOCAL-TEST-ONLY'},
            'body': {'model': 'test-model', 'stream': False, 'messages': []}}
        before = deepcopy(req)
        prepared = prepare_gateway_client_receipts(scope=scope, logical_id=req['id'], url=url,
            request_body=req['body'], helper_sha256=helper)
        result, captured = run_gateway_client_probe(req, prepared=prepared, timeout=3, base=base)
        assert req == before and len(calls) == 1 and result['outcome'] == 200
        assert captured['receipt_state'] == ('CLIENT_RECEIPTS_CAPTURED' if mode == 'normal' else 'NO_COMPLETE_CLIENT_RECEIPTS')
        if mode == 'normal':
            receipts = captured['receipts']; requester, receiver = receipts['requester'], receipts['receiver']
            assert requester['request_body_sha256'] == sha256_hex(calls[0][1])
            assert receiver['response_body_sha256'] == sha256_hex(result['body'].encode())
            assert receiver['response_body_bytes'] == result['body_bytes']
            assert requester['request_sha256'] == sha256_hex(('1' * 32).encode())
            assert requester['process']['pid'] == receiver['process']['pid'] == __import__('os').getpid()
            assert requester['clock']['epoch_ns'][0] <= receiver['clock']['epoch_ns'][0] <= receiver['clock']['epoch_ns'][1] <= requester['clock']['epoch_ns'][1]
        wire = canonical_json(captured)
        assert b'EXAMPLE-PRIVATE-LOCAL-TEST-ONLY' not in wire and b'EXAMPLE-own-local-response' not in wire
        assert not captured['actual_issuer_verified'] and not captured['actual_record_sink_verified']
        assert not captured['independent_clock_calibrated'] and not captured['whole_check_verified']
    assert sys.monitoring.get_tool(4) is None


@pytest.mark.parametrize('state', ['observer_busy', 'changed_request'])
def test_pre_dispatch_observer_or_input_failure_does_not_send_or_retry(state):
    scope = inputs('0.5.23')['scope']
    with server('normal') as (url, calls):
        req = {'id': 'owned-normal', 'url': url, 'method': 'POST', 'want_body': True,
            'body': {'model': 'test-model', 'messages': []}}
        prepared = prepare_gateway_client_receipts(scope=scope, logical_id=req['id'], url=url,
            request_body=req['body'], helper_sha256=sha256_hex(Path(base.__file__).read_bytes()))
        if state == 'observer_busy': sys.monitoring.use_tool_id(4, 'owned-other-observer')
        else: req['body']['model'] = 'changed'
        try:
            with pytest.raises(ValueError): run_gateway_client_probe(req, prepared=prepared, timeout=3, base=base)
            assert calls == []
        finally:
            if state == 'observer_busy': sys.monitoring.free_tool_id(4)


@pytest.mark.parametrize('url',['http://example.com/v1/chat/completions',
    'http://169.254.169.254/v1/chat/completions','https://owned.serving-lab.svc/v1/chat/completions'])
def test_no_public_metadata_or_unimplemented_TLS_transport_is_prepared(url):
    with pytest.raises(ValueError):prepare_gateway_client_receipts(scope=inputs('0.5.23')['scope'],
        logical_id='owned-normal',url=url,request_body={'model':'test-model'},
        helper_sha256=sha256_hex(Path(base.__file__).read_bytes()))


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_current_client_producer_feeds_existing_policy_result_consumer_without_Gateway_or_sink_authority(version,monkeypatch):
    from test_native_c_gateway_record_originals import data
    from guard_sglang.native_c.gateway_record_originals import review_gateway_records
    args=data(version,monkeypatch)
    with server('normal',args['response_body_raw']) as (url,calls):
        req={'id':'owned-normal','url':url,'method':'POST','want_body':True,
            'body':json.loads(args['request_body_raw'])}
        prepared=prepare_gateway_client_receipts(scope=args['scope'],logical_id=req['id'],url=url,
            request_body=req['body'],helper_sha256=sha256_hex(Path(base.__file__).read_bytes()))
        result,captured=run_gateway_client_probe(req,prepared=prepared,timeout=3,base=base)
        assert captured['receipt_state']=='CLIENT_RECEIPTS_CAPTURED' and len(calls)==1
        args.update(request_body_raw=calls[0][1],requester_raw=canonical_json(captured['receipts']['requester']),
            response_receiver_raw=canonical_json(captured['receipts']['receiver']))
        reviewed=review_gateway_records(**args)
        assert reviewed['normal_request_response_correlated']
        assert not reviewed['source_and_client_authenticated'] and not reviewed['independent_client_verified']
        assert not reviewed['all_required_records_collected'] and not reviewed['notice_or_dependency_qualified']
        assert all(not row['normal_record_qualified'] for row in reviewed['records'])
