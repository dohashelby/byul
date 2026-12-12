"""Existing owned probe image needs only Python3.12 stdlib, not Guard."""
import json
from pathlib import Path
import subprocess
import sys
import pytest
from guard.adapters import vllm_lifecycle_sensor as base
from guard.models import canonical_json, sha256_hex
from guard_sglang.native_c.gateway_client_receipts import prepare_gateway_client_receipts, build_gateway_client_program
from test_native_c_collection_event import inputs
from test_native_c_gateway_client_receipts import server


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
@pytest.mark.parametrize('changed', ['normal', 'changed_value', 'changed_wire_order'])
def test_pinned_standalone_private_stdin_original_probe_without_site_packages(version, changed):
    with server('normal') as (url, calls):
        request = {'id': 'owned-normal', 'url': url, 'method': 'POST', 'want_body': True,
            'headers': {'Authorization': 'EXAMPLE-PRIVATE-LOCAL-TEST-ONLY'},
            'body': {'model': 'test-model', 'messages': []}}
        prepared = prepare_gateway_client_receipts(scope=inputs(version)['scope'], logical_id=request['id'],
            url=url, request_body=request['body'], helper_sha256=sha256_hex(Path(base.__file__).read_bytes()))
        program = build_gateway_client_program(prepared)
        assert program == build_gateway_client_program(json.loads(canonical_json(prepared)))
        assert 'EXAMPLE-PRIVATE-LOCAL-TEST-ONLY' not in program
        if changed == 'changed_value': request['body']['model'] = 'changed'
        result = subprocess.run([sys.executable, '-I', '-S', '-c', program, '15'],
            input=(canonical_json({'request': request, 'timeout': 3}) if changed == 'changed_wire_order'
                else json.dumps({'request': request, 'timeout': 3},ensure_ascii=False,allow_nan=False).encode()), capture_output=True, timeout=20)
        if changed != 'normal':
            assert result.returncode != 0 and result.stdout == b'' and calls == []
            assert b'EXAMPLE-PRIVATE-LOCAL-TEST-ONLY' not in result.stderr
            return
        assert result.returncode == 0, result.stderr.decode()
        output = json.loads(result.stdout); captured = output['client_receipts']
        assert len(calls) == 1 and output['result']['outcome'] == 200
        assert captured['receipt_state'] == 'CLIENT_RECEIPTS_CAPTURED'
        assert captured['receipts']['receiver']['process']['pid'] != __import__('os').getpid()
        assert captured['receipts']['receiver']['response_body_sha256'] == sha256_hex(output['result']['body'].encode())
        assert b'EXAMPLE-PRIVATE-LOCAL-TEST-ONLY' not in canonical_json(captured)
        assert not captured['actual_issuer_verified'] and not captured['actual_record_sink_verified']
