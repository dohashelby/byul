"""Read one normal request per selected release without claiming full coverage."""

import asyncio
import base64
import json

import pytest

from guard.models import canonical_json, sha256_hex
from guard_sglang.native_c.response_gateway_headers import gateway_client_headers
from guard_sglang.native_c.response_gateway_probe import review_response_gateway_join
from guard_sglang.native_c.response_native_review import review_native_response_recording
from guard_sglang.native_c.response_preparation import response_case_inputs
from guard_sglang.native_c.response_wire import SOURCE_SHA256
from guard_sglang.native_c.role_probe import PROBE_SHA256, build_program
from test_native_c_response_gateway_join import originals
from test_native_c_response_native import fixture


@pytest.mark.parametrize('version', ['0.5.23', '0.5.22'])
@pytest.mark.parametrize('fault', [None, 'wrong_program', 'false_full_coverage', 'wrong_release_scope'])
def test_first_normal_keeps_the_auth_probe_and_native_request_link(tmp_path, version, fault):
    args, descriptor, source_prepared, source, recordings = originals(tmp_path, version, first_normal_only=True)
    prepared = response_case_inputs(**{k: v for k, v in args.items() if k not in {'route_target', 'observe_closing_socket'}})
    subjects = dict.fromkeys(descriptor['gateway_cases'], 'general')
    auth_join = review_response_gateway_join(recordings, source, source_prepared, descriptor=descriptor,
                                            expected_subjects=subjects, selection=args)
    assert not auth_join['all_selected_cases_have_gate_returns']
    if fault == 'wrong_release_scope':
        descriptor = {**descriptor, 'request_scope': ('baseline' if version == '0.5.23' else 'candidate')
                      + '_gateway_first_normal_only'}
    recording, = recordings
    received = recording['receipt']['header']['response_header_sha256']
    source_prepared_raw = json.dumps(source_prepared, separators=(',', ':')).encode()
    program = build_program(descriptor['scope'], require_monitor=True, observe_closing_socket=fault != 'wrong_program')
    auth = {'schema': 'guard-sglang-response-gateway-originals/1', 'descriptor': descriptor,
            'client_recordings': recordings, 'gateway_original_b64': base64.b64encode(source).decode(),
            'gateway_preparation_b64': base64.b64encode(source_prepared_raw).decode(),
            'gateway_preparation_bytes_sha256': sha256_hex(source_prepared_raw), 'expected_subjects': subjects,
            'transport_metadata_losses': 0, 'transport_program_sha256': sha256_hex(program.encode()),
            'embedded_original_probe_sha256': PROBE_SHA256, 'join': auth_join}
    mark = sha256_hex(canonical_json(prepared))
    wire = {'schema': 'guard-sglang-response-wire-receipts/1', 'preparation_sha256': mark,
            'attempt_id': prepared['attempt_id'], 'source_sha256': SOURCE_SHA256, 'rows': [
                {'target': 'gateway', 'case': 'normal', 'request_fixture_sha256': 'a' * 64,
                 'probe_body_utf8_sha256': 'b' * 64, 'outcome': 200, 'option_field_effect_observed': False}]}
    link = {'case': 'normal', 'request_fixture_sha256': 'a' * 64, 'probe_body_utf8_sha256': 'b' * 64,
            'request_sha256': received, 'receipt_recording_sha256': sha256_hex(canonical_json(recording))}
    links = {'schema': 'guard-sglang-response-gateway-case-links/1', 'preparation_sha256': mark,
             'scope_sha256': descriptor['scope_sha256'], 'rows': [link], 'metadata_failures': 0,
             'collection_complete': fault == 'false_full_coverage', 'actual_actor_authority_verified': False,
             'whole_check_verified': False}

    def read_headers():
        return gateway_client_headers(canonical_json(auth), canonical_json(links), prepared=prepared,
                                     wire_packet=wire, env=args['env'], policy=args['policy'])

    if fault:
        expected = 'SOURCE_PROGRAM_CHANGED' if fault == 'wrong_program' else 'CASE_SET_INCOMPLETE'
        with pytest.raises(ValueError, match=expected):
            read_headers()
        return

    root = tmp_path / 'native'
    root.mkdir()
    monitor, app, _ = fixture(root, version, prepared, full_chat=True, executor_thread=True)
    body = json.dumps({'model': 'EXAMPLE-owned', 'max_tokens': 1, 'messages': [
        {'role': 'user', 'content': 'EXAMPLE-owned-normal'}]}).encode()

    async def receive():
        return {'type': 'http.request', 'body': body, 'more_body': False}

    async def send(_message):
        pass

    monitor.start()
    try:
        asyncio.run(app({'type': 'http', 'method': 'POST', 'path': prepared['endpoint'],
                         'headers': [(b'x-request-id', b'00000000000000000000000000000001')]}, receive, send))
        raw = monitor.seal()
    finally:
        monitor.abort()
    headers = read_headers()
    assert headers['collection_complete'] is False and headers['whole_check_verified'] is False
    native = review_native_response_recording(raw, prepared=prepared, wire_packet=wire, header_links=headers)
    case, = native['cases']
    assert case['pair_state'] == 'UNIQUE_RETURNED_HEADER_AND_NATIVE_ID'
    assert case['native_handler_conversion_builder_complete'] and native['gaps'] == []
