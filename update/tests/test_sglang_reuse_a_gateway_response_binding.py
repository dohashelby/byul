"""Normal owned header metadata only; no request, selector arming or Gateway."""
from copy import deepcopy

import pytest

from guard.adapters.sglang_request_identity_control import sglang_reuse_a_gateway_response_fingerprint
from guard.adapters.sglang_request_identity_preparation import candidate_session
from guard.adapters.sglang_request_identity_sensor import decode_key, fingerprint, session_paths
from guard.models import canonical_json, sha256_hex


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_normal_owned_gateway_response_uses_exact_same_private_asgi_domain(version):
    _, private, prepared = candidate_session(version, slot='req12')
    raw = private[session_paths('req12')[1]]
    session, key, digest = decode_key(raw)
    identifier = '2' * 32
    headers = [['Content-Type', 'application/json'], ['X-Request-ID', identifier]]
    original = deepcopy(headers)
    result = sglang_reuse_a_gateway_response_fingerprint(headers, raw, expected_session=session,
        expected_key_sha256=digest, response_source_sha256=sha256_hex(canonical_json(headers)))
    assert result['asgi_request_hmac_sha256'] == fingerprint(key, 'asgi-header', identifier.encode())
    assert result['response_id_candidate_collected'] is True and result['gaps'] == []
    assert result['request_selection_armed'] is result['same_request_runtime_mapping_verified'] is False
    assert result['producer_authenticated'] is result['principal_identity_verified'] is False
    assert result['actual_client_receipt_verified'] is result['whole_scope_complete'] is False
    assert identifier not in repr(result) and key.hex() not in repr(result)
    assert headers == original and prepared['session'] == session


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_missing_actual_response_or_private_input_stays_uncollected(version):
    _, private, prepared = candidate_session(version, slot='lif12')
    raw = private[session_paths('lif12')[1]]
    session, _, digest = decode_key(raw)
    no_response = sglang_reuse_a_gateway_response_fingerprint(None, raw, expected_session=session,
        expected_key_sha256=digest, response_source_sha256=None)
    assert no_response['asgi_request_hmac_sha256'] is None
    assert no_response['response_id_candidate_collected'] is False
    assert 'gateway_response_headers_unprovided' in no_response['gaps']
    no_key = sglang_reuse_a_gateway_response_fingerprint([['X-Request-ID', '3' * 32]],
        expected_session=prepared['session'], response_source_sha256='b' * 64)
    assert no_key['asgi_request_hmac_sha256'] is None and no_key['request_selection_armed'] is False
    assert no_key['gaps'] == ['private_session_key_unprovided']


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_normal_response_without_request_identifier_is_not_filled_from_policy(version):
    _, private, prepared = candidate_session(version, slot='req12')
    raw = private[session_paths('req12')[1]]
    session, _, digest = decode_key(raw)
    result = sglang_reuse_a_gateway_response_fingerprint([['Content-Type', 'application/json']], raw,
        expected_session=session, expected_key_sha256=digest, response_source_sha256='c' * 64)
    assert result['response_id_candidate_collected'] is False and result['asgi_request_hmac_sha256'] is None
    assert result['gaps'] == ['gateway_response_request_id_unobserved_or_ambiguous']
