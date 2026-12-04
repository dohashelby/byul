"""Owned normal EXAMPLE ASGI messages; no Gateway, engine, outage or recipient."""
import asyncio
import base64
from copy import deepcopy
from pathlib import Path
import types

import pytest

from guard.adapters import sglang_request_identity_sensor as sensor
from guard.adapters.sglang_request_identity_preparation import candidate_session
from guard.adapters.sglang_request_identity_recording import parse_recording
from guard.adapters.sglang_serving_sources import source_profile
from tests.test_sglang_request_identity_recording import events, wire


def configured(version, slot, private):
    path = Path(sensor.__file__).with_name('vllm_lifecycle_sensor.py')
    base = types.ModuleType('_EXAMPLE_owned_response_base')
    base.__file__ = str(path)
    exec(compile(path.read_bytes(), str(path), 'exec', dont_inherit=True, optimize=0), vars(base))
    return sensor.configure(base, source_profile(version), private, slot=slot)


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
@pytest.mark.parametrize('slot', ['lif10', 'lif12', 'req12'])
def test_owned_normal_response_start_preserves_original_callbacks_and_closed_wire(monkeypatch, version, slot):
    _, private, prepared = candidate_session(version, slot=slot)
    base = configured(version, slot, private[sensor.session_paths(slot)[1]])
    assert base.request_response_status_enabled is True
    emitted = []
    base._OBSERVER = types.SimpleNamespace(emit=lambda event, payload: emitted.append((event, payload)))
    token = b'a' * 32
    header = b'byul-' + slot.encode() + b'-' + token + (b'-normal' if slot != 'lif10' else b'-before')
    headers = [(b'x-request-id', header)]
    if slot != 'lif10':
        headers.append((b'x-byul-request-attempt', b'byul-' + slot.encode() + b'-' + token + b'-before'))
    scope = {'type': 'http', 'method': 'POST', 'path': '/v1/completions', 'headers': headers}
    incoming = {'type': 'http.request', 'body': b'EXAMPLE-private-input'}
    start = {'type': 'http.response.start', 'status': 200,
             'headers': [(b'EXAMPLE-private-name', b'EXAMPLE-private-value')]}
    body = {'type': 'http.response.body', 'body': b'EXAMPLE-private-output', 'more_body': False}
    received, sent = [], []
    marker = object()

    async def receive():
        received.append(1)
        return incoming

    async def send(message):
        sent.append(message)
        return marker

    async def app(actual_scope, actual_receive, actual_send):
        assert actual_scope is scope
        assert await actual_receive() is incoming
        assert await actual_send(start) is marker
        assert await actual_send(body) is marker
        return marker

    monkeypatch.setattr(sensor, '_BASE', base)
    assert asyncio.run(sensor.Middleware(app)(scope, receive, send)) is marker
    assert received == [1] and len(sent) == 2 and sent[0] is start and sent[1] is body
    assert sensor._REQUEST.get() is None
    assert [p['phase'] for _, p in emitted] == [
        'APP_ENTER', 'RESPONSE_START_SEND_RETURN', 'BODY_SEND_RETURN', 'APP_RETURN']
    assert emitted[1][1]['http_status'] == 200
    assert all('http_status' not in p for i, (_, p) in enumerate(emitted) if i != 1)
    assert all(p['output_delivery_verified'] is False for _, p in emitted)
    assert 'EXAMPLE-private' not in repr(emitted)
    assert header.decode() not in repr(emitted)

    original = events(prepared)
    assignments = deepcopy(original[4:6])
    for _, payload in assignments:
        payload.update(asgi_request_hmac_sha256=emitted[0][1]['asgi_request_hmac_sha256'],
                       asgi_invocation_hmac_sha256=emitted[0][1]['asgi_invocation_hmac_sha256'])
    values = original[:3] + emitted[:1] + assignments + emitted[1:] + original[-1:]
    _, summary = parse_recording(wire(values), prepared)
    assert summary['observed_assignment_count'] == 1 and summary['recording_closed'] is True
    response, = [r for r in summary['asgi'] if r['phase'] == 'RESPONSE_START_SEND_RETURN']
    assert response['http_status'] == 200
    assert summary['producer_authenticated'] is summary['output_delivery_verified'] is False
    assert summary['whole_check_complete'] is summary['gpu_resource_release_verified'] is False


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_existing_default_middleware_wire_contract_stays_unextended(version):
    _, private, prepared = candidate_session(version)
    base = configured(version, None, private[sensor.KEY_FILE])
    assert base.request_response_status_enabled is False
    _, summary = parse_recording(wire(events(prepared)), prepared)
    assert all('http_status' not in r for r in summary['asgi'])
    assert summary['observed_assignment_count'] == 1


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
@pytest.mark.parametrize('slot', ['lif12', 'req12'])
def test_explicit_original_capture_keeps_default_summary_and_exact_validated_wire(version, slot):
    from guard.adapters.sglang_combined_preparation import candidate_session as combined_session
    from guard.adapters.sglang_request_identity_collection import (
        parse_packet, sglang_reuse_a_capture_original_packet,
    )
    from guard.models import canonical_json, sha256_hex
    from tests.test_sglang_request_identity_collection import packet
    _, _, prepared = combined_session(version)
    document = packet(prepared, slot, 'seal')
    before = deepcopy(document)
    expected = parse_packet(document, prepared, slot=slot, action='seal')
    projection, raw = sglang_reuse_a_capture_original_packet(document, prepared, slot=slot, action='seal')
    assert projection == expected and document == before
    assert b'wire_b64' not in canonical_json(projection)
    assert raw == canonical_json(document) and b'key_hex' not in raw
    assert projection['producer_authenticated'] is projection['whole_scope_complete'] is False
    for original, parsed in zip(document['files'], projection['recordings'], strict=True):
        exact_wire = base64.b64decode(original['wire_b64'], validate=True)
        assert sha256_hex(exact_wire) == parsed['sha256'] and len(exact_wire) == parsed['bytes']
