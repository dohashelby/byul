"""Unselected normal auth inventory cannot fill the owned request's trace."""
import asyncio
import pytest

from guard.adapters import sglang_model_selection_sensor as sensor
from guard.adapters.sglang_model_selection_recording import parse_recording
from tests.test_sglang_model_selection import fixture, recording


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_normal_auth_inventory_retains_first_calls_and_selected_asgi_after_many_unselected_calls(tmp_path, monkeypatch, version):
    _, _, prepared, base, helper, _, writer, modules = fixture(tmp_path, monkeypatch, version)
    auth = modules[sensor.AUTH].decide_request_auth

    class Opaque:
        def __str__(self): raise AssertionError('credential content must not be read')
        def __repr__(self): raise AssertionError('credential content must not be represented')

    opaque = Opaque()
    for _ in range(1050):
        assert auth(authorization_header=opaque, api_key=opaque, admin_api_key=opaque).allowed is True

    async def app(scope, receive, send):
        assert auth(authorization_header=opaque, api_key=opaque, admin_api_key=opaque).allowed is True
        await send({'type': 'http.response.body', 'body': b'opaque', 'more_body': False})

    async def receive(): return {'type': 'http.request', 'body': b'opaque'}
    async def send(message): pass
    asyncio.run(helper.Middleware(app)({'type': 'http', 'method': 'POST', 'path': '/v1/completions',
        'headers': [(b'x-request-id', b'byul-req05-model-' + b'a' * 32 + b'-before')]}, receive, send))
    for _ in range(1050):
        assert auth(authorization_header=opaque).allowed is True

    raw = recording(prepared, writer.events, writer.context)
    _, summary = parse_recording(raw, prepared)
    calls = [c for c in summary['calls'] if c['point'] == 'auth.decide_request_auth']
    unselected = [c for c in calls if c['asgi_request_hmac_sha256'] is None]
    selected = [c for c in calls if c['asgi_request_hmac_sha256'] is not None]
    assert len(unselected) == sensor.AUTH_INVENTORY_LIMIT == 32
    selected_call, = selected
    assert selected_call['asgi_active_through_call'] is True and selected_call['auth_allowed'] is True
    assert selected_call['principal_identity_verified'] is selected_call['final_model_identity_verified'] is False
    boundary = summary['unselected_auth_inventory_boundary']
    assert boundary['source_module_verified'] is True and boundary['auth_global_coverage_verified'] is False
    assert boundary['scope'] == 'outside_selected_asgi'
    assert len([e for e, _ in writer.events if e == 'SG_MODEL_INVENTORY_BOUND']) == 1
    assert summary['gaps'] == ['unselected_auth_inventory_incomplete']
    assert summary['whole_check_complete'] is summary['runtime_qualified'] is False
    assert base.MAX_ROWS == 2048 and base.MAX_BYTES == 2 * 1024**2 and len(raw.splitlines()) < 100
