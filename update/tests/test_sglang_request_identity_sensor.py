"""EXAMPLE identity hook contracts; no installed-image or GPU qualification."""
import asyncio
import hashlib
import hmac
import importlib.machinery
import json
import os
from pathlib import Path
import sys
import types
from unittest.mock import patch

import pytest

from guard.adapters import sglang_request_identity_sensor as sensor
from guard.adapters.sglang_serving_sources import source_profile

ROOT = Path(__file__).resolve().parents[1]
SESSION = 'a' * 32
KEY = b'\x12' * 32
PRIVATE = json.dumps({'schema': 'guard-lifecycle-request-key/1', 'session': SESSION,
                      'key_hex': KEY.hex()}, separators=(',', ':')).encode()
SOURCE = b'''class TokenizerManager:
    def __init__(self): self.rid_to_state = {}
    def _init_req_state(self, obj, request=None):
        if obj.rid in self.rid_to_state: raise ValueError('EXAMPLE-private-native-error')
        self.rid_to_state[obj.rid] = object()
        return obj
'''


def base(version):
    path = ROOT / 'src/guard/adapters/vllm_lifecycle_sensor.py'
    result = types.ModuleType('_EXAMPLE_identity_base')
    result.__file__ = str(path)
    exec(compile(path.read_bytes(), str(path), 'exec', dont_inherit=True, optimize=0), vars(result))

    def dependency(path, expected):
        raw = Path(path).read_bytes()
        assert hashlib.sha256(raw).hexdigest() == expected == sensor.BASE_SHA256
        return raw

    with patch.object(sensor, '_dependency', dependency):
        result = sensor.configure(result, source_profile(version), PRIVATE)
    observer = result.Observer({'session': SESSION}, 'b' * 64)
    events = []
    observer.emit = lambda event, payload: events.append((event, payload))
    result._OBSERVER = observer
    return result, observer, events


def test_combined_observers_read_only_their_owned_key_filenames(tmp_path, monkeypatch):
    from guard.adapters import sglang_audit_auth_sensor, sglang_input_path_sensor
    from guard.adapters import sglang_model_selection_sensor, sglang_supply_sensor

    expected = {
        sglang_model_selection_sensor.KEY_FILE,
        *(sglang_input_path_sensor.session_paths(slot)[1] for slot in sglang_input_path_sensor.SLOTS),
        *(sglang_audit_auth_sensor.paths(slot)[1] for slot in sglang_audit_auth_sensor.SLOTS),
        *(sglang_supply_sensor.paths(slot)[1] for slot in sglang_supply_sensor.SLOTS),
    }
    monkeypatch.setattr(sensor, 'ROOT', tmp_path)
    secure_dir = types.SimpleNamespace(_open_directory=lambda path: os.open(path, os.O_RDONLY | os.O_DIRECTORY))
    for filename in expected | {'unrelated-key.json'}:
        path = tmp_path / filename
        path.write_bytes(PRIVATE)
        path.chmod(0o600)

    for filename in expected:
        assert sensor._read_key(secure_dir, filename) == PRIVATE
    for filename in ('unrelated-key.json', '../' + sglang_model_selection_sensor.KEY_FILE):
        with pytest.raises(ValueError, match='SGLANG_REQUEST_IDENTITY_KEY_INVALID'):
            sensor._read_key(secure_dir, filename)


def io_module():
    result = types.ModuleType(sensor.IO_MODULE)
    exec("class GenerateReqInput: pass\nclass EmbeddingReqInput: pass\n", vars(result))
    return result


def load(candidate, observer, path, raw=SOURCE):
    path.write_bytes(raw)
    module = types.ModuleType(sensor.SOURCE_MODULE)
    loader = importlib.machinery.SourceFileLoader(sensor.SOURCE_MODULE, str(path))
    candidate.CheckedLoader(sensor.SOURCE_MODULE, loader, observer).exec_module(module)
    return module


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
@pytest.mark.parametrize('mode', ['normal', 'source-mismatch', 'missing-method', 'code-mismatch'])
def test_exact_loader_and_request_scope_binding(tmp_path, version, mode):
    candidate, observer, events = base(version)
    source = SOURCE.replace(b'def _init_req_state(', b'def unobserved(') if mode == 'missing-method' else SOURCE
    candidate.SOURCE_SHA[sensor.SOURCE_MODULE] = '0' * 64 if mode == 'source-mismatch' else hashlib.sha256(source).hexdigest()
    if mode == 'code-mismatch':
        def wrong_code(self, name):
            return compile(source + b'\nEXAMPLE_CHANGED = True\n', str(tmp_path / 'fixture.py'), 'exec')
        with patch.object(importlib.machinery.SourceFileLoader, 'get_code', wrong_code):
            module = load(candidate, observer, tmp_path / 'fixture.py', source)
    else:
        module = load(candidate, observer, tmp_path / 'fixture.py', source)
    manager = module.TokenizerManager()
    if mode != 'normal':
        assert events == [('MODULE', {'module': sensor.SOURCE_MODULE, 'verified': False})]
        method = manager.unobserved if mode == 'missing-method' else manager._init_req_state
        assert not hasattr(method, '__wrapped__')
        return
    io = io_module()
    observer.modules[sensor.IO_MODULE] = {'source_sha256': candidate.SOURCE_SHA[sensor.IO_MODULE]}
    scope = {'type': 'http', 'method': 'POST', 'path': '/v1/completions',
             'headers': [(b'x-request-id', b'EXAMPLE-private-external')]}
    obj = io.GenerateReqInput()
    obj.rid, obj.prompt = 'EXAMPLE-private-native', 'EXAMPLE-private-prompt'
    request = types.SimpleNamespace(scope=scope)
    sent = []
    message = {'type': 'http.response.body', 'body': b'EXAMPLE-private-output'}

    async def receive():
        return {'type': 'http.disconnect'}

    async def send(value):
        assert value is message
        sent.append(value)
        return 'EXAMPLE-send-result'

    async def app(actual, received, sent_callback):
        assert actual is scope
        assert manager._init_req_state(obj, request) is obj
        assert await received() == {'type': 'http.disconnect'}
        assert await sent_callback(message) == 'EXAMPLE-send-result'
        return 'EXAMPLE-app-result'

    with patch.dict(sys.modules, {sensor.IO_MODULE: io}), patch.object(sensor, '_BASE', candidate):
        assert asyncio.run(sensor.Middleware(app)(scope, receive, send)) == 'EXAMPLE-app-result'
    rows = [p for event, p in events if event == 'SG_ASSIGNMENT']
    assert [p['phase'] for p in rows] == ['CALL', 'RETURN']
    assert [p['requests'][0]['state_present'] for p in rows] == [False, True]
    assert all(p['scope_identity_matched'] and p['source_verified'] for p in rows)
    assert all(p['asgi_request_hmac_sha256'] == sensor.fingerprint(KEY, 'asgi-header', b'EXAMPLE-private-external') for p in rows)
    assert rows[0]['requests'][0]['native_request_hmac_sha256'] == sensor.fingerprint(KEY, 'native-request', obj.rid.encode())
    asgi = [p for event, p in events if event == 'SG_IDENTITY_ASGI']
    assert [p['phase'] for p in asgi] == ['APP_ENTER', 'DISCONNECT_RECEIVED', 'BODY_SEND_RETURN', 'APP_RETURN']
    assert len({p['asgi_invocation_hmac_sha256'] for p in [*rows, *asgi]}) == 1
    assert sent == [message] and sensor._REQUEST.get() is None
    assert not any('EXAMPLE-private-' in repr(p) for _, p in events)
    assert all(p['worker_connection_verified'] is False and p['output_delivery_verified'] is False
               and p['gpu_resource_release_verified'] is False for p in rows)


def test_key_domains_and_sessions_are_private_and_bounded():
    assert sensor.decode_key(PRIVATE) == (SESSION, KEY, hashlib.sha256(PRIVATE).hexdigest())
    a = sensor.fingerprint(KEY, 'native-request', b'rid')
    assert a != hashlib.sha256(b'rid').hexdigest()
    assert a == hmac.new(KEY, b'guard-sglang-request-identity/1\0native-request\0rid', hashlib.sha256).hexdigest()
    assert a != sensor.fingerprint(KEY, 'asgi-header', b'rid')
    assert a != sensor.fingerprint(b'\x13' * 32, 'native-request', b'rid')
    assert sensor.fingerprint(KEY, 'native-request', b'x' * 513) is None
    assert sensor.fingerprint(KEY, 'unknown', b'rid') is None


@pytest.mark.parametrize('change', ['duplicate', 'extra', 'bad-session', 'bad-key', 'oversize'])
def test_invalid_key_material_is_rejected_without_echoing_it(change):
    value = json.loads(PRIVATE)
    if change == 'extra': value['EXAMPLE-secret'] = 'EXAMPLE-private'
    if change == 'bad-session': value['session'] = 'EXAMPLE-private'
    if change == 'bad-key': value['key_hex'] = 'EXAMPLE-private'
    raw = json.dumps(value).encode()
    if change == 'duplicate': raw = PRIVATE[:-1] + b',"key_hex":"EXAMPLE-private"}'
    if change == 'oversize': raw = b'EXAMPLE-private' * 30
    with pytest.raises(ValueError, match='^SGLANG_REQUEST_IDENTITY_KEY_INVALID$'):
        sensor.decode_key(raw)


@pytest.mark.parametrize('failure', [ValueError('EXAMPLE-private-error'), asyncio.CancelledError()])
def test_exception_identity_and_callback_count_are_preserved(failure):
    candidate, observer, events = base('0.5.23')
    received = []

    async def receive():
        received.append(1)
        return {'type': 'http.disconnect'}

    async def send(message):
        pytest.fail('unexpected send')

    async def app(scope, receive, send):
        await receive()
        raise failure

    scope = {'type': 'http', 'method': 'POST', 'path': '/v1/completions', 'headers': []}
    with patch.object(sensor, '_BASE', candidate), pytest.raises(type(failure)) as caught:
        asyncio.run(sensor.Middleware(app)(scope, receive, send))
    assert caught.value is failure and received == [1]
    assert sensor._REQUEST.get() is None
    assert events[-1][1]['phase'] == 'APP_RAISE'
    assert events[-1][1]['asgi_request_hmac_sha256'] is None
    assert 'EXAMPLE-private' not in repr(events)


def test_property_foreign_identity_and_missing_state_are_not_promoted():
    class Private:
        @property
        def rid(self): pytest.fail('request property was read')
        @property
        def rid_to_state(self): pytest.fail('state property was read')
    assert sensor._selected(Private(), True) == ()
    assert sensor._presence(Private(), ('rid',)) == [None]
    class PrivateDict:
        @property
        def __dict__(self): pytest.fail('dict property was read')
    assert sensor._fields(PrivateDict()) == {}
    fake = type('GenerateReqInput', (), {'__module__': sensor.IO_MODULE})()
    fake.rid = 'EXAMPLE-private'
    with patch.dict(sys.modules, {sensor.IO_MODULE: io_module()}):
        assert sensor._selected(fake, True) == ()


def test_unmatched_scope_native_failure_and_writer_failure_remain_unproven(tmp_path):
    candidate, observer, events = base('0.5.22')
    candidate.SOURCE_SHA[sensor.SOURCE_MODULE] = hashlib.sha256(SOURCE).hexdigest()
    module = load(candidate, observer, tmp_path / 'fixture.py')
    io = io_module()
    observer.modules[sensor.IO_MODULE] = {}
    obj = io.GenerateReqInput()
    obj.rid = 'EXAMPLE-private-native'
    manager = module.TokenizerManager()
    context = {'pid': 0, 'closed': False, 'scope_id': 0, 'request': 'c' * 64, 'invocation': 'd' * 64}
    token = sensor._REQUEST.set(context)
    try:
        with patch.dict(sys.modules, {sensor.IO_MODULE: io}):
            manager._init_req_state(obj)
            with pytest.raises(ValueError, match='EXAMPLE-private-native-error'):
                manager._init_req_state(obj)
            def broken(*args): raise OSError('EXAMPLE-private-sink')
            observer.emit = broken
            obj.rid = 'EXAMPLE-private-second'
            assert manager._init_req_state(obj) is obj
    finally:
        sensor._REQUEST.reset(token)
    rows = [p for event, p in events if event == 'SG_ASSIGNMENT']
    assert [p['phase'] for p in rows] == ['CALL', 'RETURN', 'CALL', 'RAISE']
    assert all(p['scope_identity_matched'] is False and p['asgi_request_hmac_sha256'] is None for p in rows)
    assert 'EXAMPLE-private' not in repr(events)


def test_late_inherited_task_cannot_bind_to_returned_asgi_scope():
    candidate, observer, events = base('0.5.23')
    contexts = []
    async def app(scope, receive, send):
        contexts.append(sensor._REQUEST.get())
    async def callback(): pass
    scope = {'type': 'http', 'method': 'POST', 'path': '/v1/completions',
             'headers': [(b'x-request-id', b'same'), (b'X-Request-ID', b'same')]}
    with patch.object(sensor, '_BASE', candidate):
        asyncio.run(sensor.Middleware(app)(scope, callback, callback))
    assert contexts[0]['closed'] is True
    assert contexts[0]['request'] is None
    assert sensor._REQUEST.get() is None


def test_concurrent_calls_with_same_external_id_keep_separate_scope_and_invocation(tmp_path):
    candidate, observer, events = base('0.5.23')
    candidate.SOURCE_SHA[sensor.SOURCE_MODULE] = hashlib.sha256(SOURCE).hexdigest()
    module = load(candidate, observer, tmp_path / 'fixture.py')
    manager, io = module.TokenizerManager(), io_module()
    observer.modules[sensor.IO_MODULE] = {}

    async def unused(*args): pytest.fail('extra callback')

    async def run():
        arrived, both = 0, asyncio.Event()
        async def app(scope, receive, send):
            nonlocal arrived
            obj = io.GenerateReqInput()
            obj.rid = 'EXAMPLE-private-' + str(id(scope))
            arrived += 1
            if arrived == 2: both.set()
            await both.wait()
            manager._init_req_state(obj, types.SimpleNamespace(scope=scope))
            return obj
        scopes = [{'type': 'http', 'method': 'POST', 'path': '/v1/completions',
                   'headers': [(b'x-request-id', b'EXAMPLE-shared-external')]} for _ in range(2)]
        await asyncio.gather(*(sensor.Middleware(app)(scope, unused, unused) for scope in scopes))
    with patch.dict(sys.modules, {sensor.IO_MODULE: io}), patch.object(sensor, '_BASE', candidate):
        asyncio.run(run())
    rows = [p for event, p in events if event == 'SG_ASSIGNMENT' and p['phase'] == 'RETURN']
    assert len(rows) == 2 and all(p['scope_identity_matched'] for p in rows)
    assert len({p['asgi_request_hmac_sha256'] for p in rows}) == 1
    assert len({p['asgi_invocation_hmac_sha256'] for p in rows}) == 2
    assert len({p['requests'][0]['native_request_hmac_sha256'] for p in rows}) == 2
    assert len({p['operation'] for p in rows}) == 2
    assert sensor._REQUEST.get() is None


def test_settings_session_and_unsupported_install_are_rejected():
    candidate, _, _ = base('0.5.22')
    with pytest.raises(ValueError, match='KEY_SESSION_MISMATCH'):
        candidate.Observer({'session': 'f' * 32}, 'b' * 64)
    with patch.object(sensor, '_BASE', object()):
        assert sensor.install() is False
    catalog = json.dumps({'releases': [{'version': '0.5.22'}]}).encode()
    with patch.object(sensor, '_BASE', None), patch.object(sensor, '_dependency', return_value=catalog), \
            patch.object(sensor.importlib.metadata, 'version', return_value='future'):
        assert sensor.install() is False
