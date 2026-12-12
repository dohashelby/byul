"""Read-only async/path contracts with synthetic native modules; no engine."""
import asyncio
from copy import deepcopy
import hashlib
import importlib.machinery
import json
import os
from pathlib import Path
import sys
import types

import pytest

from guard_sglang.native_a import sglang_reuse_a_input_path_sensor as sensor
from guard_sglang.native_a.sglang_reuse_a_input_sources import release
from guard_sglang.native_a.sglang_reuse_a_input_preparation import candidate_session, validate_session
from guard_sglang.native_a.sglang_reuse_a_input_recording import parse_recording
from guard_sglang.native_a.sglang_reuse_a_identity_recording import canonical

ROOT = Path(__file__).resolve().parents[1]
PRIVATE = 'EXAMPLE-private-token-body-code-value'
IO_SOURCE = b'''class GenerateReqInput: pass
class EmbeddingReqInput: pass
class BaseReq:
    __slots__ = ('rid',)
class TokenizedGenerateReqInput(BaseReq):
    __slots__ = ('input_ids', 'mm_processor_kwargs')
class TokenizedEmbeddingReqInput(BaseReq):
    __slots__ = ('input_ids',)
'''
TM_SOURCE = b'''from types import SimpleNamespace
GATE = ENTERED = ERROR = None
def get_processor_wrapper(): return SimpleNamespace()
class TokenizerManager:
    def __init__(self): self.rid_to_state = {}
    def _init_req_state(self, obj, request=None): self.rid_to_state[obj.rid] = object(); return obj
    def init_tokenizer_and_processor(self): self.tokenizer = get_processor_wrapper(); return self.tokenizer
    async def _tokenize_one_request(self, obj):
        if ENTERED is not None: ENTERED.set()
        if GATE is not None: await GATE.wait()
        if ERROR is not None: raise ERROR
        self._validate_one_request(obj, obj.input_ids)
        return self._create_tokenized_object(obj, None, obj.input_ids)
    async def _send_one_request(self, tokenized_obj): return None
    def _validate_one_request(self, obj, input_ids):
        if ERROR is not None: raise ERROR
        return None
    def _create_tokenized_object(self, obj, input_text, input_ids, input_embeds=None, mm_inputs=None, token_type_ids=None):
        result = TokenizedGenerateReqInput()
        result.rid, result.input_ids = obj.rid, input_ids
        result.mm_processor_kwargs = obj.mm_processor_kwargs
        return result
'''


def fixture(tmp_path, monkeypatch, version='0.5.23', slot='req08', *, bundle=None, configure_kwargs=None):
    assets, private, prepared = candidate_session(version, slot=slot) if bundle is None else bundle
    helper = types.ModuleType('_EXAMPLE_private_input_helper')
    helper.__file__ = str(Path(sensor.__file__).with_name('sglang_reuse_a_identity_sensor.py'))
    exec(compile(Path(helper.__file__).read_bytes(), helper.__file__, 'exec', dont_inherit=True, optimize=0), vars(helper))
    base = types.ModuleType('_EXAMPLE_private_input_base')
    from guard.adapters import vllm_lifecycle_sensor as immutable_base
    base.__file__ = immutable_base.__file__
    exec(compile(Path(base.__file__).read_bytes(), base.__file__, 'exec', dont_inherit=True, optimize=0), vars(base))
    def dependency(path, digest):
        raw = Path(path).read_bytes();assert sha(raw) == digest;return raw
    helper._dependency = dependency
    sensor.configure(base, release(version), private[sensor.session_paths(slot)[1]], slot, helper,
                     **(configure_kwargs or {}))
    observer = base.Observer({'session': prepared['session']}, 'a' * 64)
    context = {'pid': os.getpid(), 'start_ticks': 3, 'uid': 1000, 'boot_sha256': 'e' * 64,
        'pid_namespace': 4, 'time_namespace': 5, 'time_offsets_sha256': 'f' * 64}
    class Writer:
        fd, closed = None, False
        def __init__(self): self.context, self.events = context, []
        def write(self, event, payload): self.events.append((event, deepcopy(payload)))
    observer.writer = writer = Writer();base._OBSERVER, base.SESSION_SEALED = observer, False
    modules = {}
    sources = {sensor.IO: IO_SOURCE, sensor.TOKENIZER: TM_SOURCE, sensor.PROTOCOL: b'class ChatCompletionRequest: pass\n',
        sensor.CHAT: b'class OpenAIServingChat:\n    def _convert_to_internal_request(self, request, raw_request=None): return request, request\n',
        sensor.COMPLETION: b'class OpenAIServingCompletion:\n    def _convert_to_internal_request(self, request, raw_request=None): return request, request\n',
        sensor.SCHEDULE_BATCH: b'''class Req:
    def __init__(self, rid, origin_input_text, origin_input_ids, sampling_params=None):
        self.rid, self.origin_input_ids = rid, origin_input_ids
class ScheduleBatch:
    def __init__(self, reqs): self.reqs = reqs
''',
        sensor.SCHEDULER: b'''class Scheduler:
    def handle_generate_request(self, recv_req): return Req(recv_req.rid, None, recv_req.input_ids)
''',
        sensor.TP_WORKER: b'''class TpModelWorker:
    def forward_batch_generation(self, batch): return batch
'''}
    for name, raw in sources.items():
        path = tmp_path / (name.rsplit('.', 1)[-1] + '.py');path.write_bytes(raw);base.SOURCE_SHA[name] = sha(raw)
        m = types.ModuleType(name)
        if name == sensor.TOKENIZER: m.TokenizedGenerateReqInput = modules[sensor.IO].TokenizedGenerateReqInput
        if name == sensor.SCHEDULER: m.Req = modules[sensor.SCHEDULE_BATCH].Req
        monkeypatch.setitem(sys.modules, name, m)
        base.CheckedLoader(name, importlib.machinery.SourceFileLoader(name, str(path)), observer).exec_module(m)
        modules[name] = m
    return assets, private, prepared, base, helper, observer, writer, modules


def sha(raw): return hashlib.sha256(raw).hexdigest()


def recording(prepared, events, context, *, start_ns=100):
    row = release(prepared['version']);settings, filename = sensor.session_paths(prepared['slot'])
    start = {'schema': sensor.SCHEMA, 'profile': sensor.PROFILE, 'commit': row['source_commit'], 'session': prepared['session'],
        'slot': prepared['slot'], 'settings_sha256': prepared['assets'][settings.rsplit('/', 1)[-1]]['sha256'],
        'sensor_sha256': prepared['assets']['owned_a/sglang_reuse_a_input_path_sensor.py']['sha256'], 'context': context,
        'key_sha256': prepared['private_files'][filename]['sha256'], 'catalog_sha256': sensor.CATALOG_SHA256,
        'producer_authenticated': False}
    values = [('START', start), *deepcopy(events), ('END', {'reason': 'SEALED'})]
    for event, p in values:
        if event == 'MODULE' and p.get('verified'): p['source_sha256'] = row['sources'][p['module'].replace('.', '/') + '.py']['sha256']
    return wire(values, start_ns=start_ns)


def wire(values, *, start_ns=100):
    previous, rows = '0' * 64, []
    for seq, (event, p) in enumerate(values):
        raw = canonical({'seq': seq, 'event': event, 'payload': p, 'previous_sha256': previous, 'monotonic_ns': seq + start_ns})
        rows.append(raw);previous = sha(raw)
    return b''.join(rows)


class Secret:
    def __repr__(self): pytest.fail('observer represented a token/code value')
    def __str__(self): pytest.fail('observer converted a token/code value')


def input_obj(modules):
    obj = modules[sensor.IO].GenerateReqInput()
    obj.rid, obj.input_ids = PRIVATE, [Secret(), Secret()]
    obj.mm_processor_kwargs = {'code_revision': Secret()}
    return obj


async def request(helper, slot, app):
    async def receive(): return {'type': 'http.request', 'body': b'opaque'}
    async def send(message): assert message['body'] == b'opaque'
    return await helper._BASE.INPUT_PATH_MIDDLEWARE(app)({'type': 'http', 'method': 'POST', 'path': '/v1/chat/completions',
        'headers': [(b'x-request-id', ('byul-' + slot + '-' + 'a' * 32).encode())]}, receive, send)


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
@pytest.mark.parametrize('slot', sensor.SLOTS)
def test_native_async_validation_and_object_correspondence_do_not_read_tokens(tmp_path, monkeypatch, version, slot):
    assets, _, prepared, _, helper, _, writer, modules = fixture(tmp_path, monkeypatch, version, slot)
    assert validate_session(json.loads(json.dumps(prepared))) == assets
    manager = modules[sensor.TOKENIZER].TokenizerManager();manager.init_tokenizer_and_processor()
    original = input_obj(modules)
    async def app(scope, receive, send):
        convert = modules[sensor.CHAT].OpenAIServingChat()._convert_to_internal_request
        loop = asyncio.get_running_loop()
        obj, _ = await loop.run_in_executor(None, convert, original, types.SimpleNamespace(scope=scope))
        await loop.run_in_executor(None, convert, original, types.SimpleNamespace(scope=dict(scope)))
        result = await manager._tokenize_one_request(obj)
        assert result.input_ids is original.input_ids
        await send({'type': 'http.response.body', 'body': b'opaque', 'more_body': False})
        return result
    asyncio.run(request(helper, slot, app))
    raw = recording(prepared, writer.events, writer.context)
    _, summary = parse_recording(raw, prepared)
    assert not summary['gaps']
    conversion, = [c for c in summary['calls'] if c['point'].endswith('_convert_to_internal_request')]
    assert conversion['scope_identity_matched'] and conversion['asgi_active_through_call']
    validation, = [c for c in summary['calls'] if c['point'].endswith('_validate_one_request')]
    create, = [c for c in summary['calls'] if c['point'].endswith('_create_tokenized_object')]
    tokenize, = [c for c in summary['calls'] if c['point'].endswith('_tokenize_one_request')]
    assert validation['parent_operation'] == create['parent_operation'] == tokenize['operation']
    assert validation['parent_encloses_call'] is create['parent_encloses_call'] is True
    assert validation['state_before']['input'] == validation['state']['input']
    assert validation['state']['input']['object_hmac_sha256'] == create['state']['input']['object_hmac_sha256']
    assert create['state']['native_request_hmac_sha256'] == validation['state']['native_request_hmac_sha256']
    assert all(c['asgi_active_through_call'] for c in summary['calls'] if c['asgi_invocation_hmac_sha256'])
    assert summary['token_values_observed'] is summary['actual_worker_consumption_verified'] is summary['final_code_identity_verified'] is False
    assert PRIVATE.encode() not in raw and summary['runtime_qualified'] is summary['whole_check_complete'] is False


def test_async_work_outliving_app_cannot_claim_active_request_validation(tmp_path, monkeypatch):
    _, _, prepared, _, helper, _, writer, modules = fixture(tmp_path, monkeypatch)
    async def scenario():
        native = modules[sensor.TOKENIZER];native.GATE, native.ENTERED = asyncio.Event(), asyncio.Event()
        pending = []
        async def app(scope, receive, send):
            pending.append(asyncio.create_task(native.TokenizerManager()._tokenize_one_request(input_obj(modules))))
            await native.ENTERED.wait()
        await request(helper, 'req08', app)
        native.GATE.set();await pending[0]
    asyncio.run(scenario())
    _, summary = parse_recording(recording(prepared, writer.events, writer.context), prepared)
    assert 'native_call_outlived_active_asgi_context' in summary['gaps']
    c, = [c for c in summary['calls'] if c['point'].endswith('_tokenize_one_request')]
    assert c['asgi_active_through_call'] is False
    assert not any(c['point'].endswith('_validate_one_request') for c in summary['calls'])


@pytest.mark.parametrize('error_type', [RuntimeError, asyncio.CancelledError, KeyboardInterrupt])
def test_original_async_exception_identity_and_context_cleanup_are_preserved(tmp_path, monkeypatch, error_type):
    _, _, _, _, helper, _, writer, modules = fixture(tmp_path, monkeypatch)
    error = error_type(PRIVATE);modules[sensor.TOKENIZER].ERROR = error
    async def app(scope, receive, send): return await modules[sensor.TOKENIZER].TokenizerManager()._tokenize_one_request(input_obj(modules))
    with pytest.raises(error_type) as caught: asyncio.run(request(helper, 'req08', app))
    assert caught.value is error and helper._REQUEST.get() is None and sensor._CHAIN.get() is None
    assert PRIVATE not in repr(writer.events)


@pytest.mark.parametrize('damage', ['key', 'slot', 'source', 'token-values', 'code-identity', 'raw-field', 'parent', 'call-end', 'bool-length'])
def test_forged_or_overclaiming_input_wire_is_rejected(tmp_path, monkeypatch, damage):
    _, _, prepared, _, _, _, writer, modules = fixture(tmp_path, monkeypatch)
    modules[sensor.TOKENIZER].TokenizerManager().init_tokenizer_and_processor()
    values = [(r['event'], r['payload']) for r in map(json.loads, recording(prepared, writer.events, writer.context).splitlines())]
    calls = [p for e, p in values if e == 'SG_INPUT_CALL']
    if damage == 'key': values[0][1]['key_sha256'] = '0' * 64
    elif damage == 'slot': values[0][1]['slot'] = 'sup08'
    elif damage == 'source': next(p for e, p in values if e == 'MODULE')['source_sha256'] = '0' * 64
    elif damage == 'token-values': calls[-1]['token_values_observed'] = True
    elif damage == 'code-identity': calls[-1]['final_code_identity_verified'] = True
    elif damage == 'raw-field': calls[-1]['state']['tokens'] = [PRIVATE]
    elif damage == 'parent': calls[0]['parent_operation'] = 1234
    elif damage == 'call-end': calls[-1]['operation'] = 1234
    else: calls[-1]['state']['input'] = {'kind': 'list', 'length': True, 'object_hmac_sha256': 'a' * 64}
    with pytest.raises(ValueError): parse_recording(wire(values), prepared)
