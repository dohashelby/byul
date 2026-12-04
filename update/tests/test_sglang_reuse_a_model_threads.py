"""Exact active scope reuse across the native conversion thread boundary."""
import asyncio
import ast
import hashlib
import importlib.machinery
from pathlib import Path
import threading
import types

import pytest

from guard.adapters import sglang_model_selection_sensor as sensor
from guard.adapters.sglang_model_selection_sources import release
from guard.adapters.sglang_model_selection_recording import parse_recording
from tests.test_sglang_model_selection import fixture, recording, PRIVATE


CONVERT = b'''class OpenAIServingChat:
    def _convert_to_internal_request(self, request, raw_request):
        if self.entered is not None:
            self.entered.set(); self.gate.wait(5)
        if self.error is not None: raise self.error
        return self.selector._resolve_lora_path(request, None)
'''


def converter(tmp_path, monkeypatch, base, observer):
    path = tmp_path / 'serving_chat.py'; path.write_bytes(CONVERT)
    base.SOURCE_SHA[sensor.CHAT] = hashlib.sha256(CONVERT).hexdigest()
    module = types.ModuleType(sensor.CHAT)
    monkeypatch.setitem(sensor.sys.modules, sensor.CHAT, module)
    base.CheckedLoader(sensor.CHAT, importlib.machinery.SourceFileLoader(sensor.CHAT, str(path)), observer).exec_module(module)
    return module.OpenAIServingChat()


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
@pytest.mark.parametrize('same_scope', [True, False])
def test_selector_inside_conversion_thread_binds_only_the_identical_live_scope(tmp_path, monkeypatch, version, same_scope):
    _, _, prepared, base, helper, observer, writer, modules = fixture(tmp_path, monkeypatch, version)
    selected = converter(tmp_path, monkeypatch, base, observer)
    selected.selector = modules[sensor.SELECTOR].OpenAIServingBase()
    selected.selector.tokenizer_manager = types.SimpleNamespace(served_model_name='base')
    selected.entered = selected.gate = selected.error = None
    async def app(scope, receive, send):
        request = types.SimpleNamespace(scope=scope if same_scope else dict(scope))
        value = await asyncio.get_running_loop().run_in_executor(None,
            selected._convert_to_internal_request, 'base:adapter', request)
        assert value == 'adapter'
    async def unused(*args): pytest.fail('unexpected ASGI callback')
    asyncio.run(helper.Middleware(app)({'type': 'http', 'method': 'POST', 'path': '/v1/chat/completions',
        'headers': [(b'x-request-id', b'byul-req05-owned')]}, unused, unused))
    _, summary = parse_recording(recording(prepared, writer.events, writer.context), prepared)
    calls = [c for c in summary['calls'] if c['source_module'] == sensor.SELECTOR]
    assert calls
    assert all((c['asgi_invocation_hmac_sha256'] is not None) is same_scope for c in calls)
    assert all(c['asgi_active_through_call'] is same_scope for c in calls)
    from guard.adapters.sglang_model_selection_control import analyze
    summary['physical_process_binding_verified'] = True
    analysis = analyze({'projection': {'recordings': [{'summary': summary}]}},
        [{'rid_hmac_sha256': summary['asgi'][0]['asgi_request_hmac_sha256']}])
    assert bool(analysis['trials'][0]['frontend_selection_candidates']) is same_scope
    assert analysis['trials'][0]['single_frontend_invocation_observed'] is same_scope
    assert not summary['final_model_identity_verified'] and not summary['principal_identity_verified']
    assert helper._REQUEST.get() is None and PRIVATE not in repr(writer.events)


def test_conversion_return_and_exception_identity_are_preserved(tmp_path, monkeypatch):
    _, _, _, base, helper, observer, _, modules = fixture(tmp_path, monkeypatch)
    selected = converter(tmp_path, monkeypatch, base, observer)
    selected.selector = modules[sensor.SELECTOR].OpenAIServingBase()
    selected.entered = selected.gate = None
    error = selected.error = RuntimeError(PRIVATE)
    with pytest.raises(RuntimeError) as caught:
        selected._convert_to_internal_request('base:adapter', types.SimpleNamespace(scope={}))
    assert caught.value is error and helper._REQUEST.get() is None


def test_selector_outliving_app_does_not_claim_active_invocation(tmp_path, monkeypatch):
    _, _, prepared, _, helper, _, writer, modules = fixture(tmp_path, monkeypatch)
    selected = modules[sensor.SELECTOR].OpenAIServingBase()
    selected.tokenizer_manager = types.SimpleNamespace(served_model_name='base')
    async def scenario():
        pending, entered, gate = [], asyncio.Event(), asyncio.Event()
        async def late():
            entered.set(); await gate.wait()
            return selected._resolve_lora_path('base:adapter', None)
        async def app(scope, receive, send):
            pending.append(asyncio.create_task(late())); await entered.wait()
        async def unused(*args): pytest.fail('unexpected ASGI callback')
        await helper.Middleware(app)({'type': 'http', 'method': 'POST', 'path': '/v1/chat/completions',
            'headers': [(b'x-request-id', b'byul-req05-owned')]}, unused, unused)
        gate.set(); assert await pending[0] == 'adapter'
    asyncio.run(scenario())
    _, summary = parse_recording(recording(prepared, writer.events, writer.context), prepared)
    assert all(c['asgi_invocation_hmac_sha256'] is None and not c['asgi_active_through_call'] for c in summary['calls'])


def test_selector_return_after_app_close_is_retained_but_excluded_from_active_analysis(tmp_path, monkeypatch):
    from guard.adapters.sglang_model_selection_control import analyze
    _, _, prepared, _, helper, observer, writer, _ = fixture(tmp_path, monkeypatch)
    entered, gate = threading.Event(), threading.Event()
    def original(owner, model):
        entered.set(); assert gate.wait(5)
        return model, None
    wrapped = observer.wrap(sensor.SELECTOR, 'OpenAIServingBase._parse_model_parameter', original)
    async def scenario():
        pending = []
        async def app(scope, receive, send):
            # Contextvars are explicitly copied to model work already admitted
            # by the observer. Its return still must see the closed context.
            pending.append(asyncio.create_task(asyncio.to_thread(wrapped, object(), 'base')))
            assert await asyncio.to_thread(entered.wait, 5)
        async def unused(*args): pytest.fail('unexpected ASGI callback')
        await helper.Middleware(app)({'type': 'http', 'method': 'POST', 'path': '/v1/chat/completions',
            'headers': [(b'x-request-id', b'byul-req05-owned')]}, unused, unused)
        gate.set(); assert await pending[0] == ('base', None)
    asyncio.run(scenario())
    _, summary = parse_recording(recording(prepared, writer.events, writer.context), prepared)
    selected, = summary['calls']
    assert selected['asgi_invocation_hmac_sha256'] and selected['asgi_active_through_call'] is False
    assert 'native_call_outlived_active_asgi_context' in summary['gaps']
    summary['physical_process_binding_verified'] = True
    analysis = analyze({'projection': {'recordings': [{'summary': summary}]}},
        [{'rid_hmac_sha256': summary['asgi'][0]['asgi_request_hmac_sha256']}])
    assert analysis['trials'][0]['selector_return_count'] == 0


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_new_model_source_pins_come_from_each_fixed_conversion_source(version):
    sources = release(version)
    fixture_root = Path(__file__).parent / 'fixtures' / ('sglang-' + version)
    for name in ('serving_chat.py', 'serving_completions.py'):
        raw = (fixture_root/name).read_bytes()
        module = 'sglang.srt.entrypoints.openai.'+name[:-3]
        assert sources['sources'][module.replace('.', '/')+'.py'] == {'sha256': hashlib.sha256(raw).hexdigest(), 'size': len(raw)}
        point, = [p for p in sources['points'] if p['module'] == module]
        method = next(n for n in ast.walk(ast.parse(raw)) if isinstance(n, ast.FunctionDef) and n.name == '_convert_to_internal_request')
        assert point['signature_ast'] == ast.dump(method.args)
        assert point['function_ast_sha256'] == hashlib.sha256(ast.dump(method, include_attributes=False).encode()).hexdigest()
        assert point['source_sha256'] == hashlib.sha256(''.join(raw.decode().splitlines(keepends=True)[method.lineno-1:method.end_lineno]).encode()).hexdigest()
