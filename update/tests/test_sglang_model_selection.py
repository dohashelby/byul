"""Native candidate contracts with virtual sinks; no engine or credential use."""
import ast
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

from guard.adapters import sglang_model_selection_sensor as sensor
from guard.adapters.sglang_model_selection_preparation import candidate_session, validate_session
from guard.adapters.sglang_model_selection_recording import parse_recording
from guard.adapters.sglang_model_selection_sources import release, source_profile_for_session
from guard.adapters.sglang_initialization_recording import canonical

ROOT = Path(__file__).resolve().parents[1]
PRIVATE = 'EXAMPLE-private-model-or-credential'
SOURCES = {
    sensor.AUTH: b'''from types import SimpleNamespace
def decide_request_auth(**kwargs):
    if RAISE is not None: raise RAISE
    return SimpleNamespace(allowed=ALLOWED)
def add_api_key_middleware(app,**kwargs):return None
''',
    sensor.IO: b'class GenerateReqInput: pass\nclass EmbeddingReqInput: pass\n',
    sensor.TOKENIZER: b'''class TokenizerManager:
    def _init_req_state(self, obj, request=None): return obj
''',
    sensor.RUNNER: b'''class ModelRunner:
    def forward(self, forward_batch, **kwargs): return forward_batch
''',
}


def fixture(tmp_path, monkeypatch, version='0.5.23', *, bundle=None):
    assets, private, prepared = candidate_session(version) if bundle is None else bundle
    helper = types.ModuleType('_EXAMPLE_private_model_helper')
    helper.__file__ = str(ROOT / 'src/guard/adapters/sglang_request_identity_sensor.py')
    exec(compile(Path(helper.__file__).read_bytes(), helper.__file__, 'exec', dont_inherit=True, optimize=0), vars(helper))
    base = types.ModuleType('_EXAMPLE_model_selection_base')
    base.__file__ = str(ROOT / 'src/guard/adapters/vllm_lifecycle_sensor.py')
    exec(compile(Path(base.__file__).read_bytes(), base.__file__, 'exec', dont_inherit=True, optimize=0), vars(base))
    def dependency(path, digest):
        raw = Path(path).read_bytes()
        assert hashlib.sha256(raw).hexdigest() == digest
        return raw
    helper._dependency = dependency
    sensor.configure(base, release(version), private[sensor.KEY_FILE], helper)
    observer = base.Observer({'session': prepared['session']}, 'a' * 64)
    context = {'pid': os.getpid(), 'start_ticks': 3, 'uid': 1000, 'boot_sha256': 'e' * 64,
        'pid_namespace': 4, 'time_namespace': 5, 'time_offsets_sha256': 'f' * 64}
    class Writer:
        fd, closed = None, False
        def __init__(self): self.events, self.context = [], context
        def write(self, event, payload): self.events.append((event, deepcopy(payload)))
    observer.writer = writer = Writer()
    base._OBSERVER, base.SESSION_SEALED = observer, False
    text = (ROOT / 'tests/fixtures' / ('sglang-' + version) / 'serving_base.py').read_text(encoding='utf-8')
    cls, = [n for n in ast.parse(text).body if isinstance(n, ast.ClassDef) and n.name == 'OpenAIServingBase']
    methods = [ast.get_source_segment(text, n) for n in cls.body if isinstance(n, ast.FunctionDef)
        and n.name in {'_parse_model_parameter', '_resolve_lora_path'}]
    source = 'from typing import Tuple,Optional,Union,List\nclass OpenAIServingBase:\n'
    for method in methods: source += '\n'.join('    ' + l for l in __import__('textwrap').dedent(method).splitlines()) + '\n'
    modules = {}
    for name, raw in {**SOURCES, sensor.SELECTOR: source.encode()}.items():
        path = tmp_path / (name.rsplit('.', 1)[-1] + '.py');path.write_bytes(raw)
        base.SOURCE_SHA[name] = sha(raw)
        m = types.ModuleType(name);m.RAISE, m.ALLOWED = None, True
        monkeypatch.setitem(sys.modules, name, m)
        base.CheckedLoader(name, importlib.machinery.SourceFileLoader(name, str(path)), observer).exec_module(m)
        modules[name] = m
    return assets, private, prepared, base, helper, observer, writer, modules


def sha(raw): return hashlib.sha256(raw).hexdigest()


def recording(prepared, events, context):
    row = release(prepared['version'])
    start = {'schema': sensor.SCHEMA, 'profile': sensor.PROFILE, 'commit': row['source_commit'], 'session': prepared['session'],
        'settings_sha256': prepared['assets']['model-selection-settings.json']['sha256'],
        'sensor_sha256': prepared['assets']['guard_model_selection_sensor.py']['sha256'], 'context': context,
        'producer_authenticated': False, 'key_sha256': prepared['private_files'][sensor.KEY_FILE]['sha256'],
        'catalog_sha256': sensor.CATALOG_SHA256}
    values = [('START', start), *deepcopy(events), ('END', {'reason': 'SEALED'})]
    for event, p in values:
        if event == 'MODULE' and p.get('verified'):
            p['source_sha256'] = row['sources'][p['module'].replace('.', '/') + '.py']['sha256']
    return wire(values)


def wire(values):
    previous, rows = '0' * 64, []
    for seq, (event, p) in enumerate(values):
        raw = canonical({'seq': seq, 'event': event, 'payload': p, 'previous_sha256': previous, 'monotonic_ns': seq + 100})
        rows.append(raw);previous = sha(raw)
    return b''.join(rows)


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_exact_tag_model_name_parsing_keeps_auth_and_worker_meanings_separate(tmp_path, monkeypatch, version):
    assets, private, prepared, base, helper, _, writer, modules = fixture(tmp_path, monkeypatch, version)
    assert validate_session(json.loads(json.dumps(prepared))) == assets
    selector = modules[sensor.SELECTOR].OpenAIServingBase()
    selector.tokenizer_manager = types.SimpleNamespace(served_model_name='s3://owned/model')
    assert selector._parse_model_parameter('s3://owned/model') == (('s3', '//owned/model') if version == '0.5.22' else ('s3://owned/model', None))
    assert selector._resolve_lora_path('base:adapter', PRIVATE) == 'adapter'
    class Secret:
        def __str__(self): pytest.fail('observer converted secret')
        def __repr__(self): pytest.fail('observer represented secret')
    async def app(scope, receive, send):
        assert modules[sensor.AUTH].decide_request_auth(authorization_header=Secret(), api_key=Secret(), admin_api_key=Secret()).allowed is True
        assert selector._parse_model_parameter('base:adapter') == ('base', 'adapter')
        obj = modules[sensor.IO].GenerateReqInput();obj.rid = PRIVATE;obj.is_single = True;obj.input_ids = Secret()
        assert modules[sensor.TOKENIZER].TokenizerManager()._init_req_state(obj, types.SimpleNamespace(scope=scope)) is obj
        await send({'type': 'http.response.body', 'body': b'opaque', 'more_body': False})
    async def receive(): return {'type': 'http.request', 'body': b'opaque'}
    async def send(message): pass
    asyncio.run(helper.Middleware(app)({'type': 'http', 'method': 'POST', 'path': '/v1/chat/completions',
        'headers': [(b'x-request-id', b'byul-req05-model-' + b'a' * 32 + b'-before')]}, receive, send))
    runner = modules[sensor.RUNNER].ModelRunner()
    runner.model_config = types.SimpleNamespace(model_path=PRIVATE);runner.tp_rank = runner.pp_rank = 0
    opaque = Secret();assert runner.forward(opaque) is opaque
    raw = recording(prepared, writer.events, writer.context)
    _, summary = parse_recording(raw, prepared)
    assert not summary['gaps'] and len(summary['calls']) >= 7
    assignment, = [c for c in summary['calls'] if c['source_module'] == sensor.TOKENIZER]
    auth, = [c for c in summary['calls'] if c['source_module'] == sensor.AUTH]
    forward, = [c for c in summary['calls'] if c['source_module'] == sensor.RUNNER]
    assert assignment['assignment_scope_matched'] is True and assignment['asgi_invocation_hmac_sha256'] == auth['asgi_invocation_hmac_sha256']
    assert auth['auth_allowed'] is True and forward['asgi_invocation_hmac_sha256'] is None
    assert forward['configured_model_hmac_sha256'] and forward['worker_request_lineage_verified'] is False
    assert PRIVATE.encode() not in raw and all(c['final_model_identity_verified'] is False for c in summary['calls'])
    assert summary['runtime_qualified'] is summary['gpu_execution'] is summary['whole_check_complete'] is False


@pytest.mark.parametrize('error_type', [RuntimeError, KeyboardInterrupt])
def test_original_exception_identity_and_bad_source_are_preserved(tmp_path, monkeypatch, error_type):
    _, _, _, base, _, observer, writer, modules = fixture(tmp_path, monkeypatch)
    error = error_type(PRIVATE);modules[sensor.AUTH].RAISE = error
    with pytest.raises(error_type) as caught: modules[sensor.AUTH].decide_request_auth()
    assert caught.value is error
    observer.emit('MODULE', {'module': sensor.AUTH, 'verified': False})
    assert sensor.AUTH not in observer.modules
    assert PRIVATE not in repr(writer.events)


@pytest.mark.parametrize('damage', ['raw-secret', 'qualified', 'session', 'key', 'source', 'operation', 'auth-shape', 'late-context'])
def test_foreign_or_overclaiming_closed_wire_is_rejected(tmp_path, monkeypatch, damage):
    _, _, prepared, _, helper, _, writer, modules = fixture(tmp_path, monkeypatch)
    modules[sensor.AUTH].decide_request_auth()
    raw = recording(prepared, writer.events, writer.context)
    values = [(r['event'], r['payload']) for r in map(json.loads, raw.splitlines())]
    calls = [p for e, p in values if e == 'SG_MODEL_CALL']
    if damage == 'raw-secret': calls[-1]['credential'] = PRIVATE
    elif damage == 'qualified': calls[-1]['final_model_identity_verified'] = True
    elif damage == 'session': values[0][1]['session'] = '0' * 32
    elif damage == 'key': values[0][1]['key_sha256'] = '0' * 64
    elif damage == 'source': next(p for e, p in values if e == 'MODULE')['source_sha256'] = '0' * 64
    elif damage == 'operation': calls[-1]['operation'] += 1
    elif damage == 'auth-shape': calls[-1]['auth_allowed'] = 1
    else:
        for p in calls: p['asgi_invocation_hmac_sha256'] = '1' * 64
    with pytest.raises(ValueError): parse_recording(wire(values), prepared)


def test_properties_and_unbounded_or_invalid_model_values_remain_unobserved(tmp_path, monkeypatch):
    _, private, _, _, helper, _, _, modules = fixture(tmp_path, monkeypatch)
    class Owner:
        @property
        def model_config(self): pytest.fail('property executed')
    original = modules[sensor.RUNNER].ModelRunner.forward
    value = object();assert original(Owner(), value) is value
    _, key, _ = helper.decode_key(private[sensor.KEY_FILE])
    for bad in ([''], [object()], 'x' * 4097, object()): assert sensor.selected(key, 'model', bad)['kind'] == 'unknown'


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
@pytest.mark.parametrize('closed', [(), ('req05',)])
def test_all_observers_share_single_source_execution_and_independent_model_seal(tmp_path, monkeypatch, version, closed):
    from tests.test_sglang_combined_bootstrap import fixture as combined, loaded, IO_SOURCE, TM_SOURCE, HTTP_SOURCE, IO, TM
    module, assets, private, receipt, bases, writers, _ = combined(monkeypatch, version, closed=closed,
        include_model_selection=True, include_usage_network=True, include_log_integrity=True, include_initialization=True,
        initialization_delay={'stage': 'model-load', 'tp_rank': 0, 'pp_rank': 0, 'max_hold_ms': 100})
    module.install();module.install()
    assert len(bases) == 12 and len(assets) == 32 and len(private) == 9
    loaded(monkeypatch, module, tmp_path, IO, IO_SOURCE, bases)
    loaded(monkeypatch, module, tmp_path, TM, TM_SOURCE, bases)
    http = loaded(monkeypatch, module, tmp_path, module.HTTP_MODULE, HTTP_SOURCE, bases)
    # Three ordinary identities plus LIF-07, then the independent REQ-05.
    assert len(http.app.user_middleware) == (5 if not closed else 4)
    profile = source_profile_for_session(version, receipt)
    for name in ('sglang/srt/utils/auth.py', 'sglang/srt/entrypoints/openai/serving_base.py'):
        assert name in profile['groups']['model_selection']
    assert compile(profile['inventory_script'], 'candidate-reader', 'exec')


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_model_extension_preserves_engine_logging_secret_boundary(tmp_path, monkeypatch, version):
    from tests.test_sglang_combined_bootstrap import fixture as combined, loaded
    from tests.test_sglang_initialization_combined import ENGINE
    module, _, _, _, bases, _, _ = combined(monkeypatch, version,
        include_model_selection=True, include_usage_network=True, include_log_integrity=True, include_initialization=True,
        initialization_delay={'stage': 'model-load', 'tp_rank': 0, 'pp_rank': 0, 'max_hold_ms': 100})
    module.install()
    engine = loaded(monkeypatch, module, tmp_path, module.ENGINE_MODULE, ENGINE, bases)
    args = types.SimpleNamespace(api_key=PRIVATE, admin_api_key=PRIVATE, watermark_config=PRIVATE)
    assert engine._server_args_for_logging(args) == {'served_model_name': 'EXAMPLE-model'}
    assert args.api_key == args.admin_api_key == args.watermark_config == PRIVATE
