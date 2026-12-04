"""EXAMPLE one-boot wiring with real private wrappers and mocked Linux sinks."""
import asyncio
from copy import deepcopy
import hashlib
import importlib.machinery
import json
from pathlib import Path
import runpy
import sys
import os
import stat
import types

import pytest

from guard.adapters import sglang_profiler_sensor
from guard.adapters.sglang_sealed_session import activate_source_only
from guard.adapters.sglang_combined_preparation import candidate_session, validate_session, asset_inventory_profile, SLOTS
from guard.adapters.sglang_serving_sources import source_profile

ROOT = Path(__file__).resolve().parents[1]
IO = 'sglang.srt.managers.io_struct'
TM = 'sglang.srt.managers.tokenizer_manager'
IO_SOURCE = b'class GenerateReqInput: pass\nclass EmbeddingReqInput: pass\n'
TM_SOURCE = b'''CALLS = 0
class TokenizerManager:
    def __init__(self): self.rid_to_state = {}
    def _init_req_state(self, obj, request=None):
        global CALLS
        CALLS += 1
        self.rid_to_state[obj.rid] = object()
        return obj
'''
HTTP_SOURCE = b'''from types import SimpleNamespace
class App:
    def __init__(self):
        self.middleware_stack = None
        self.user_middleware = []
    def add_middleware(self, cls): self.user_middleware.insert(0, SimpleNamespace(cls=cls))
app = App()
'''


class Writer:
    def __init__(self):
        self.closed, self.fd, self.events = False, None, []
    def write(self, event, payload):
        if not self.closed: self.events.append((event, payload))
    def close(self, reason):
        self.write('END', {'reason': reason})
        self.closed = True


def fixture(monkeypatch, version, *, closed=(), include_log_integrity=False, include_initialization=False, initialization_delay=None, include_usage_network=False, include_model_selection=False, include_input_path=False, include_request_flow=False, include_scheduler_flow=False, include_cuda_graph=False, include_stored_responses=False, include_audit_auth=False):
    assets, private, receipt = candidate_session(version, include_log_integrity=include_log_integrity,
        include_initialization=include_initialization, initialization_delay=initialization_delay,
        include_usage_network=include_usage_network, include_model_selection=include_model_selection, include_input_path=include_input_path, include_request_flow=include_request_flow, include_scheduler_flow=include_scheduler_flow, include_cuda_graph=include_cuda_graph, include_stored_responses=include_stored_responses, include_audit_auth=include_audit_auth)
    module = types.ModuleType('_EXAMPLE_combined_bootstrap')
    exec(compile(assets['combined-bootstrap.py'], 'EXAMPLE-combined-bootstrap.py', 'exec'), vars(module))
    monkeypatch.setattr(sys, 'meta_path', list(sys.meta_path))
    monkeypatch.setattr(module.importlib.metadata, 'version', lambda name: version)
    release = source_profile(version)
    bases, writers = [], {}

    def base():
        result = types.ModuleType('_EXAMPLE_private_base8')
        result.__file__ = str(ROOT / 'src/guard/adapters/vllm_lifecycle_sensor.py')
        exec(compile(assets['guard_lifecycle_base.py'], result.__file__, 'exec', dont_inherit=True, optimize=0), vars(result))
        return result

    def dependency(path, expected):
        raw = Path(path).read_bytes()
        assert hashlib.sha256(raw).hexdigest() == expected
        return raw

    def attach(result, session, name):
        if name in closed:
            activate_source_only(result, {'session': session}, 'b' * 64)
        else:
            result.SESSION_SEALED = False
            result._OBSERVER = result.Observer({'session': session}, 'b' * 64)
            result._OBSERVER.writer = writers[name] = Writer()
            sys.meta_path.insert(0, result.Finder(result._OBSERVER))
        bases.append(result)

    core = types.SimpleNamespace(_INSTALLED=False, _OBSERVER_NAME='_EXAMPLE_profiler_observer',
        _PRIVACY_NAME='_EXAMPLE_combined_privacy', PRIVACY_SOURCES={
            module: release['sources'][module.replace('.', '/') + '.py']['sha256'] for module in (
                'sglang.srt.entrypoints.engine', 'sglang.srt.server_args')})
    privacy = types.ModuleType(core._PRIVACY_NAME)
    privacy.__file__ = '/guard-lifecycle/guard_private_args_base.py'
    exec(compile(assets['guard_private_args_base.py'], privacy.__file__, 'exec'), vars(privacy))
    monkeypatch.setitem(sys.modules, core._PRIVACY_NAME, privacy)

    def verified(path, digest, maximum=1048576):
        raw = assets[Path(path).name]
        if hashlib.sha256(raw).hexdigest() != digest:
            raise RuntimeError('EXAMPLE_ASSET_CHANGED')
        return raw

    def install_profiler(*, allow_sealed=False):
        assert allow_sealed is True
        result = base()
        monkeypatch.setattr(sglang_profiler_sensor, '_artifact', dependency)
        result = sglang_profiler_sensor.configure(result, release)
        attach(result, receipt['profiler']['session'], 'profiler')
        observer = types.SimpleNamespace(
            _BASE=result,
            sglang_reuse_b_dispatch_probe=sglang_profiler_sensor.sglang_reuse_b_dispatch_probe,
        )
        monkeypatch.setitem(sys.modules, core._OBSERVER_NAME, observer)
        core._INSTALLED = True

    def private_module(name, filename, raw):
        assert filename in {'guard_request_identity_sensor.py', 'guard_request_flow_sensor.py', 'guard_scheduler_flow_sensor.py', 'guard_graph_sensor.py', 'guard_stored_response_sensor.py', 'guard_audit_auth_sensor.py', 'guard_log_integrity_sensor.py',
                            'guard_initialization_sensor.py', 'guard_initialization_actuator.py', 'guard_usage_network_sensor.py', 'guard_model_selection_sensor.py', 'guard_input_path_sensor.py'}
        assert raw == assets[filename]
        sensor = types.ModuleType(name)
        local = {'guard_log_integrity_sensor.py': 'sglang_log_integrity_sensor.py',
                 'guard_request_flow_sensor.py': 'sglang_request_flow_sensor.py',
                 'guard_scheduler_flow_sensor.py': 'sglang_scheduler_flow_sensor.py',
                 'guard_graph_sensor.py':'sglang_graph_sensor.py',
                 'guard_stored_response_sensor.py':'sglang_response_sensor.py',
                 'guard_audit_auth_sensor.py':'sglang_audit_auth_sensor.py',
                 'guard_input_path_sensor.py': 'sglang_input_path_sensor.py',
                 'guard_model_selection_sensor.py': 'sglang_model_selection_sensor.py',
                 'guard_usage_network_sensor.py': 'sglang_usage_network_sensor.py',
                 'guard_initialization_actuator.py': 'sglang_initialization_actuator.py',
                 'guard_initialization_sensor.py': 'sglang_initialization_sensor.py',
                 'guard_request_identity_sensor.py': 'sglang_request_identity_sensor.py'}[filename]
        sensor.__file__ = str(ROOT / 'src/guard/adapters' / local)
        exec(compile(raw, sensor.__file__, 'exec', dont_inherit=True, optimize=0), vars(sensor))
        monkeypatch.setitem(sys.modules, name, sensor)
        sensor._dependency = dependency
        if filename in {'guard_request_flow_sensor.py', 'guard_scheduler_flow_sensor.py'}:
            return sensor

        if filename == 'guard_audit_auth_sensor.py':
            def install_audit(*,slot,expected_key_sha256,expected_model_sensor_sha256,helper,model_sensor,allow_sealed=False):
                assert allow_sealed is True
                from guard.adapters.sglang_audit_auth_preparation import release as audit_release
                key=private[sensor.paths(slot)[1]]
                assert hashlib.sha256(key).hexdigest()==expected_key_sha256
                assert hashlib.sha256(assets['guard_model_selection_sensor.py']).hexdigest()==expected_model_sensor_sha256
                result=sensor.configure(base(),audit_release(version),key,helper,model_sensor,slot)
                attach(result,receipt['audit_auth'][slot]['session'],slot)
                sensor._BASE,sensor.Middleware=result,helper.Middleware
                return True
            sensor.install=install_audit
            return sensor
        if filename == 'guard_stored_response_sensor.py':
            def install_response(*,expected_key_sha256,allow_sealed=False):
                assert allow_sealed is True
                from guard.adapters.sglang_response_preparation import release as response_release
                key=private['responses-key.json']
                assert hashlib.sha256(key).hexdigest()==expected_key_sha256
                sensor._artifact=lambda path,expected,**kwargs:dependency(path,expected)
                result=sensor.configure(base(),response_release(version),key)
                attach(result,receipt['stored_responses']['session'],'responses')
                sensor._BASE=result
                return True
            sensor.install=install_response
            return sensor
        if filename == 'guard_graph_sensor.py':
            def install_graph(*,allow_sealed=False):
                assert allow_sealed is True
                from guard.adapters.sglang_graph_preparation import release as graph_release
                sensor._artifact=dependency
                result=sensor.configure(base(),graph_release(version))
                attach(result,receipt['cuda_graph']['session'],'graph')
                sensor._BASE=result
                return True
            sensor.install=install_graph
            return sensor
        if filename == 'guard_input_path_sensor.py':
            def install_input(*, slot, expected_key_sha256, helper, allow_sealed=False):
                from guard.adapters.sglang_input_path_sources import release as input_release
                assert allow_sealed is True
                key = private[sensor.session_paths(slot)[1]]
                assert hashlib.sha256(key).hexdigest() == expected_key_sha256
                result = sensor.configure(base(), input_release(version), key, slot, helper)
                attach(result, receipt['input_path'][slot]['session'], slot)
                sensor._BASE, sensor.Middleware = result, helper.Middleware
                return True
            sensor.install = install_input
            return sensor
        if filename == 'guard_model_selection_sensor.py':
            def install_model(*, expected_key_sha256, helper, allow_sealed=False, expected_code_probe_sha256=None):
                from guard.adapters.sglang_model_selection_sources import release as model_release
                assert allow_sealed is True
                assert expected_code_probe_sha256 == hashlib.sha256(assets['guard_input_path_sensor.py']).hexdigest()
                key = private['model-selection-key.json']
                assert hashlib.sha256(key).hexdigest() == expected_key_sha256
                result = sensor.configure(base(), model_release(version), key, helper)
                attach(result, receipt['model_selection']['session'], 'req05')
                sensor._BASE, sensor.Middleware = result, helper.Middleware
                return True
            sensor.install = install_model
            return sensor
        if filename == 'guard_usage_network_sensor.py':
            def install_usage(*, slot, expected_key_sha256, helper, allow_sealed=False):
                from guard.adapters.sglang_usage_network_sources import source_profile as usage_sources
                assert allow_sealed is True
                _, filename = sensor.session_paths(slot)
                assert hashlib.sha256(private[filename]).hexdigest() == expected_key_sha256
                result = sensor.configure(base(), usage_sources(version), private[filename], slot, helper)
                attach(result, receipt['usage_network'][slot]['session'], 'usage-' + slot)
                sensor._BASE = result
                # Virtual sink test does not install an irreversible host audit hook.
                sensor._AUDIT_CALLBACK = None if result.SESSION_SEALED else result._OBSERVER.audit_callback
                return True
            sensor.install = install_usage
            return sensor

        if filename == 'guard_initialization_actuator.py':
            def install_delay(*, helper, initialization_sensor, expected_plan_sha256, allow_sealed=False):
                assert allow_sealed is True
                plan = receipt['initialization']['delay']
                assert expected_plan_sha256 == hashlib.sha256(assets['initialization-delay-plan.json']).hexdigest()
                result = sensor.configure(base(), release, plan, initialization_sensor, helper)
                attach(result, plan['session'], 'delay')
                sensor._BASE = result
                return True
            sensor.install = install_delay
            return sensor

        if filename == 'guard_initialization_sensor.py':
            def install_init(*, helper, allow_sealed=False):
                assert allow_sealed is True
                result = sensor.configure(base(), release, helper)
                attach(result, receipt['initialization']['session'], 'init')
                sensor._BASE = result
                return True
            sensor.install = install_init
            return sensor

        if filename == 'guard_log_integrity_sensor.py':
            def install_log(*, expected_key_sha256, helper, allow_sealed=False):
                assert allow_sealed is True
                key = private['log-integrity-key.json']
                assert hashlib.sha256(key).hexdigest() == expected_key_sha256
                result = sensor.configure(base(), release, key, helper)
                attach(result, receipt['log_integrity']['session'], 'obs09')
                sensor._BASE = result
                return True
            sensor.install = install_log
            return sensor

        def install(path, *, slot, expected_key_sha256, allow_sealed=False, flow_module=None, scheduler_module=None,
                    scheduler_copy_dispatch_probe=None, scheduler_copy_dispatch_source_sha256=None):
            assert allow_sealed is True
            allowed_slots = set(SLOTS) | ({'lif07'} if include_initialization else set())
            assert slot in allowed_slots and path == sensor.session_paths(slot)[0]
            key = private[sensor.session_paths(slot)[1]]
            assert hashlib.sha256(key).hexdigest() == expected_key_sha256
            from guard.adapters.sglang_scheduler_flow_sources import release as scheduler_release
            result = sensor.configure(base(), release, key, slot=slot, flow_module=flow_module,
                scheduler_module=scheduler_module, scheduler_release=scheduler_release(version) if scheduler_module else None,
                scheduler_copy_dispatch_probe=scheduler_copy_dispatch_probe,
                scheduler_copy_dispatch_source_sha256=scheduler_copy_dispatch_source_sha256)
            selected = receipt['initialization']['admission'] if slot == 'lif07' else receipt['request_identity'][slot]
            attach(result, selected['session'], slot)
            sensor._BASE = result
            return True

        sensor.install = install
        return sensor

    core.verified_bytes, core._private_module, core.install = verified, private_module, install_profiler
    monkeypatch.setattr(module, '_profiler', lambda: core)
    monkeypatch.setenv('PYTHONPATH', str(module.ROOT))
    return module, assets, private, receipt, bases, writers, core


def loaded(monkeypatch, module, tmp_path, fullname, raw, bases, *, mismatch=False):
    path = tmp_path / (fullname.rsplit('.', 1)[-1] + '.py')
    path.write_bytes(raw)
    # Match the installed finder, whose delegate order can differ from private
    # observer construction order (notably actuator before outer observation).
    selected = module._FINDER.bases if module._FINDER is not None else bases
    delegates = [base for base in selected if fullname in base.SOURCE_SHA]
    for base in delegates:
        base.SOURCE_SHA[fullname] = '0' * 64 if mismatch else hashlib.sha256(raw).hexdigest()
    if fullname == module.ENGINE_MODULE:
        module._profiler().PRIVACY_SOURCES[fullname] = hashlib.sha256(raw).hexdigest()
    native = importlib.machinery.SourceFileLoader(fullname, str(path))
    target = types.ModuleType(fullname)
    monkeypatch.setitem(sys.modules, fullname, target)
    module.SharedLoader(fullname, native, delegates).exec_module(target)
    return target


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_one_exec_all_wrappers_separate_keys_prefixes_and_seals(monkeypatch, tmp_path, version):
    module, assets, private, receipt, bases, writers, core = fixture(monkeypatch, version)
    original = list(sys.meta_path)
    module.install()
    assert len(bases) == 4 and len(private) == 3
    assert sys.meta_path[1:] == original and sys.meta_path[0] is module._FINDER
    assert not any(type(entry) is base.Finder for base in bases for entry in sys.meta_path)
    module.install()
    assert len(bases) == 4
    io = loaded(monkeypatch, module, tmp_path, IO, IO_SOURCE, bases)
    tm = loaded(monkeypatch, module, tmp_path, TM, TM_SOURCE, bases)
    http = loaded(monkeypatch, module, tmp_path, module.HTTP_MODULE, HTTP_SOURCE, bases)
    assert module._APP_READY and len(http.app.user_middleware) == 3
    assert all(base._OBSERVER.modules[TM]['source_sha256'] == hashlib.sha256(TM_SOURCE).hexdigest() for base in bases[1:])
    manager = tm.TokenizerManager()
    native_results = []

    async def native(scope, receive, send):
        obj = io.GenerateReqInput()
        obj.rid = 'EXAMPLE-private-native-' + str(len(native_results))
        assert manager._init_req_state(obj, types.SimpleNamespace(scope=scope)) is obj
        native_results.append(obj)
        return obj

    chain = native
    for entry in reversed(http.app.user_middleware): chain = entry.cls(chain)
    async def unused(*args): pytest.fail('extra ASGI callback')
    def request(slot):
        scope = {'type': 'http', 'method': 'POST', 'path': '/v1/completions',
                 'headers': [(b'x-request-id', ('byul-' + slot + '-same').encode())]}
        return asyncio.run(chain(scope, unused, unused))

    request('lif10')
    assert [len([p for e, p in writers[slot].events if e == 'SG_ASSIGNMENT' and p['phase'] == 'RETURN']) for slot in SLOTS] == [1, 0, 0]
    bases[1]._OBSERVER.close()
    sealed_rows = list(writers['lif10'].events)
    request('lif10')  # native continues after this observer's seal
    request('lif12')
    request('req12')
    request('req12')
    assert tm.CALLS == 5 and len(native_results) == 5
    assert writers['lif10'].closed and writers['lif10'].events == sealed_rows
    assert not writers['lif12'].closed and not writers['req12'].closed
    req_rows = [p for e, p in writers['req12'].events if e == 'SG_ASSIGNMENT' and p['phase'] == 'RETURN']
    assert len(req_rows) == 2 and all(p['scope_identity_matched'] for p in req_rows)
    assert len({p['asgi_request_hmac_sha256'] for p in req_rows}) == 1
    assert len({p['asgi_invocation_hmac_sha256'] for p in req_rows}) == 2
    assert 'EXAMPLE-private-native-' not in repr([w.events for w in writers.values()])
    assert receipt['runtime_qualified'] is False and receipt['whole_check_complete'] is False


@pytest.mark.parametrize('mode', ['source', 'missing-method', 'code'])
def test_unqualified_shared_module_never_installs_a_partial_hook(monkeypatch, tmp_path, mode):
    module, _, _, _, bases, writers, _ = fixture(monkeypatch, '0.5.23')
    module.install()
    raw = TM_SOURCE.replace(b'def _init_req_state(', b'def untouched(') if mode == 'missing-method' else TM_SOURCE
    if mode == 'code':
        monkeypatch.setattr(importlib.machinery.SourceFileLoader, 'get_code', lambda loader, name:
            compile(raw + b'\nEXAMPLE_CODE_CHANGED = True\n', str(tmp_path / 'tokenizer_manager.py'), 'exec'))
    target = loaded(monkeypatch, module, tmp_path, TM, raw, bases, mismatch=mode == 'source')
    method = target.TokenizerManager.untouched if mode == 'missing-method' else target.TokenizerManager._init_req_state
    assert not hasattr(method, '__wrapped__')
    for slot in SLOTS:
        assert writers[slot].events[-1] == ('MODULE', {'module': TM, 'verified': False})


def test_http_unverified_or_started_app_stops_explicit_bootstrap(monkeypatch, tmp_path):
    module, _, _, _, bases, _, _ = fixture(monkeypatch, '0.5.23')
    module.install()
    with pytest.raises(RuntimeError, match='ASGI_INSTALL_UNAVAILABLE'):
        loaded(monkeypatch, module, tmp_path, module.HTTP_MODULE, HTTP_SOURCE, bases, mismatch=True)
    loaded(monkeypatch, module, tmp_path, module.HTTP_MODULE, HTTP_SOURCE, bases)
    assert module._APP_READY
    raw = HTTP_SOURCE + b'\napp.middleware_stack = object()\n'
    with pytest.raises(RuntimeError, match='ASGI_INSTALL_UNAVAILABLE'):
        loaded(monkeypatch, module, tmp_path, module.HTTP_MODULE, raw, bases)
    assert module._APP_READY is False


def test_pin_conflict_or_failed_private_install_never_enters_engine(monkeypatch):
    module, _, _, _, bases, _, core = fixture(monkeypatch, '0.5.23')
    monkeypatch.setattr(runpy, 'run_module', lambda *a, **k: pytest.fail('native engine entry'))
    original = core._private_module
    def unavailable(name, filename, raw):
        sensor = original(name, filename, raw)
        sensor.install = lambda *a, **k: False
        return sensor
    core._private_module = unavailable
    with pytest.raises(RuntimeError, match='REQUEST_OBSERVER_UNAVAILABLE'):
        module.launch([])
    assert module._INSTALLED is False
    other = types.SimpleNamespace(SOURCE_SHA={next(iter(bases[0].SOURCE_SHA)): '0' * 64})
    with pytest.raises(RuntimeError, match='SOURCE_PIN_CONFLICT'):
        module.SharedFinder([bases[0], other])


def test_explicit_launch_preserves_arguments_results_and_native_exception(monkeypatch):
    module, assets, _, _, bases, _, _ = fixture(monkeypatch, '0.5.22')
    old, result = sys.argv, object()
    def native(name, **kwargs):
        assert module._INSTALLED and len(bases) == 4
        assert name == 'sglang.launch_server' and sys.argv == [name, '--port', '30000']
        assert kwargs == {'run_name': '__main__', 'alter_sys': True}
        return result
    monkeypatch.setattr(runpy, 'run_module', native)
    assert module.launch(['--port', '30000']) is result and sys.argv is old
    error = RuntimeError('EXAMPLE-private-native-error')
    monkeypatch.setattr(runpy, 'run_module', lambda *a, **k: (_ for _ in ()).throw(error))
    with pytest.raises(RuntimeError) as caught: module.launch([])
    assert caught.value is error and sys.argv is old
    assets['guard_request_identity_sensor.py'] += b'\n# changed\n'
    with pytest.raises(RuntimeError, match='ASSET_CHANGED'): module.install()


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_combined_public_assets_have_no_key_bytes_and_receipt_rebuilds(version):
    assets, private, receipt = candidate_session(version)
    assert validate_session(receipt) == assets and len(assets) == 15
    assert receipt['launch_command'] == ['python3', '/guard-lifecycle/combined-launch.py']
    sessions = [receipt['profiler']['session'], *(r['session'] for r in receipt['request_identity'].values())]
    assert len(set(sessions)) == 4
    reloaded = json.loads(json.dumps(receipt, sort_keys=True))
    assert asset_inventory_profile(receipt)['reader'] == asset_inventory_profile(reloaded)['reader']
    for filename, raw in private.items():
        assert filename not in assets and filename not in receipt['assets']
        key = json.loads(raw)['key_hex']
        assert key not in json.dumps(receipt) and all(key.encode() not in value for value in assets.values())
    for name, raw in assets.items():
        if name.endswith('.py'): compile(raw, name, 'exec')


@pytest.mark.parametrize('change', ['same-session', 'key-as-public', 'source-sha', 'future', 'native-qualified'])
def test_invalid_combined_receipt_is_rejected(change):
    _, _, receipt = candidate_session('0.5.23')
    if change == 'same-session': receipt['request_identity']['lif12'] = deepcopy(receipt['request_identity']['lif10'])
    if change == 'key-as-public': receipt['assets'].update(receipt['private_files'])
    if change == 'source-sha': receipt['assets']['combined-bootstrap.py']['sha256'] = '0' * 64
    if change == 'future': receipt['version'] = 'future'
    if change == 'native-qualified': receipt['runtime_qualified'] = True
    with pytest.raises(ValueError, match='SESSION_UNVERIFIED'): validate_session(receipt)


def test_private_output_requires_linux_and_never_overwrites_existing_directory(tmp_path, capsys):
    from tools.sglang_campaign import main
    destination = tmp_path / 'private-session'
    args = ['combined-session', '--version', '0.5.23', '--out', str(destination)]
    if os.name != 'posix':
        with pytest.raises(ValueError, match='PRIVATE_LINUX_OUTPUT_REQUIRED'): main(args)
        assert not destination.exists() and capsys.readouterr().out == ''
        return
    main(args)
    result = json.loads(capsys.readouterr().out)
    receipt = json.loads((destination / 'candidate-session.json').read_bytes())
    assert result['private_file_count'] == 3 and result['runtime_qualified'] is False
    assert stat.S_IMODE(destination.stat().st_mode) == 0o700
    assets = validate_session(receipt)
    for name, raw in assets.items(): assert (destination / name).read_bytes() == raw
    for name, metadata in receipt['private_files'].items():
        path = destination / name
        assert stat.S_IMODE(path.stat().st_mode) == 0o600 and path.stat().st_uid == os.geteuid()
        assert hashlib.sha256(path.read_bytes()).hexdigest() == metadata['sha256']
    before = {p.name: p.read_bytes() for p in destination.iterdir()}
    with pytest.raises(SystemExit, match='OUTPUT_EXISTS'): main(args)
    assert {p.name: p.read_bytes() for p in destination.iterdir()} == before


@pytest.mark.parametrize('version,mask', [(v, n) for v in ('0.5.22', '0.5.23') for n in range(16)])
def test_fresh_child_with_any_presealed_session_combination_preserves_active_observers(monkeypatch, tmp_path, version, mask):
    names = ('profiler', *SLOTS)
    closed = {name for index, name in enumerate(names) if mask & (1 << index)}
    module, assets, private, receipt, bases, writers, core = fixture(monkeypatch, version, closed=closed)
    module.install()
    assert len(bases) == 4 and set(writers) == set(names) - closed
    assert [base.SESSION_SEALED for base in bases] == [name in closed for name in names]
    io = loaded(monkeypatch, module, tmp_path, IO, IO_SOURCE, bases)
    tm = loaded(monkeypatch, module, tmp_path, TM, TM_SOURCE, bases)
    http = loaded(monkeypatch, module, tmp_path, module.HTTP_MODULE, HTTP_SOURCE, bases)
    assert module._APP_READY and len(http.app.user_middleware) == len(set(SLOTS) - closed)
    manager = tm.TokenizerManager()
    async def native(scope, receive, send):
        obj = io.GenerateReqInput()
        obj.rid = 'EXAMPLE-private-native-' + str(tm.CALLS)
        manager._init_req_state(obj, types.SimpleNamespace(scope=scope))
        return obj
    chain = native
    for entry in reversed(http.app.user_middleware): chain = entry.cls(chain)
    async def unused(*args): pytest.fail('unexpected receive/send')
    for slot in SLOTS:
        scope = {'type': 'http', 'method': 'POST', 'path': '/v1/completions',
                 'headers': [(b'x-request-id', ('byul-' + slot + '-EXAMPLE').encode())]}
        asyncio.run(chain(scope, unused, unused))
    assert tm.CALLS == 3
    for name, base in zip(names, bases, strict=True):
        if name in closed:
            assert base._OBSERVER.writer is None and base._OBSERVER.modules
        elif name != 'profiler':
            rows = [p for e, p in writers[name].events if e == 'SG_ASSIGNMENT' and p['phase'] == 'RETURN']
            assert len(rows) == 1 and rows[0]['scope_identity_matched']
    module.install()
    assert len(bases) == 4  # No new writers on idempotent explicit launch.
