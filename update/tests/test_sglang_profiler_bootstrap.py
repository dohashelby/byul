"""EXAMPLE startup contracts; no SGLang import, server or child engine run."""
import hashlib
import importlib.machinery
import importlib.metadata
from pathlib import Path
import runpy
import sys
import types

import pytest

from guard.adapters.sglang_profiler_preparation import candidate_assets


def bootstrap(monkeypatch, version='0.5.23', *, sealed=False):
    assets, receipt = candidate_assets(version)
    module = types.ModuleType('_EXAMPLE_profiler_bootstrap')
    exec(compile(assets['bootstrap.py'], 'EXAMPLE-bootstrap.py', 'exec'), vars(module))
    monkeypatch.setattr(importlib.metadata, 'version', lambda name: version if name == 'sglang' else pytest.fail(name))
    monkeypatch.setattr(sys, 'meta_path', list(sys.meta_path))
    for name in (module._OBSERVER_NAME, module._PRIVACY_NAME):
        # Record restoration even when the name was initially absent.
        monkeypatch.setitem(sys.modules, name, object())
        monkeypatch.delitem(sys.modules, name, raising=False)

    def verified(path, digest, maximum=1048576):
        raw = assets[Path(path).name]
        assert hashlib.sha256(raw).hexdigest() == digest
        return raw

    monkeypatch.setattr(module, 'verified_bytes', verified)
    # Keep real privacy guard execution; substitute only the native sink/loader
    # install which requires a Linux owned mount and installed engine sources.
    original = module._private_module
    calls = []

    def private(name, filename, raw):
        if name != module._OBSERVER_NAME:
            return original(name, filename, raw)
        observer = types.SimpleNamespace(_BASE=types.SimpleNamespace(SESSION_SEALED=sealed))
        def install(path, *, allow_sealed=False):
            assert allow_sealed is sealed
            calls.append(path)
            return True
        observer.install = install
        sys.modules[name] = observer
        return observer

    monkeypatch.setattr(module, '_private_module', private)
    return module, assets, receipt, calls


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_explicit_launch_installs_before_run_preserves_argv_and_keeps_child_hook(monkeypatch, version):
    module, assets, receipt, calls = bootstrap(monkeypatch, version)
    monkeypatch.setenv('PYTHONPATH', str(module.ROOT))
    old = sys.argv
    result = object()

    def native(name, **kwargs):
        assert calls == ['/guard-lifecycle/profiler-settings.json']
        assert sys.argv == ['sglang.launch_server', '--port', '30000']
        assert name == 'sglang.launch_server' and kwargs == {'run_name': '__main__', 'alter_sys': True}
        assert any(finder.__class__.__name__ == '_PrivateArgsFinder' for finder in sys.meta_path)
        return result

    monkeypatch.setattr(runpy, 'run_module', native)
    assert module.launch(['--port', '30000']) is result
    assert sys.argv is old
    module.install()
    assert len(calls) == 1
    assert receipt['runtime_qualified'] is False and receipt['gpu_execution'] is False
    assert receipt['launch_command'] == ['python3', '/guard-lifecycle/launch.py']


@pytest.mark.parametrize('failure', ['missing-child-path', 'wrong-version', 'changed-asset', 'late-import', 'sink-failure'])
def test_startup_failure_never_calls_native_entry(monkeypatch, failure):
    module, assets, receipt, calls = bootstrap(monkeypatch)
    monkeypatch.setenv('PYTHONPATH', str(module.ROOT))
    monkeypatch.setattr(runpy, 'run_module', lambda *a, **k: pytest.fail('native entry called'))
    if failure == 'missing-child-path':
        monkeypatch.setenv('PYTHONPATH', '/somewhere-else')
    elif failure == 'wrong-version':
        monkeypatch.setattr(importlib.metadata, 'version', lambda name: 'future')
    elif failure == 'changed-asset':
        monkeypatch.setattr(module, 'verified_bytes', lambda *a: (_ for _ in ()).throw(RuntimeError('EXAMPLE-source-changed')))
    elif failure == 'late-import':
        monkeypatch.setitem(sys.modules, 'sglang.srt.server_args', types.ModuleType('EXAMPLE-native'))
    else:
        original = module._private_module

        def unavailable(name, filename, raw):
            result = original(name, filename, raw)
            if name == module._OBSERVER_NAME:
                result.install = lambda path: False
            return result

        monkeypatch.setattr(module, '_private_module', unavailable)
    expected = {'missing-child-path': 'SGLANG_PROFILER_CHILD_BOOTSTRAP_UNAVAILABLE',
                'wrong-version': 'SGLANG_PROFILER_LAUNCH_RUNTIME_UNSUPPORTED',
                'changed-asset': 'EXAMPLE-source-changed', 'late-import': 'SGLANG_PROFILER_LAUNCH_TOO_LATE',
                'sink-failure': 'SGLANG_PROFILER_LAUNCH_OBSERVER_UNAVAILABLE'}
    with pytest.raises(RuntimeError, match=expected[failure]):
        module.launch([])
    assert module._INSTALLED is False


def test_original_engine_exception_and_process_arguments_are_preserved(monkeypatch):
    module, assets, receipt, calls = bootstrap(monkeypatch)
    monkeypatch.setenv('PYTHONPATH', str(module.ROOT))
    old = sys.argv
    error = RuntimeError('EXAMPLE-private-native-exception')
    monkeypatch.setattr(runpy, 'run_module', lambda *a, **k: (_ for _ in ()).throw(error))
    with pytest.raises(RuntimeError) as caught:
        module.launch([])
    assert caught.value is error and sys.argv is old


@pytest.mark.parametrize('failure', [None, 'original-hook', 'observer-install'])
@pytest.mark.parametrize('kind', ['profiler', 'combined'])
def test_child_hook_preserves_original_sitecustomize_and_exits_on_any_failure(monkeypatch, failure, kind):
    if kind == 'combined':
        from guard.adapters.sglang_combined_preparation import candidate_session
        assets, _, receipt = candidate_session('0.5.23')
    else:
        assets, receipt = candidate_assets('0.5.23')
    filename = 'combined-bootstrap.py' if kind == 'combined' else 'bootstrap.py'
    namespace = '_guard_sglang_combined_bootstrap' if kind == 'combined' else '_guard_sglang_profiler_bootstrap'
    # Run the generated child hook itself with exact bootstrap bytes. Its
    # module install is replaced; no package or Python startup is simulated
    # as real engine qualification.
    events = []
    name = '_EXAMPLE_child_sitecustomize'
    current = types.ModuleType(name)
    monkeypatch.setitem(sys.modules, name, current)
    monkeypatch.setattr(sys, 'path', ['/guard-lifecycle', '/EXAMPLE-image-site'])

    class Original:
        def exec_module(self, module):
            assert module is current
            events.append('original')
            if failure == 'original-hook':
                raise RuntimeError('EXAMPLE-private-original-error')
            module.image_startup_preserved = True

    original = importlib.machinery.ModuleSpec('sitecustomize', Original(), origin='/EXAMPLE-image-site/sitecustomize.py')
    monkeypatch.setattr(importlib.machinery.PathFinder, 'find_spec', lambda *a: original)
    original_read = Path.read_bytes
    monkeypatch.setattr(Path, 'read_bytes', lambda p: assets[filename] if str(p).replace('\\', '/') == '/guard-lifecycle/' + filename else original_read(p))

    def install():
        events.append('install')
        if failure == 'observer-install':
            raise RuntimeError('EXAMPLE-private-observer-error')

    monkeypatch.setitem(sys.modules, namespace, types.SimpleNamespace(
        __file__=str(Path('/guard-lifecycle') / filename), install=install))
    import os
    messages = []
    monkeypatch.setattr(os, 'write', lambda fd, raw: messages.append((fd, raw)))
    monkeypatch.setattr(os, '_exit', lambda code: (_ for _ in ()).throw(SystemExit(code)))
    if failure:
        with pytest.raises(SystemExit) as caught:
            exec(compile(assets['sitecustomize.py'], 'EXAMPLE-sitecustomize.py', 'exec'), vars(current))
        assert caught.value.code == 78
        diagnostic = b'SGLANG_COMBINED_CHILD_BOOTSTRAP_UNAVAILABLE\n' if kind == 'combined' else b'SGLANG_PROFILER_CHILD_BOOTSTRAP_UNAVAILABLE\n'
        assert messages == [(2, diagnostic)]
    else:
        exec(compile(assets['sitecustomize.py'], 'EXAMPLE-sitecustomize.py', 'exec'), vars(current))
        assert messages == [] and current.image_startup_preserved is True
        assert sys.path == ['/EXAMPLE-image-site']
    assert events == (['original'] if failure == 'original-hook' else ['original', 'install'])


@pytest.mark.parametrize('sealed', [False, True])
@pytest.mark.parametrize('kind', ['server-args', 'logging-view'])
def test_privacy_loader_executes_checked_source_and_omits_secret_fields(monkeypatch, tmp_path, sealed, kind):
    module, assets, receipt, calls = bootstrap(monkeypatch, sealed=sealed)
    module.install(allow_sealed=sealed)
    privacy = sys.modules[module._PRIVACY_NAME]
    path = tmp_path / 'EXAMPLE_server_args.py'
    raw = b'''from dataclasses import dataclass, fields as record_fields
@dataclass
class ServerArgs:
    api_key: str = 'EXAMPLE-private-api'
    admin_api_key: str = 'EXAMPLE-private-admin'
    port: int = 30000
'''
    if kind == 'logging-view':
        raw += b'''def _server_args_for_logging(value):
    return {'api_key': value.api_key, 'admin_api_key': value.admin_api_key, 'port': value.port}
'''
    path.write_bytes(raw)
    key = 'sglang.srt.server_args' if kind == 'server-args' else 'sglang.srt.entrypoints.engine'
    module.PRIVACY_SOURCES[key] = hashlib.sha256(raw).hexdigest()
    verified_assets = module.verified_bytes
    monkeypatch.setattr(module, 'verified_bytes', lambda p, digest: raw if digest == hashlib.sha256(raw).hexdigest() else pytest.fail('wrong digest'))

    class UntrustedCachedLoader:
        def exec_module(self, value):
            pytest.fail('separate cached code was executed')

    native = types.ModuleType('_EXAMPLE_private_args_native')
    monkeypatch.setitem(sys.modules, native.__name__, native)
    privacy._PrivateArgsLoader(UntrustedCachedLoader(), path, key).exec_module(native)
    args = native.ServerArgs()
    if kind == 'server-args':
        assert repr(args) == 'ServerArgs(port=30000)'
    else:
        assert native._server_args_for_logging(args) == {'port': 30000}
    assert args.api_key == 'EXAMPLE-private-api' and args.admin_api_key == 'EXAMPLE-private-admin'
    if sealed:
        monkeypatch.setattr(module, 'verified_bytes', verified_assets)
        with pytest.raises(RuntimeError, match='REQUIRES_COMBINED_STARTUP'):
            module.install()


@pytest.mark.parametrize('damage', [None, 'missing-file', 'changed-bytes', 'writable', 'authenticated', 'mount-hash'])
def test_asset_inventory_needs_all_current_bytes_and_readonly_proof(damage):
    from guard.adapters.sglang_profiler_preparation import asset_inventory_profile
    assets, _ = candidate_assets('0.5.23')
    profile = asset_inventory_profile('0.5.23')
    packet = {'schema': 'guard-sglang-profiler-asset-inventory/1',
        'assets': {name: {'sha256': hashlib.sha256(raw).hexdigest(), 'bytes': len(raw), 'mount_readonly': True}
                   for name, raw in assets.items()}, 'mountinfo_sha256': 'a' * 64, 'producer_authenticated': False}
    if damage == 'missing-file':
        del packet['assets']['launch.py']
    elif damage == 'changed-bytes':
        packet['assets']['sitecustomize.py']['sha256'] = '0' * 64
    elif damage == 'writable':
        packet['assets']['bootstrap.py']['mount_readonly'] = False
    elif damage == 'authenticated':
        packet['producer_authenticated'] = True
    elif damage == 'mount-hash':
        packet['mountinfo_sha256'] = 'EXAMPLE-invalid'
    if damage:
        with pytest.raises(ValueError, match='SGLANG_PROFILER_BOOTSTRAP_ASSETS_UNVERIFIED'):
            profile['assess'](packet)
    else:
        result = profile['assess'](packet)
        assert result['asset_count'] == 8 and result['runtime_qualified'] is False
