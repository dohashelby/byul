"""Chain bootstrap: several guard sensors start in one engine Pod (2026-11-30 decision A)."""
from __future__ import annotations

import hashlib
import json
import subprocess
import sys

import pytest

from guard.adapters.vllm_rank_private_bootstrap import render as rank_bootstrap
from guard.collectors import sensor_chain


def _roots(tmp_path):
    return {name: str(tmp_path / name) for name in sensor_chain.ORDER}


def _sensor(root, body):
    directory = __import__('pathlib').Path(root)
    directory.mkdir(parents=True, exist_ok=True)
    raw = body.encode()
    (directory / 'sitecustomize.py').write_bytes(raw)
    return hashlib.sha256(raw).hexdigest()


def _start(tmp_path, roots, parts):
    chain = tmp_path / 'chain'
    chain.mkdir()
    (chain / 'sitecustomize.py').write_bytes(sensor_chain.render(parts, roots=roots))
    out = tmp_path / 'started.jsonl'
    env = {'PYTHONPATH': sensor_chain.pythonpath(parts, roots=roots).replace(sensor_chain.CHAIN_ROOT, str(chain)),
           'CHAIN_OUT': str(out)}
    # -S off: site imports sitecustomize exactly as the engine interpreter does.
    result = subprocess.run([sys.executable, '-c', 'import sys; print(sorted(m for m in sys.modules if m.startswith("_guard_sensor_")))'],
                            env=env, capture_output=True, text=True, timeout=60, check=True)
    lines = out.read_text().splitlines() if out.exists() else []
    return lines, result


MARK = 'import os\nopen(os.environ["CHAIN_OUT"], "a").write({name!r} + "\\n")\n'


def test_each_listed_sensor_starts_once_in_fixed_order(tmp_path):
    roots = _roots(tmp_path)
    parts = {name: _sensor(roots[name], MARK.format(name=name)) for name in ('native_input', 'lifecycle')}
    lines, result = _start(tmp_path, roots, parts)
    assert lines == ['lifecycle', 'native_input']
    assert '_guard_sensor_lifecycle' in result.stdout and '_guard_sensor_native_input' in result.stdout


def test_changed_sensor_bootstrap_is_skipped_and_reported(tmp_path):
    roots = _roots(tmp_path)
    parts = {name: _sensor(roots[name], MARK.format(name=name)) for name in sensor_chain.ORDER}
    (tmp_path / 'engine_callbacks' / 'sitecustomize.py').write_text(MARK.format(name='changed'))
    lines, result = _start(tmp_path, roots, parts)
    assert lines == ['lifecycle', 'native_input']
    assert 'GUARD_SENSOR_CHAIN_ENGINE_CALLBACKS_UNAVAILABLE' in result.stderr


def test_callback_package_root_is_importable(tmp_path):
    roots = _roots(tmp_path)
    package = tmp_path / 'engine_callbacks' / 'guard_engine_callbacks'
    package.mkdir(parents=True)
    (package / '__init__.py').write_text('')
    (package / 'probe.py').write_text(MARK.format(name='callback-package'))
    parts = {'engine_callbacks': _sensor(roots['engine_callbacks'], 'from guard_engine_callbacks import probe\n')}
    lines, _ = _start(tmp_path, roots, parts)
    assert lines == ['callback-package']
    assert sensor_chain.pythonpath(parts).split(':') == [sensor_chain.CHAIN_ROOT, sensor_chain.ROOTS['engine_callbacks']]


def test_a_bootstrap_that_runs_the_next_sitecustomize_does_not_loop(tmp_path):
    # The native-input/rank private bootstrap executes the next sitecustomize on sys.path first.
    roots = _roots(tmp_path)
    native = rank_bootstrap('vllm_rank_ipc_runtime')
    parts = {'lifecycle': _sensor(roots['lifecycle'], MARK.format(name='lifecycle')),
             'native_input': _sensor(roots['native_input'], native)}
    lines, result = _start(tmp_path, roots, parts)
    assert lines == ['lifecycle']  # started once; the chain's second entry returns at once
    assert 'RANK_IPC_OBSERVER_UNAVAILABLE' in result.stderr  # no runtime package in this stand-in


@pytest.mark.parametrize('parts', [{}, {'other': 'a' * 64}, {'lifecycle': 'x'}])
def test_render_rejects_unknown_or_malformed_parts(parts):
    with pytest.raises(ValueError, match='^SENSOR_CHAIN_PARTS_INVALID$'):
        sensor_chain.render(parts)


def test_prepare_pins_each_prepared_bootstrap(tmp_path):
    roots = _roots(tmp_path)
    digests = {name: _sensor(roots[name], MARK.format(name=name)) for name in ('lifecycle', 'engine_callbacks')}
    manifest = sensor_chain.prepare(tmp_path / 'out', {name: roots[name] for name in digests})
    assert [part['sitecustomize_sha256'] for part in manifest['parts']] == [digests['lifecycle'], digests['engine_callbacks']]
    assert [part['root'] for part in manifest['parts']] == [sensor_chain.ROOTS['lifecycle'], sensor_chain.ROOTS['engine_callbacks']]
    raw = (tmp_path / 'out' / 'sitecustomize.py').read_bytes()
    assert manifest['sitecustomize_sha256'] == hashlib.sha256(raw).hexdigest()
    assert json.loads((tmp_path / 'out' / 'manifest.json').read_text()) == manifest
    with pytest.raises(FileExistsError):
        sensor_chain.prepare(tmp_path / 'out', {'lifecycle': roots['lifecycle']})


LIFECYCLE_STAND_IN = '''import os
from guard.adapters import vllm_lifecycle_sensor as sensor
class Observer:
    modules = {}
    def active(self):
        return True
    def emit(self, event, payload):
        open(os.environ["CHAIN_OUT"], "a").write("lifecycle %s %s\\n" % (payload["module"], payload["verified"]))
    def instrument(self, module):
        pass
import sys
sys.meta_path.insert(0, sensor.Finder(Observer()))
'''
CALLBACK_STAND_IN = '''import os, sys
from guard.adapters import vllm_engine_callback_sensor as sensor
class Callbacks:
    def instrument(self, module):
        open(os.environ["CHAIN_OUT"], "a").write("callback %s\\n" % module.__name__)
sys.meta_path.insert(0, sensor.Finder(Callbacks()))
'''
SHARED = 'vllm.v1.core.kv_cache_manager'  # both sensors claim it
LIFECYCLE_ONLY = 'vllm.v1.request'
CALLBACK_ONLY = 'vllm.v1.worker.gpu.states'


def _engine_tree(root):
    for name in (SHARED, LIFECYCLE_ONLY, CALLBACK_ONLY):
        parts = name.split('.')
        for depth in range(1, len(parts)):
            package = root.joinpath(*parts[:depth])
            package.mkdir(parents=True, exist_ok=True)
            (package / '__init__.py').touch()
        root.joinpath(*parts[:-1], parts[-1] + '.py').write_text('VALUE = 1\n')


def test_lifecycle_and_callback_sensors_share_a_module_both_claim(tmp_path):
    # 2026-12-04 GPU boot check: the later callback finder took every module it lists, so the
    # lifecycle sensor never checked or recorded scheduler, engine core, input processor, ...
    from guard.adapters import vllm_engine_callback_sensor, vllm_lifecycle_sensor
    assert SHARED in vllm_engine_callback_sensor.MODULES and SHARED in vllm_lifecycle_sensor.SOURCE_SHA
    assert LIFECYCLE_ONLY not in vllm_engine_callback_sensor.MODULES and LIFECYCLE_ONLY in vllm_lifecycle_sensor.SOURCE_SHA
    assert CALLBACK_ONLY in vllm_engine_callback_sensor.MODULES and CALLBACK_ONLY not in vllm_lifecycle_sensor.SOURCE_SHA
    roots = _roots(tmp_path)
    parts = {'lifecycle': _sensor(roots['lifecycle'], LIFECYCLE_STAND_IN),
             'engine_callbacks': _sensor(roots['engine_callbacks'], CALLBACK_STAND_IN)}
    engine = tmp_path / 'engine'
    _engine_tree(engine)
    chain = tmp_path / 'chain'
    chain.mkdir()
    (chain / 'sitecustomize.py').write_bytes(sensor_chain.render(parts, roots=roots))
    out = tmp_path / 'events.txt'
    path = sensor_chain.pythonpath(parts, roots=roots).replace(sensor_chain.CHAIN_ROOT, str(chain))
    program = (f'import {SHARED}, {LIFECYCLE_ONLY}, {CALLBACK_ONLY}, sys\n'
               f'print(type(sys.modules[{SHARED!r}].__spec__.loader).__name__, '
               f'type(sys.modules[{SHARED!r}].__spec__.loader.checked).__name__)')
    result = subprocess.run([sys.executable, '-B', '-c', program], env={'PYTHONPATH': path + ':' + str(engine), 'CHAIN_OUT': str(out)},
                            capture_output=True, text=True, timeout=120, check=True)
    assert 'GUARD_SENSOR_CHAIN' not in result.stderr
    # The stand-in files do not match the reviewed source, so the lifecycle check records verified=False
    # and runs the original module; what matters is that it saw the module, before the callback wrap.
    assert out.read_text().splitlines() == [f'lifecycle {SHARED} False', f'callback {SHARED}',
                                            f'lifecycle {LIFECYCLE_ONLY} False', f'callback {CALLBACK_ONLY}']
    assert result.stdout.split() == ['SharedLoader', 'CheckedLoader']


def test_chain_alone_or_with_one_sensor_finder_leaves_import_finders_as_installed(tmp_path):
    roots = _roots(tmp_path)
    parts = {'engine_callbacks': _sensor(roots['engine_callbacks'], CALLBACK_STAND_IN)}
    chain = tmp_path / 'chain'
    chain.mkdir()
    (chain / 'sitecustomize.py').write_bytes(sensor_chain.render(parts, roots=roots))
    path = sensor_chain.pythonpath(parts, roots=roots).replace(sensor_chain.CHAIN_ROOT, str(chain))
    result = subprocess.run([sys.executable, '-B', '-c', 'import sys; print(type(sys.meta_path[0]).__name__)'],
                            env={'PYTHONPATH': path, 'CHAIN_OUT': str(tmp_path / 'x')},
                            capture_output=True, text=True, timeout=120, check=True)
    assert result.stdout.split() == ['Finder'] and 'GUARD_SENSOR_CHAIN' not in result.stderr


# Stand-ins with the two sensors' loader shapes on the verified path: the lifecycle loader runs
# the checked module and then calls observer.instrument; the callback wrapper re-checks on every
# call that the installed entry is its own wrapper or that wrapper's `guard_outer`.
VERIFIED_LIFECYCLE = '''import functools, importlib.abc, importlib.machinery, os, sys
def log(line):
    open(os.environ["CHAIN_OUT"], "a").write(line + "\\n")
class Observer:
    def instrument(self, module):
        original = module.KVCacheManager.free
        @functools.wraps(original)
        def lifecycle_free(*args, **kwargs):
            log("lifecycle call")
            return original(*args, **kwargs)
        module.KVCacheManager.free = lifecycle_free
        log("lifecycle wrap")
class CheckedLoader:
    def __init__(self, original, observer):
        self.original, self.observer = original, observer
    def create_module(self, spec):
        return None
    def exec_module(self, module):
        exec(self.original.get_code(module.__name__), module.__dict__)
        self.observer.instrument(module)
        log("lifecycle verified")
class Finder(importlib.abc.MetaPathFinder):
    def find_spec(self, fullname, path=None, target=None):
        if fullname != "vllm.v1.core.kv_cache_manager":
            return None
        spec = importlib.machinery.PathFinder.find_spec(fullname, path)
        spec.loader = CheckedLoader(spec.loader, Observer())
        return spec
sys.meta_path.insert(0, Finder())
'''
QUALIFYING_CALLBACK = '''import functools, os, sys
from guard.adapters import vllm_engine_callback_sensor as sensor
def log(line):
    open(os.environ["CHAIN_OUT"], "a").write(line + "\\n")
class Callbacks:
    def instrument(self, module):
        cls = module.KVCacheManager
        original = cls.free
        @functools.wraps(original)
        def callback_free(*args, **kwargs):
            current = vars(cls).get("free")
            log("callback call qualified=%s" % (current in (original, callback_free, getattr(callback_free, "guard_outer", None))))
            return original(*args, **kwargs)
        cls.free = callback_free
        log("callback wrap")
sys.meta_path.insert(0, sensor.Finder(Callbacks()))
'''


def test_a_point_both_sensors_wrap_keeps_both_observations(tmp_path):
    roots = _roots(tmp_path)
    parts = {'lifecycle': _sensor(roots['lifecycle'], VERIFIED_LIFECYCLE),
             'engine_callbacks': _sensor(roots['engine_callbacks'], QUALIFYING_CALLBACK)}
    engine = tmp_path / 'engine'
    _engine_tree(engine)
    (engine / 'vllm' / 'v1' / 'core' / 'kv_cache_manager.py').write_text(
        'class KVCacheManager:\n    def free(self):\n        return "freed"\n')
    chain = tmp_path / 'chain'
    chain.mkdir()
    (chain / 'sitecustomize.py').write_bytes(sensor_chain.render(parts, roots=roots))
    out = tmp_path / 'events.txt'
    path = sensor_chain.pythonpath(parts, roots=roots).replace(sensor_chain.CHAIN_ROOT, str(chain))
    program = f'import {SHARED} as m\nprint(m.KVCacheManager().free())'
    result = subprocess.run([sys.executable, '-B', '-c', program], env={'PYTHONPATH': path + ':' + str(engine), 'CHAIN_OUT': str(out)},
                            capture_output=True, text=True, timeout=120, check=True)
    assert result.stdout.split() == ['freed'] and 'GUARD_SENSOR_CHAIN' not in result.stderr
    # Callback wraps the original function, lifecycle wraps on top; each call passes both and the
    # callback's per-call check accepts the lifecycle wrapper as its outer entry.
    assert out.read_text().splitlines() == ['callback wrap', 'lifecycle wrap', 'lifecycle verified',
                                            'lifecycle call', 'callback call qualified=True']
