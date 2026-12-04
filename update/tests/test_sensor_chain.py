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


# --- Composite import Finder (2026-12-04 user decision "남은 PASS 경로 세 갈래를 연다") ---

COMPOSED_MODULE = 'vllm.v1.engine.async_llm'          # both sensors claim it, attributes disjoint by default
CALLBACK_OWNED = 'vllm.v1.worker.gpu_input_batch'     # both wrap InputBatch.remove_request
LIFECYCLE_ONLY = 'vllm.v1.core.block_pool'
CALLBACK_ONLY = 'vllm.v1.worker.gpu.input_batch'
FAKE_MODULES = (COMPOSED_MODULE, CALLBACK_OWNED, LIFECYCLE_ONLY, CALLBACK_ONLY)

LIFECYCLE_STANDIN = '''import hashlib, json, os, sys
from guard.adapters import vllm_lifecycle_sensor as base
import guard.adapters.vllm_engine_callback_sensor  # its tables are built from the real pins first
OUT = os.environ["CHAIN_OUT"]
ROOT = os.environ["FAKE_ROOT"]
for name in [m for m in {modules!r} if m in base.SOURCE_SHA]:
    path = os.path.join(ROOT, *name.split(".")) + ".py"
    base.SOURCE_SHA = {{**base.SOURCE_SHA, name: hashlib.sha256(open(path, "rb").read()).hexdigest()}}
class Observer:
    modules = {{}}
    def active(self):
        return True
    def instrument(self, module):
        open(OUT, "a").write(json.dumps(["lifecycle-hook", module.__name__]) + "\\n")
    def emit(self, event, payload):
        open(OUT, "a").write(json.dumps(["lifecycle-" + event, payload["module"], payload["verified"]]) + "\\n")
sys.meta_path.insert(0, base.Finder(Observer()))
'''
CALLBACK_STANDIN = '''import json, os, sys
from guard.adapters import vllm_engine_callback_sensor as sensor
OUT = os.environ["CHAIN_OUT"]
class Callbacks:
    def instrument(self, module):
        open(OUT, "a").write(json.dumps(["callback-hook", module.__name__]) + "\\n")
sys.meta_path.insert(0, sensor.Finder(Callbacks()))
'''


def _fake_engine(tmp_path):
    root = tmp_path / 'fake-engine'
    for name in FAKE_MODULES:
        parts = name.split('.')
        for depth in range(1, len(parts)):
            package = root.joinpath(*parts[:depth])
            package.mkdir(parents=True, exist_ok=True)
            (package / '__init__.py').touch()
        root.joinpath(*parts[:-1], parts[-1] + '.py').write_text(f'NAME = {name!r}\n')
    return root


def _start_composed(tmp_path, composed):
    roots = _roots(tmp_path)
    parts = {'lifecycle': _sensor(roots['lifecycle'], LIFECYCLE_STANDIN.format(modules=FAKE_MODULES)),
             'engine_callbacks': _sensor(roots['engine_callbacks'], CALLBACK_STANDIN)}
    chain = tmp_path / 'chain'
    chain.mkdir()
    (chain / 'sitecustomize.py').write_bytes(sensor_chain.render(parts, roots=roots, composed=composed))
    out = tmp_path / 'hooks.jsonl'
    fake = _fake_engine(tmp_path)
    guard_src = str(__import__('pathlib').Path(sensor_chain.__file__).resolve().parents[2])
    path = sensor_chain.pythonpath(parts, roots=roots).replace(sensor_chain.CHAIN_ROOT, str(chain))
    env = {'PYTHONPATH': ':'.join([path, guard_src, str(fake)]), 'CHAIN_OUT': str(out), 'FAKE_ROOT': str(fake)}
    program = 'import importlib\n' + ''.join(f'importlib.import_module({name!r})\n' for name in FAKE_MODULES)
    result = subprocess.run([sys.executable, '-c', program], env=env, capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stderr
    assert 'GUARD_SENSOR_CHAIN' not in result.stderr
    rows = [json.loads(line) for line in out.read_text().splitlines()] if out.exists() else []
    return rows


def test_composed_module_runs_the_lifecycle_hooks_then_the_callback_hooks(tmp_path):
    rows = _start_composed(tmp_path, (COMPOSED_MODULE,))
    by_module = {name: [row[0] for row in rows if row[1] == name] for name in FAKE_MODULES}
    # Lifecycle loader inside (checked source, hooks, MODULE row), the callback loader after it.
    assert by_module[COMPOSED_MODULE] == ['lifecycle-hook', 'lifecycle-MODULE', 'callback-hook']
    assert [row for row in rows if row[0] == 'lifecycle-MODULE'] == [
        ['lifecycle-MODULE', COMPOSED_MODULE, True], ['lifecycle-MODULE', LIFECYCLE_ONLY, True]]
    # A module both sensors replace stays callback-owned, exactly as before the composition.
    assert by_module[CALLBACK_OWNED] == ['callback-hook']
    assert by_module[LIFECYCLE_ONLY] == ['lifecycle-hook', 'lifecycle-MODULE']
    assert by_module[CALLBACK_ONLY] == ['callback-hook']


def test_without_an_ownership_table_the_later_callback_finder_keeps_every_module_it_lists(tmp_path):
    rows = _start_composed(tmp_path, ())
    by_module = {name: [row[0] for row in rows if row[1] == name] for name in FAKE_MODULES}
    # The 13th-run conflict: the callback Finder (installed later) took the shared module.
    assert by_module[COMPOSED_MODULE] == ['callback-hook']
    assert by_module[CALLBACK_OWNED] == ['callback-hook']
    assert by_module[LIFECYCLE_ONLY] == ['lifecycle-hook', 'lifecycle-MODULE']


def _defaults():
    from guard.collectors import engine_callbacks
    import inspect
    signature = inspect.signature(engine_callbacks.prepare_assets)
    return {name: parameter.default for name, parameter in signature.parameters.items()
            if parameter.default is not inspect.Parameter.empty}


def test_campaign_ownership_composes_the_request_path_and_keeps_overlaps_callback_owned():
    table = sensor_chain.ownership(_defaults())
    for module in ('vllm.v1.engine.input_processor', 'vllm.v1.engine.async_llm', 'vllm.v1.engine.core',
                   'vllm.v1.core.sched.scheduler', 'vllm.v1.core.kv_cache_manager', 'vllm.v1.worker.gpu_model_runner'):
        assert module in table['composed'], module
    assert CALLBACK_OWNED in table['callback_owned']
    assert not set(table['composed']) & set(table['callback_owned'])
    lifecycle = sensor_chain.lifecycle_wrap_points()
    callback = sensor_chain.callback_points(_defaults())
    for module in table['composed']:
        assert not lifecycle.get(module, frozenset()) & callback[module], module
    for module in table['callback_owned']:
        assert callback[module] is None or lifecycle[module] & callback[module], module


@pytest.mark.parametrize('option,module', [('execution_links', 'vllm.v1.engine.input_processor'),
                                           ('request_attempts', 'vllm.v1.core.kv_cache_manager'),
                                           ('transition_dispatches', 'vllm.v1.worker.gpu_model_runner')])
def test_enabled_callback_points_that_overlap_move_the_module_to_the_callback(option, module):
    assert module in sensor_chain.ownership(_defaults())['composed']
    assert module in sensor_chain.ownership({**_defaults(), option: True})['callback_owned']


def test_termination_monitoring_replaces_no_attribute_and_is_not_an_overlap():
    from guard.adapters import vllm_termination_sensor as termination
    lifecycle = sensor_chain.lifecycle_wrap_points()
    # /23 uses PEP 669 code events: its V2 runner targets compose with the callback wrappers.
    assert termination.STATES not in lifecycle and termination.RUNNER not in lifecycle
    assert termination.RUNNER in sensor_chain.ownership(_defaults())['composed']
    assert 'InputBatch.remove_request' in lifecycle[CALLBACK_OWNED]


def test_render_refuses_an_ownership_table_without_both_parts():
    with pytest.raises(ValueError, match='^SENSOR_CHAIN_OWNERSHIP_INVALID$'):
        sensor_chain.render({'lifecycle': 'a' * 64}, composed=(COMPOSED_MODULE,))
    with pytest.raises(ValueError, match='^SENSOR_CHAIN_OWNERSHIP_INVALID$'):
        sensor_chain.render({'lifecycle': 'a' * 64, 'engine_callbacks': 'b' * 64}, composed=('x', 'x'))
    raw = sensor_chain.render({'lifecycle': 'a' * 64, 'engine_callbacks': 'b' * 64}, composed=('b.m', 'a.m'))
    assert b"COMPOSED = frozenset(('a.m', 'b.m'))" in raw


def test_prepare_fixes_the_table_from_a_campaign_lifecycle_and_the_callback_options(tmp_path):
    from guard.adapters import vllm_campaign_lifecycle_sensor as campaign
    roots = _roots(tmp_path)
    for name in ('lifecycle', 'engine_callbacks'):
        _sensor(roots[name], MARK.format(name=name))
    (tmp_path / 'lifecycle' / 'manifest.json').write_text(json.dumps({'profile': campaign.CAMPAIGN_031_PROFILE}))
    (tmp_path / 'engine_callbacks' / 'manifest.json').write_text(json.dumps(_defaults()))
    manifest = sensor_chain.prepare(tmp_path / 'out', {name: roots[name] for name in ('lifecycle', 'engine_callbacks')})
    assert manifest['import_ownership'] == sensor_chain.ownership(_defaults())
    raw = (tmp_path / 'out' / 'sitecustomize.py').read_bytes()
    assert f"COMPOSED = frozenset({tuple(sorted(manifest['import_ownership']['composed']))!r})".encode() in raw
    # Any other lifecycle profile keeps the parts' own Finders (no table).
    (tmp_path / 'lifecycle' / 'manifest.json').write_text(json.dumps({'profile': 'vllm-native-lifecycle-metadata/8'}))
    other = sensor_chain.prepare(tmp_path / 'other', {name: roots[name] for name in ('lifecycle', 'engine_callbacks')})
    assert 'import_ownership' not in other
    assert b'COMPOSED = frozenset(())' in (tmp_path / 'other' / 'sitecustomize.py').read_bytes()
