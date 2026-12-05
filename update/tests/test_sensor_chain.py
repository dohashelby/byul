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
CALLBACK_OWNED = 'vllm.v1.worker.gpu_input_batch'     # both claim it; the explicit tables below leave it out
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
    # A module both sensors claim and the table leaves out stays callback-owned, as before.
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


# --- Stacked functions (2026-12-04 user decision "함수 단위로 겹쳐 감싸기") ---
# The lifecycle stand-in follows the /8 install pattern (all listed methods or none, functools.wraps);
# it can also compare a slot's code object as /14 and /15 do. The callback stand-in uses the real
# source-bound wrapper (`CacheCallbackObserver.wrap`: native code digest at install and on every
# call, slot identity per call) pinned to the fake module bytes.

RUNNER = 'vllm.v1.worker.gpu_model_runner'
ASYNC_MODULE = 'vllm.v1.engine.async_llm'
FORWARD, UPDATE, ABORT = 'GPUModelRunner._model_forward', 'GPUModelRunner._update_states', 'AsyncLLM.abort'
STACK_SOURCES = {RUNNER: '''import json, os


def _log(*row):
    with open(os.environ["CHAIN_OUT"], "a") as stream:
        stream.write(json.dumps(list(row)) + "\\n")


class GPUModelRunner:
    def _model_forward(self, value):
        _log("native", "GPUModelRunner._model_forward")
        return value + 1

    def _update_states(self, value):
        _log("native", "GPUModelRunner._update_states")
        return value
''', ASYNC_MODULE: '''class AsyncLLM:
    async def abort(self, request_id):
        return request_id
'''}
STACK_LIFECYCLE = r'''import functools, hashlib, inspect, json, os, sys
from guard.adapters import vllm_lifecycle_sensor as base
import guard.adapters.vllm_engine_callback_sensor  # its tables are built from the real pins first
OUT, ROOT = os.environ["CHAIN_OUT"], os.environ["FAKE_ROOT"]
CONFIG = json.loads(os.environ["STACK_CONFIG"])
def log(*row):
    with open(OUT, "a") as stream:
        stream.write(json.dumps(list(row)) + "\n")
for name in CONFIG["pinned"]:
    path = os.path.join(ROOT, *name.split(".")) + ".py"
    base.SOURCE_SHA = {**base.SOURCE_SHA, name: hashlib.sha256(open(path, "rb").read()).hexdigest()}
class Observer:
    modules = {}
    def active(self):
        return True
    def emit(self, event, payload):
        log("lifecycle-" + event, payload["module"], payload["verified"])
    def instrument(self, module):
        log("lifecycle-hook", module.__name__)
        targets = []
        for owner, methods in CONFIG["lifecycle"].get(module.__name__, {}).items():
            cls = vars(module)[owner]
            for method in methods:
                original, point = vars(cls).get(method), owner + "." + method
                if not inspect.isfunction(original):
                    raise ValueError("METHOD_UNAVAILABLE")
                if point in CONFIG["check_code"] and original.__code__.co_filename != module.__file__:
                    raise ValueError("CODE_UNAVAILABLE")
                targets.append((cls, method, self.wrap(point, original)))
        for cls, method, wrapped in targets:
            setattr(cls, method, wrapped)
    def wrap(self, point, original):
        @functools.wraps(original)
        def wrapped(*args, **kwargs):
            log("lifecycle-CALL", point)
            try:
                return original(*args, **kwargs)
            finally:
                log("lifecycle-RETURN", point)
        return wrapped
sys.meta_path.insert(0, base.Finder(Observer()))
'''
STACK_CALLBACK = r'''import hashlib, json, os, sys
from guard.adapters import vllm_cache_callback as cache
from guard.adapters import vllm_engine_callback_sensor as sensor
OUT, ROOT = os.environ["CHAIN_OUT"], os.environ["FAKE_ROOT"]
CONFIG = json.loads(os.environ["STACK_CONFIG"])
def log(*row):
    with open(OUT, "a") as stream:
        stream.write(json.dumps(list(row)) + "\n")
def pin(name):
    with open(os.path.join(ROOT, *name.split(".")) + ".py", "rb") as stream:
        return hashlib.sha256(stream.read()).hexdigest()
TARGETS = {name: tuple(points) for name, points in CONFIG["callback"].items()}
class Observer(cache.CacheCallbackObserver):
    targets = TARGETS
    sources = {name: pin(name) for name in TARGETS}
    def _snapshot(self, point, args, kwargs, result=None, returned=False):
        return {}
def sink(row):
    log("callback-" + row["phase"], row["point"], row["entry_qualified_before"], row.get("entry_qualified_after"))
OBSERVER = Observer("0" * 32, sink=sink, context_provider=lambda: {"pid": os.getpid()})
class Callbacks:
    def instrument(self, module):
        name = module.__name__
        log("callback-hook", name)
        if name not in TARGETS:
            return False
        try:
            changes = [(cache._function(module, point), OBSERVER.wrap(module, point)) for point in TARGETS[name]]
        except Exception as exc:
            log("callback-gap", name, str(exc))
            return False
        for (owner, method, _), wrapped in changes:
            setattr(owner, method, wrapped)
        return True
sys.meta_path.insert(0, sensor.Finder(Callbacks()))
'''
# Slot layout after import: which wrapper is where, read from code objects and `__wrapped__`.
SLOT_REPORT = '''import importlib, inspect, json, sys
def layout(cls, method, module):
    slot = vars(cls)[method]
    chain = [slot]
    while '__wrapped__' in vars(chain[-1]):
        chain.append(vars(chain[-1])['__wrapped__'])
    files = [value.__code__.co_filename for value in chain]
    return {"layers": ["lifecycle" if f.endswith("/lifecycle/sitecustomize.py") else "callback"
                       if f.endswith("vllm_cache_callback.py") else "native" if f == module.__file__ else f for f in files],
            "unwrap_native": inspect.unwrap(slot) is chain[-1] and chain[-1].__globals__ is vars(module),
            "declared_outer": [vars(value).get("guard_outer") is slot if "guard_outer" in vars(value) else None
                               for value in chain]}
'''


def _start_stacked(tmp_path, *, stacked, lifecycle, callback, pinned, program, check_code=()):
    roots = _roots(tmp_path)
    parts = {'lifecycle': _sensor(roots['lifecycle'], STACK_LIFECYCLE),
             'engine_callbacks': _sensor(roots['engine_callbacks'], STACK_CALLBACK)}
    chain = tmp_path / 'chain'
    chain.mkdir()
    (chain / 'sitecustomize.py').write_bytes(sensor_chain.render(parts, roots=roots, stacked=stacked))
    fake = tmp_path / 'fake-engine'
    for name, source in STACK_SOURCES.items():
        parts_of = name.split('.')
        for depth in range(1, len(parts_of)):
            package = fake.joinpath(*parts_of[:depth])
            package.mkdir(parents=True, exist_ok=True)
            (package / '__init__.py').touch()
        fake.joinpath(*parts_of[:-1], parts_of[-1] + '.py').write_text(source)
    out = tmp_path / 'stack.jsonl'
    guard_src = str(__import__('pathlib').Path(sensor_chain.__file__).resolve().parents[2])
    path = sensor_chain.pythonpath(parts, roots=roots).replace(sensor_chain.CHAIN_ROOT, str(chain))
    config = {'pinned': list(pinned), 'lifecycle': lifecycle, 'callback': callback, 'check_code': list(check_code)}
    env = {'PYTHONPATH': ':'.join([path, guard_src, str(fake)]), 'CHAIN_OUT': str(out), 'FAKE_ROOT': str(fake),
           'STACK_CONFIG': json.dumps(config)}
    result = subprocess.run([sys.executable, '-c', SLOT_REPORT + program], env=env, capture_output=True, text=True,
                            timeout=120)
    assert result.returncode == 0, result.stderr
    rows = [json.loads(line) for line in out.read_text().splitlines()] if out.exists() else []
    return rows, json.loads(result.stdout.splitlines()[-1]), result.stderr


RUNNER_PROGRAM = '''import vllm.v1.worker.gpu_model_runner as m
runner = m.GPUModelRunner()
assert runner._model_forward(1) == 2 and runner._update_states(5) == 5
report = {"forward": layout(m.GPUModelRunner, "_model_forward", m), "update": layout(m.GPUModelRunner, "_update_states", m)}
print(json.dumps(report))
'''
RUNNER_LIFECYCLE = {RUNNER: {'GPUModelRunner': ['_model_forward', '_update_states']}}
RUNNER_CALLBACK = {RUNNER: [FORWARD, UPDATE]}


def _calls(rows, point):
    return [row for row in rows if len(row) > 1 and row[1] == point and not row[0].endswith('-hook')]


def test_a_function_both_sensors_wrap_carries_both_wrappers_callback_innermost(tmp_path):
    rows, report, stderr = _start_stacked(tmp_path, stacked={RUNNER: [FORWARD, UPDATE]}, lifecycle=RUNNER_LIFECYCLE,
                                          callback=RUNNER_CALLBACK, pinned=[RUNNER], program=RUNNER_PROGRAM)
    assert 'GUARD_SENSOR_CHAIN' not in stderr
    # One load: the callback instruments the native functions inside the lifecycle step, exactly once,
    # then the lifecycle instruments the slots; the lifecycle source check passed.
    assert [row for row in rows if row[1] == RUNNER] == [
        ['callback-hook', RUNNER], ['lifecycle-hook', RUNNER], ['lifecycle-MODULE', RUNNER, True]]
    for point in (FORWARD, UPDATE):
        # Both hooks fire on the shared function, in the fixed order, around one native call; the
        # callback's per-call check (native code digest, slot identity) still passes before and after.
        assert _calls(rows, point) == [['lifecycle-CALL', point], ['callback-CALL', point, True, None],
                                       ['native', point], ['callback-RETURN', point, True, True],
                                       ['lifecycle-RETURN', point]]
    for key in ('forward', 'update'):
        assert report[key]['layers'] == ['lifecycle', 'callback', 'native']
        # Termination-style unwrap reaches the module's own function; the only declaration is the
        # lifecycle wrapper as the callback wrapper's outer wrapper.
        assert report[key]['unwrap_native'] is True
        assert report[key]['declared_outer'] == [None, True, None]


def test_without_the_outer_declaration_the_callback_refuses_the_stacked_slot(tmp_path):
    # Control: the declaration is what the callback check accepts; nothing else was widened.
    program = RUNNER_PROGRAM + '''slot = vars(m.GPUModelRunner)["_model_forward"]
del vars(slot)["__wrapped__"].guard_outer
runner._model_forward(1)
print(json.dumps(report))
'''
    rows, _, _ = _start_stacked(tmp_path, stacked={RUNNER: [FORWARD, UPDATE]}, lifecycle=RUNNER_LIFECYCLE,
                                callback=RUNNER_CALLBACK, pinned=[RUNNER], program=program)
    assert _calls(rows, FORWARD)[-5:] == [['lifecycle-CALL', FORWARD], ['callback-CALL', FORWARD, False, None],
                                          ['native', FORWARD], ['callback-RETURN', FORWARD, False, False],
                                          ['lifecycle-RETURN', FORWARD]]


def test_a_lifecycle_point_that_checks_the_slot_code_stays_a_gap_and_the_callback_check_is_not_widened(tmp_path):
    # A member that compares the slot's own code object (as /14 and /15 do) refuses the callback
    # wrapper: the lifecycle installs nothing on the module (MODULE verified false), the callback
    # wrappers stay with their unchanged checks, and no outer wrapper is declared.
    rows, report, stderr = _start_stacked(tmp_path, stacked={RUNNER: [FORWARD, UPDATE]}, lifecycle=RUNNER_LIFECYCLE,
                                          callback=RUNNER_CALLBACK, pinned=[RUNNER], program=RUNNER_PROGRAM,
                                          check_code=[UPDATE])
    assert 'GUARD_SENSOR_CHAIN' not in stderr
    assert [row for row in rows if row[1] == RUNNER] == [
        ['callback-hook', RUNNER], ['lifecycle-hook', RUNNER], ['lifecycle-MODULE', RUNNER, False]]
    for point in (FORWARD, UPDATE):
        assert _calls(rows, point) == [['callback-CALL', point, True, None], ['native', point],
                                       ['callback-RETURN', point, True, True]]
    for key in ('forward', 'update'):
        assert report[key]['layers'] == ['callback', 'native'] and report[key]['declared_outer'] == [None, None]


def test_a_coroutine_function_is_not_stacked(tmp_path):
    # The callback wrapper of a coroutine function is a plain function: a lifecycle wrapper over it
    # would time coroutine creation, not the awaited call. The chain refuses before the lifecycle step.
    program = '''import vllm.v1.engine.async_llm as m
print(json.dumps({"abort": layout(m.AsyncLLM, "abort", m)}))
'''
    rows, report, stderr = _start_stacked(tmp_path, stacked={ASYNC_MODULE: [ABORT]},
                                          lifecycle={ASYNC_MODULE: {'AsyncLLM': ['abort']}},
                                          callback={ASYNC_MODULE: [ABORT]}, pinned=[ASYNC_MODULE], program=program)
    assert 'GUARD_SENSOR_CHAIN_STACK_UNAVAILABLE' in stderr
    assert [row for row in rows if row[1] == ASYNC_MODULE] == [
        ['callback-hook', ASYNC_MODULE], ['lifecycle-MODULE', ASYNC_MODULE, False]]
    assert report['abort']['layers'] == ['callback', 'native'] and report['abort']['declared_outer'] == [None, None]


def test_a_stacked_slot_the_callback_left_unchanged_keeps_the_lifecycle_as_when_alone(tmp_path):
    # No callback wrapper in the slot (for example its pin did not match): nothing to stack, so the
    # load-time stacking conditions (here: a coroutine function) do not take the module from the lifecycle.
    program = '''import vllm.v1.engine.async_llm as m
print(json.dumps({"abort": layout(m.AsyncLLM, "abort", m)}))
'''
    rows, report, stderr = _start_stacked(tmp_path, stacked={ASYNC_MODULE: [ABORT]},
                                          lifecycle={ASYNC_MODULE: {'AsyncLLM': ['abort']}},
                                          callback={}, pinned=[ASYNC_MODULE], program=program)
    assert 'GUARD_SENSOR_CHAIN' not in stderr
    assert [row for row in rows if row[1] == ASYNC_MODULE] == [
        ['callback-hook', ASYNC_MODULE], ['lifecycle-hook', ASYNC_MODULE], ['lifecycle-MODULE', ASYNC_MODULE, True]]
    assert report['abort']['layers'] == ['lifecycle', 'native'] and report['abort']['declared_outer'] == [None, None]


def test_a_stacked_module_whose_lifecycle_source_check_fails_is_instrumented_by_the_callback_once(tmp_path):
    rows, report, stderr = _start_stacked(tmp_path, stacked={RUNNER: [FORWARD, UPDATE]}, lifecycle=RUNNER_LIFECYCLE,
                                          callback=RUNNER_CALLBACK, pinned=[], program=RUNNER_PROGRAM)
    assert 'GUARD_SENSOR_CHAIN' not in stderr
    # The fake bytes do not match the real lifecycle pin: native load, then the callback loader.
    assert [row for row in rows if row[1] == RUNNER] == [['lifecycle-MODULE', RUNNER, False], ['callback-hook', RUNNER]]
    assert _calls(rows, FORWARD) == [['callback-CALL', FORWARD, True, None], ['native', FORWARD],
                                     ['callback-RETURN', FORWARD, True, True]]
    assert report['forward']['layers'] == ['callback', 'native']


def _defaults():
    from guard.collectors import engine_callbacks
    import inspect
    signature = inspect.signature(engine_callbacks.prepare_assets)
    return {name: parameter.default for name, parameter in signature.parameters.items()
            if parameter.default is not inspect.Parameter.empty}


def _table_is_consistent(table, settings, profile=None):
    lifecycle = sensor_chain.lifecycle_wrap_points(profile)
    stackable = sensor_chain.lifecycle_stackable_points(profile)
    strict = sensor_chain.callback_strict_points()
    callback = sensor_chain.callback_points(settings)
    groups = (set(table['composed']), set(table['stacked']), set(table['callback_owned']))
    assert not groups[0] & groups[1] and not groups[0] & groups[2] and not groups[1] & groups[2]
    for module in table['composed']:
        assert not lifecycle.get(module, frozenset()) & callback[module], module
    for module, points in table['stacked'].items():
        assert points == sorted(lifecycle[module] & callback[module]) and points, module
        assert set(points) <= stackable[module] and not set(points) & strict.get(module, frozenset()), module
    for module in table['callback_owned']:
        assert callback[module] is None or lifecycle[module] & callback[module], module
        if callback[module] is not None:
            # Owned only because a shared point cannot carry both wrappers; those points are named.
            assert table['stack_refused'][module] and set(table['stack_refused'][module]) <= callback[module], module
    assert set(table['stack_refused']) <= set(table['callback_owned'])


def test_campaign_ownership_composes_the_request_path_and_stacks_shared_functions():
    table = sensor_chain.ownership(_defaults())
    for module in ('vllm.v1.engine.input_processor', 'vllm.v1.engine.async_llm', 'vllm.v1.engine.core',
                   'vllm.v1.core.sched.scheduler', 'vllm.v1.core.kv_cache_manager', 'vllm.v1.worker.gpu_model_runner'):
        assert module in table['composed'], module
    # 2026-12-04 "함수 단위로 겹쳐 감싸기": both sensors wrap InputBatch.remove_request (callback slot observer,
    # lifecycle /8); the function carries both wrappers instead of the module moving to the callback part.
    assert table['stacked'][CALLBACK_OWNED] == ['InputBatch.remove_request']
    _table_is_consistent(table, _defaults())


@pytest.mark.parametrize('option,module', [('request_attempts', 'vllm.v1.core.kv_cache_manager'),
                                           ('transition_dispatches', 'vllm.v1.worker.gpu_model_runner')])
def test_enabled_callback_points_that_overlap_stack_the_shared_functions(option, module):
    assert module in sensor_chain.ownership(_defaults())['composed']
    settings = {**_defaults(), option: True}
    table = sensor_chain.ownership(settings)
    assert module in table['stacked'] and module not in table['callback_owned']
    _table_is_consistent(table, settings)


def test_a_strict_callback_point_keeps_the_module_callback_owned():
    # The execution-link assignment wrapper accepts only the native function or itself in its slot:
    # a lifecycle wrapper over it would turn every call into a gap, so the module is not stacked.
    settings = {**_defaults(), 'execution_links': True}
    table = sensor_chain.ownership(settings)
    assert 'vllm.v1.engine.input_processor' in table['callback_owned']
    assert table['stack_refused']['vllm.v1.engine.input_processor'] == ['InputProcessor.assign_request_id']
    _table_is_consistent(table, settings)


def test_lifecycle_members_that_check_the_slot_code_are_never_stacked(monkeypatch):
    from guard.adapters import vllm_initialization_sensor as initialization
    from guard.adapters import vllm_profiler_sensor as profiler
    stackable = sensor_chain.lifecycle_stackable_points()
    for module, classes in profiler.TARGETS.items():
        checked = {owner + '.' + method for owner, methods in classes.items() for method in methods}
        assert not checked & stackable.get(module, frozenset()), module
    assert not set(initialization.POINTS) & stackable.get(initialization.MP, frozenset())
    # A callback wrapper under a /15 point would fail the profiler's code comparison: the module stays
    # callback-owned (the lifecycle point stays a gap) instead of widening that comparison.
    worker = profiler.WORKER
    monkeypatch.setattr(sensor_chain, 'callback_points', lambda settings: {worker: frozenset({'Worker.profile'})})
    table = sensor_chain.ownership({})
    assert table == {'composed': [], 'stacked': {}, 'callback_owned': [worker],
                     'stack_refused': {worker: ['Worker.profile']}}


def test_termination_monitoring_replaces_no_attribute_and_is_not_an_overlap():
    from guard.adapters import vllm_termination_sensor as termination
    lifecycle = sensor_chain.lifecycle_wrap_points()
    # /23 uses PEP 669 code events: its V2 runner targets compose with the callback wrappers.
    assert termination.STATES not in lifecycle and termination.RUNNER not in lifecycle
    assert termination.RUNNER in sensor_chain.ownership(_defaults())['composed']
    assert 'InputBatch.remove_request' in lifecycle[CALLBACK_OWNED]
    assert 'InputBatch.remove_request' in sensor_chain.lifecycle_stackable_points()[CALLBACK_OWNED]


def test_render_refuses_an_ownership_table_without_both_parts():
    with pytest.raises(ValueError, match='^SENSOR_CHAIN_OWNERSHIP_INVALID$'):
        sensor_chain.render({'lifecycle': 'a' * 64}, composed=(COMPOSED_MODULE,))
    with pytest.raises(ValueError, match='^SENSOR_CHAIN_OWNERSHIP_INVALID$'):
        sensor_chain.render({'lifecycle': 'a' * 64, 'engine_callbacks': 'b' * 64}, composed=('x', 'x'))
    raw = sensor_chain.render({'lifecycle': 'a' * 64, 'engine_callbacks': 'b' * 64}, composed=('b.m', 'a.m'))
    assert b"COMPOSED = frozenset(('a.m', 'b.m'))" in raw and b'STACKED = {}\n' in raw
    both = {'lifecycle': 'a' * 64, 'engine_callbacks': 'b' * 64}
    raw = sensor_chain.render(both, stacked={'s.m': ['C.g', 'C.f']})
    assert b"STACKED = {'s.m': ('C.f', 'C.g')}\n" in raw
    for stacked in ({'s.m': []}, {'s.m': ['f']}, {'s.m': ['C.f', 'C.f']}, {'a.m': ['C.f']}, ['s.m']):
        with pytest.raises(ValueError, match='^SENSOR_CHAIN_OWNERSHIP_INVALID$'):
            sensor_chain.render(both, composed=('a.m',), stacked=stacked)
    with pytest.raises(ValueError, match='^SENSOR_CHAIN_OWNERSHIP_INVALID$'):
        sensor_chain.render({'lifecycle': 'a' * 64}, stacked={'s.m': ['C.f']})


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
    stacked = {module: tuple(points) for module, points in sorted(manifest['import_ownership']['stacked'].items())}
    assert stacked and f"STACKED = {stacked!r}\n".encode() in raw
    # Any other lifecycle profile keeps the parts' own Finders (no table).
    (tmp_path / 'lifecycle' / 'manifest.json').write_text(json.dumps({'profile': 'vllm-native-lifecycle-metadata/8'}))
    other = sensor_chain.prepare(tmp_path / 'other', {name: roots[name] for name in ('lifecycle', 'engine_callbacks')})
    assert 'import_ownership' not in other
    assert b'COMPOSED = frozenset(())' in (tmp_path / 'other' / 'sitecustomize.py').read_bytes()
    assert b'STACKED = {}\n' in (tmp_path / 'other' / 'sitecustomize.py').read_bytes()


# Release composites after 0.31.0 (PR #326 catalog `vllm_lifecycle_release_catalog`): a stand-in catalog with
# the same names gives one campaign-like and one stream-like composite; without the catalog nothing changes.
RELEASE_CAMPAIGN = 'vllm-native-lifecycle-metadata/41'
RELEASE_STREAM = 'vllm-native-lifecycle-metadata/43'


def _release_catalog(monkeypatch):
    import types
    catalog = types.ModuleType(sensor_chain.RELEASE_CATALOG)
    members = {RELEASE_CAMPAIGN: ('initialization', 'profiler', 'termination'), RELEASE_STREAM: ('stream',)}
    catalog.COMPOSITE_PROFILES = frozenset(members)
    catalog.composite_members = lambda profile: members[profile] if profile in members else ()
    monkeypatch.setitem(sys.modules, sensor_chain.RELEASE_CATALOG, catalog)
    return catalog


def _prepare_with(tmp_path, profile, name):
    roots = _roots(tmp_path / name)
    for part in ('lifecycle', 'engine_callbacks'):
        _sensor(roots[part], MARK.format(name=part))
    (tmp_path / name / 'lifecycle' / 'manifest.json').write_text(json.dumps({'profile': profile}))
    (tmp_path / name / 'engine_callbacks' / 'manifest.json').write_text(json.dumps(_defaults()))
    dirs = {part: roots[part] for part in ('lifecycle', 'engine_callbacks')}
    return sensor_chain.prepared_ownership(dirs), sensor_chain.prepare(tmp_path / name / 'out', dirs)


def test_a_release_campaign_composite_composes_with_the_campaign_member_points(monkeypatch, tmp_path):
    _release_catalog(monkeypatch)
    assert sensor_chain.lifecycle_members(RELEASE_CAMPAIGN) == sensor_chain.CAMPAIGN_MEMBERS
    # Release rows change source pins only: /8, /14 and /15 points and the /23 modules are the /38 ones.
    assert sensor_chain.lifecycle_wrap_points(RELEASE_CAMPAIGN) == sensor_chain.lifecycle_wrap_points()
    assert sensor_chain.lifecycle_modules(RELEASE_CAMPAIGN) == sensor_chain.lifecycle_modules()
    table = sensor_chain.ownership(_defaults(), RELEASE_CAMPAIGN)
    assert table == sensor_chain.ownership(_defaults())
    assert table['stacked'][CALLBACK_OWNED] == ['InputBatch.remove_request']
    _table_is_consistent(table, _defaults(), RELEASE_CAMPAIGN)
    prepared, manifest = _prepare_with(tmp_path, RELEASE_CAMPAIGN, 'campaign')
    assert prepared == table and manifest['import_ownership'] == table
    raw = (tmp_path / 'campaign' / 'out' / 'sitecustomize.py').read_bytes()
    stacked = {module: tuple(points) for module, points in sorted(table['stacked'].items())}
    assert f"STACKED = {stacked!r}\n".encode() in raw


def test_a_release_stream_composite_composes_with_the_stream_member_points(monkeypatch, tmp_path):
    from guard.adapters import vllm_initialization_sensor as initialization
    from guard.adapters import vllm_lifecycle_sensor as base
    from guard.adapters import vllm_profiler_sensor as profiler
    from guard.adapters import vllm_stream_buffer_sensor as stream
    from guard.adapters import vllm_termination_sensor as termination
    _release_catalog(monkeypatch)
    assert sensor_chain.lifecycle_members(RELEASE_STREAM) == ('stream',)
    lifecycle = sensor_chain.lifecycle_wrap_points(RELEASE_STREAM)
    for module, classes in stream.TARGETS.items():
        assert lifecycle[module] == {owner + '.' + method for owner, methods in classes.items() for method in methods}
    assert 'RequestResponseCycle.send' in lifecycle['uvicorn.protocols.http.h11_impl']
    # /8 base points stay; the /14 and /15 members are not part of a stream composite.
    assert set(base.POINTS) <= set(lifecycle)
    own = {module: {owner + '.' + method for owner, methods in classes.items() for method in methods}
           for module, classes in base.POINTS.items()}
    assert not (set(initialization.POINTS) - own.get(initialization.MP, set())) & lifecycle.get(initialization.MP, frozenset())
    for module, classes in profiler.TARGETS.items():
        points = {owner + '.' + method for owner, methods in classes.items() for method in methods}
        assert not (points - own.get(module, set())) & lifecycle.get(module, frozenset()), module
    modules = sensor_chain.lifecycle_modules(RELEASE_STREAM)
    assert set(stream.SOURCE_ADDITIONS) <= modules and set(base.SOURCE_SHA) <= modules
    assert not ((set(termination.SOURCE_ADDITIONS) | set(initialization.SOURCE_ADDITIONS)) - set(base.SOURCE_SHA)) & modules
    # The /12 install compares the slot's own code object: its points never sit over a callback wrapper.
    stackable = sensor_chain.lifecycle_stackable_points(RELEASE_STREAM)
    for module, classes in stream.TARGETS.items():
        assert not stackable.get(module, frozenset()) & lifecycle[module], module
    table = sensor_chain.ownership(_defaults(), RELEASE_STREAM)
    assert table['stacked'][CALLBACK_OWNED] == ['InputBatch.remove_request']
    assert 'vllm.v1.engine.input_processor' in table['composed']
    _table_is_consistent(table, _defaults(), RELEASE_STREAM)
    prepared, manifest = _prepare_with(tmp_path, RELEASE_STREAM, 'stream')
    assert prepared == table and manifest['import_ownership'] == table


def test_without_the_release_catalog_only_the_campaign_composites_compose(monkeypatch, tmp_path):
    from guard.adapters import vllm_campaign_lifecycle_sensor as campaign
    before = sensor_chain.ownership(_defaults())
    monkeypatch.setitem(sys.modules, sensor_chain.RELEASE_CATALOG, None)  # import of the catalog fails as absent
    assert sensor_chain.release_catalog() is None
    for profile in (RELEASE_CAMPAIGN, RELEASE_STREAM):
        assert sensor_chain.lifecycle_members(profile) is None
        with pytest.raises(ValueError, match='^SENSOR_CHAIN_LIFECYCLE_PROFILE_UNAVAILABLE$'):
            sensor_chain.lifecycle_wrap_points(profile)
        prepared, manifest = _prepare_with(tmp_path, profile, profile.rpartition('/')[2])
        assert prepared is None and 'import_ownership' not in manifest
    assert sensor_chain.ownership(_defaults()) == before
    for profile in campaign.PROFILES:
        assert sensor_chain.ownership(_defaults(), profile) == before
        prepared, manifest = _prepare_with(tmp_path, profile, 'campaign-' + profile.rpartition('/')[2])
        assert prepared == before and manifest['import_ownership'] == before


def test_a_release_composite_with_an_unknown_member_is_refused(monkeypatch):
    catalog = _release_catalog(monkeypatch)
    catalog.composite_members = lambda profile: ('stream', 'unknown')
    with pytest.raises(ValueError, match='^SENSOR_CHAIN_LIFECYCLE_MEMBERS_UNKNOWN$'):
        sensor_chain.lifecycle_members(RELEASE_STREAM)
    # A profile the catalog does not list still keeps the parts' own Finders.
    assert sensor_chain.lifecycle_members('vllm-native-lifecycle-metadata/8') is None
