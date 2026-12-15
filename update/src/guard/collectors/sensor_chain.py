"""One engine Pod, several guard sensors: a chain bootstrap (2026-11-30 decision A).

Python imports a single `sitecustomize`. Each guard sensor ships its own bootstrap
in its own directory, so only one of them could start in a Pod. The chain directory
is placed first on PYTHONPATH; its `sitecustomize` executes each selected sensor's
own bootstrap file once, in a fixed order, under a distinct module name, after
checking that file's SHA-256. Sensor files, their hashes and their manifests are
unchanged. A bootstrap that looks for the next `sitecustomize` on sys.path (the
native-input one does) finds the chain again; the chain then does nothing.

Import hooks (2026-12-04 user decision "남은 PASS 경로 세 갈래를 연다"): the lifecycle
and engine-callback sensors each insert their own import Finder at the head of
`sys.meta_path`. Started alone side by side, the callback Finder (installed later)
took every module it lists, so the lifecycle sensor never saw input_processor,
async_llm, engine.core, the scheduler, kv_cache_manager or the model runners. After
all parts have started, the chain replaces those two Finders (found as the entries
each part added to `sys.meta_path`) by one composite Finder with a per-module
ownership table fixed at prepare time:

- a module both claim without overlap is composed: the lifecycle loader runs
  inside (source check, execution of the checked code, lifecycle hooks), then the
  callback loader instruments the resulting module;
- a module both claim whose shared functions can carry both wrappers is stacked
  (2026-12-04 user decision "함수 단위로 겹쳐 감싸기", below);
- a module both claim with a shared function that cannot carry both wrappers
  stays callback-owned exactly as before (the lifecycle sensor loses it: its
  install is all-or-nothing per module); `stack_refused` names the blocking points;
- every other module goes to the one sensor that claims it.

Stacked modules, per shared function, in one fixed order: the callback wrapper is
innermost, the lifecycle wrapper outermost (lifecycle(callback(native))). The order
is the only one that keeps both sensors' checks unchanged:

- the callback install wraps only the module's own function whose code object
  matches its pinned digest (`__globals__` is the module, code digest equal). A
  lifecycle wrapper in the slot fails both checks, so the callback must see the
  native function first;
- the base lifecycle (/8) install verifies the module source and code object at
  load, before any wrapper exists, and then wraps whatever function the class
  holds; it reads the same argument and result objects. Its rows therefore keep
  their meaning; its timing (`observation_*_ns`, the call window) includes the
  callback wrapper's own work, while the callback's `native_*_ns` window holds
  the native call only;
- the /23 termination member follows `__wrapped__` (`inspect.unwrap`) to the
  native body and keeps its PEP 669 code events on the native code object.

Load sequence of a stacked module: the lifecycle loader checks and executes the
module code, then (inside its own instrument step) the callback instruments the
native functions, then the lifecycle instruments the class slots, which now hold
the callback wrappers. Finally the chain declares each lifecycle wrapper as the
callback wrapper's outer wrapper (`guard_outer`, the attribute the callback's
per-call check already accepts for the lab fault wrapper). No code digest, pin or
fingerprint check is widened: the callback still verifies the native code object
on every call, and only the slot identity accepts that one declared wrapper.

A shared point stays out of stacking (the module stays callback-owned) when
stacking would break a check instead of preserving it:

- the /14 initialization, /15 profiler and /12 stream members compare the slot's
  own code object with their pins (no unwrap), and base function points (module-level
  functions, route handler registration identity) bind the exact function;
- the execution-link assignment/grammar wrappers and the kernel-bounds wrappers
  accept only the native function or themselves in the slot (no outer wrapper);
- at load time, for a slot the callback actually replaced: a shared native
  function that is not a plain function of the
  module, is a coroutine or async generator function, or whose callback wrapper
  is not a plain `__wrapped__` wrapper of it or already has an outer wrapper. The
  chain then does not install the lifecycle on that module (the lifecycle loader
  writes its MODULE row with `verified: false`), keeps the callback wrappers and
  writes GUARD_SENSOR_CHAIN_STACK_UNAVAILABLE to stderr.

The callback instruments a stacked module exactly once: inside the lifecycle step
when the lifecycle source check passed, otherwise after the native load as before.

Composed lifecycle profiles (`lifecycle_members`): the /37·/38 campaign composites
and, when the source tree carries `guard.adapters.vllm_lifecycle_release_catalog`,
its release composites (campaign /41·/42: initialization, profiler and termination
over the /8 release rows; stream /43·/44: /12 over the /8 release rows). The
points and claimed modules of each profile come from its members' own tables; the
REQ-12 output delivery member of the campaign composites claims none (left out).
Without that catalog only /37·/38 compose; any other profile keeps the Finders.

The native-input part (its own Finder, installed last at the head of `sys.meta_path`) wraps only a
spec whose loader is a plain SourceFileLoader, so a module the composite Finder loads (a lifecycle
`CheckedLoader` or a callback loader) was silently left unobserved. `native_ownership` splits the
native modules the composite Finder claims:

- `native_composed`: no listed native function is a lifecycle or callback point. The composite
  Finder wraps that spec's loader in the native part's own `SourceLoader` (outermost): lifecycle
  check, execution and hooks, then the callback instrument, then the native attach with its own
  unchanged source, digest and slot checks;
- `native_stacked`: listed native functions the callback part also wraps, stacked per function the
  way lifecycle and callback stack (2026-12-04 "함수 단위로 겹쳐 감싸기"): callback innermost, native
  outermost. The chain records each slot before the callback instrument; after it, a changed slot is
  accepted only as the callback's own wrapper (a plain synchronous function whose `__wrapped__` is the
  slot's previous plain function of the module, no declared outer). The native attach takes those as
  declared inner wrappers (`NativeInputObserver.attach(inner=...)`): it checks the wrapped function
  against its own pins, a hook wraps and calls the inner wrapper, a non-hook slot must keep holding
  it; and the chain declares the native hook as the callback wrapper's `guard_outer`, the one outer
  wrapper the callback's per-call check accepts. Only callback points whose check accepts a declared
  outer (`callback_strict_points` left out), only input-validator hooks or non-hook functions, and
  never a module whose lifecycle and callback wrappers already stack;
- `native_refused`: any other shared point (a lifecycle point, a strict callback point, an HTTP
  handler hook, a module the callback changes as a whole or one in `stacked`). No wrap order keeps
  every check, so the module stays with the other parts and its load writes
  GUARD_SENSOR_CHAIN_NATIVE_STACK_UNAVAILABLE. Which part owns it is a user decision.

A part whose bootstrap swallows its own install failure (`FINDER_PARTS`: native-input, engine
callbacks) and adds no Finder is reported as GUARD_SENSOR_CHAIN_<PART>_UNAVAILABLE.

Sensor files are unchanged; the chain bytes (and so its SHA-256) carry the table.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re

SCHEMA = 'guard-sensor-chain/1'
CHAIN_ROOT = '/guard-sensor-chain'
# Fixed install roots of the sensors a campaign Pod may carry, in start order.
ROOTS = {'lifecycle': '/guard-lifecycle',
         'engine_callbacks': '/guard-lifecycle/engine-callbacks',
         'native_input': '/guard-native-input'}
ORDER = tuple(ROOTS)
# Directories that must be importable besides the chain (the callback bootstrap imports its package).
IMPORT_ROOTS = {'engine_callbacks'}
PROFILER_TRACES = '/guard-profiler-traces'
RECORD_TRANSPORT = '/guard-record-transport'
WORKER_SECURITY_ROOT = '/guard-worker-security'
SECURITY_SENTINEL_DENIED = '/guard-security-denied'
# Closed list of mounts a campaign engine Pod may add for the sensors: {name: (mountPath, readOnly)}.
# Order matters: a parent mount precedes its nested mounts.
OVERLAY_MOUNTS = {
    'sensor-chain': (CHAIN_ROOT, True),
    'lifecycle-assets': (ROOTS['lifecycle'], True),
    'lifecycle-data': (ROOTS['lifecycle'] + '/data', False),
    'engine-callbacks': (ROOTS['engine_callbacks'], True),
    'native-input': (ROOTS['native_input'], True),
    'native-input-data': (ROOTS['native_input'] + '/data', False),
    'profiler-traces': (PROFILER_TRACES, False),
    # PLT-09 lab transport: the engine's CA and sender certificate.
    'record-transport': (RECORD_TRANSPORT, True),
    # PLT-01·PLT-04 owned worker probe (`vllm_worker_security_sensor`): its assets, its owned
    # record sink and the read-only sentinel directory its harmless write test must be denied.
    'worker-security': (WORKER_SECURITY_ROOT, True),
    'worker-security-data': (WORKER_SECURITY_ROOT + '/data', False),
    'security-sentinel-denied': (SECURITY_SENTINEL_DENIED, True),
}
REQUIRED_MOUNTS = {'sensor-chain'}
# Each chain part and the mounts it needs. Callback rows go to the lifecycle data root as well.
PART_MOUNTS = {'lifecycle': {'lifecycle-assets', 'lifecycle-data', 'profiler-traces'},
               'engine_callbacks': {'engine-callbacks', 'lifecycle-data'},
               'native_input': {'native-input', 'native-input-data'},
               'worker_security': {'worker-security', 'worker-security-data', 'security-sentinel-denied'}}
# Parts the overlay env never names (no env key, no import root): a target declares them by
# declaring every one of their mounts (`sensor_overlay_target.declaration`).
MOUNT_DECLARED_PARTS = frozenset({'native_input', 'worker_security'})
# The two parts whose import Finders the chain composes.
COMPOSED_PARTS = ('lifecycle', 'engine_callbacks')
# Parts whose bootstrap inserts exactly one import Finder as its last install step and swallows its own
# install failure (native-input: NATIVE_INPUT_OBSERVER_UNAVAILABLE; engine callbacks: `install()` False).
# No new Finder after such a part ran means its install failed; the chain reports it under its own code.
FINDER_PARTS = frozenset({'native_input', 'engine_callbacks'})
# Interpreter of the native-input profile rows (`native_input.prepare` selects with the same value).
NATIVE_RUNTIME = 'cpython-3.12.3'
MODULE_NAME = r'[A-Za-z_][\w.]*'
# A stacked point is a method of a class of the module (`Class.method`).
POINT_NAME = r'[A-Za-z_]\w*\.[A-Za-z_]\w*'
# A native-refused point: a method (`Class.method`) or a module function (`name`).
NATIVE_POINT_NAME = r'[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)?'
# Engine-callback observer attribute -> prepared settings that create it (`EngineCallbacks.__init__`).
CALLBACK_OPTIONS = {'link': ('execution_links',), 'attempt': ('request_attempts',),
                    'transition': ('generation_transitions',), 'health': ('health_causal',),
                    'profiler': ('profiler_control',),
                    'consumption': ('runner_consumption', 'scoped_runner_consumption'),
                    'consumption_v2': ('runner_consumption', 'scoped_runner_consumption'),
                    'shard': ('worker_shards',), 'dispatch': ('transition_dispatches',),
                    'slot_sampling': ('baseline_slot_sampling',), 'baseline_graph': ('baseline_piecewise_graph',),
                    'attention_metadata': ('baseline_attention_metadata',),
                    # 2026-12-04 re-qualification candidates (REQ-10, REQ-19·REQ-20 V1 runner).
                    'sampling_limits': ('sampling_limits',), 'v1_kernel_graph': ('v1_kernel_graph',)}

_TEMPLATE = '''"""guard sensor chain: start each listed sensor bootstrap once."""
def _guard_sensor_chain():
    import hashlib
    import importlib.util
    import sys
    import types
    if '_guard_sensor_chain_started' in sys.modules:
        return
    sys.modules['_guard_sensor_chain_started'] = types.ModuleType('_guard_sensor_chain_started')
    added = {}
    for name, root, digest in PARTS:
        before = list(sys.meta_path)
        reported = False
        try:
            path = root + '/sitecustomize.py'
            with open(path, 'rb') as stream:
                raw = stream.read()
            if hashlib.sha256(raw).hexdigest() != digest:
                raise ValueError(name)
            if name in IMPORT_ROOTS and root not in sys.path:
                sys.path.append(root)
            # Each bootstrap runs as `sitecustomize`, exactly as when it starts alone: one that
            # re-executes the next sitecustomize through its own loader needs that name.
            spec = importlib.util.spec_from_file_location('sitecustomize', path)
            module = importlib.util.module_from_spec(spec)
            sys.modules['_guard_sensor_' + name] = module
            previous = sys.modules.get('sitecustomize')
            sys.modules['sitecustomize'] = module
            try:
                exec(compile(raw, path, 'exec'), module.__dict__)
            finally:
                if previous is None:
                    sys.modules.pop('sitecustomize', None)
                else:
                    sys.modules['sitecustomize'] = previous
        except Exception:
            reported = True
            sys.stderr.write('GUARD_SENSOR_CHAIN_' + name.upper() + '_UNAVAILABLE\\n')
        added[name] = [finder for finder in sys.meta_path if not any(finder is old for old in before)]
        # A part whose bootstrap swallows its own install failure inserts no Finder: report it here.
        if name in FINDER_PARTS and not added[name] and not reported:
            sys.stderr.write('GUARD_SENSOR_CHAIN_' + name.upper() + '_UNAVAILABLE\\n')
    if COMPOSED or STACKED or NATIVE_COMPOSED or NATIVE_STACKED or NATIVE_REFUSED:
        try:
            _guard_sensor_chain_compose(sys, added)
        except Exception:
            sys.stderr.write('GUARD_SENSOR_CHAIN_COMPOSE_UNAVAILABLE\\n')


def _guard_sensor_chain_compose(sys, added):
    """Replace the lifecycle and callback Finders by one Finder with the fixed ownership table."""
    import importlib.abc
    import importlib.machinery
    lifecycle, callbacks = added.get('lifecycle', []), added.get('engine_callbacks', [])
    if len(lifecycle) != 1 or len(callbacks) != 1:
        # A part that did not install has nothing to compose; anything else is unexpected. The native
        # part cannot be attached to modules the parts' own Finders keep: say so.
        if len(lifecycle) > 1 or len(callbacks) > 1:
            sys.stderr.write('GUARD_SENSOR_CHAIN_COMPOSE_UNAVAILABLE\\n')
        if NATIVE_COMPOSED or NATIVE_STACKED or NATIVE_REFUSED:
            sys.stderr.write('GUARD_SENSOR_CHAIN_NATIVE_COMPOSE_UNAVAILABLE\\n')
        return
    inner, outer = lifecycle[0], callbacks[0]
    import inspect
    import types

    # The native-input part (`vllm_native_input_runtime.SourceFinder`) wraps only a spec whose loader is a
    # plain SourceFileLoader, so it never sees a module this Finder loads. For each module of NATIVE_COMPOSED
    # (no point shared with the lifecycle or callback part) the chain attaches the native loader outermost:
    # lifecycle check, execution and hooks, then the callback instrument, then the native attach with its
    # own unchanged checks. Its Finder keeps every other module (its own SourceFileLoader path).
    native_loader = native_observer = native_writer = None
    if NATIVE_COMPOSED or NATIVE_STACKED:
        try:
            found = added.get('native_input', [])
            if len(found) != 1:
                raise ValueError('GUARD_SENSOR_CHAIN_NATIVE_COMPOSE_UNAVAILABLE')
            fields = vars(found[0])
            loader = vars(sys.modules[type(found[0]).__module__])['SourceLoader']
            if not isinstance(loader, type) or 'observer' not in fields or 'writer' not in fields:
                raise ValueError('GUARD_SENSOR_CHAIN_NATIVE_COMPOSE_UNAVAILABLE')
            native_loader, native_observer, native_writer = loader, fields['observer'], fields['writer']
        except Exception:
            sys.stderr.write('GUARD_SENSOR_CHAIN_NATIVE_COMPOSE_UNAVAILABLE\\n')

    def refuse():
        sys.stderr.write('GUARD_SENSOR_CHAIN_STACK_UNAVAILABLE\\n')
        raise ValueError('GUARD_SENSOR_CHAIN_STACK_UNAVAILABLE')

    class GuardSensorChainStack:
        """The lifecycle observer of one stacked module load: callback innermost, lifecycle outermost."""
        def __init__(self, points, observer, callbacks):
            self.points, self.observer, self.callbacks, self.done = points, observer, callbacks, False

        def __getattr__(self, attribute):
            return getattr(self.observer, attribute)

        def slots(self, module):
            found = []
            for point in self.points:
                owner, _, attribute = point.rpartition('.')
                cls = vars(module).get(owner) if owner else None
                if not isinstance(cls, type):
                    raise ValueError('GUARD_SENSOR_CHAIN_STACK_UNAVAILABLE')
                found.append((cls, attribute))
            return found

        def instrument(self, module):
            # The lifecycle loader calls this after executing the checked module code.
            self.done = True
            try:
                slots = self.slots(module)
                natives = [vars(cls).get(attribute) for cls, attribute in slots]
            except Exception:
                slots = None
            self.callbacks.instrument(module)
            if slots is None:
                refuse()
            inner = [vars(cls).get(attribute) for cls, attribute in slots]
            for native, value in zip(natives, inner):
                # A slot the callback left unchanged needs no stacking: the lifecycle installs over
                # the native function with its own checks, exactly as when it runs alone.
                if value is not native and (
                        type(native) is not types.FunctionType or native.__globals__ is not vars(module)
                        or inspect.iscoroutinefunction(native) or inspect.isasyncgenfunction(native)
                        or type(value) is not types.FunctionType
                        or vars(value).get('__wrapped__') is not native or 'guard_outer' in vars(value)):
                    refuse()
            self.observer.instrument(module)
            declared = [(value, vars(cls).get(attribute))
                        for (cls, attribute), native, value in zip(slots, natives, inner) if value is not native]
            if not all(type(wrapper) is types.FunctionType and vars(wrapper).get('__wrapped__') is value
                       for value, wrapper in declared):
                # The lifecycle stays installed; the callback reports its replaced entries as gaps.
                sys.stderr.write('GUARD_SENSOR_CHAIN_STACK_UNAVAILABLE\\n')
                return
            for value, wrapper in declared:
                value.guard_outer = wrapper

    class GuardSensorChainOnce:
        """The callback loader's installer of a stacked module: instruments once."""
        def __init__(self, stack):
            self.stack = stack

        def __getattr__(self, attribute):
            return getattr(self.stack.callbacks, attribute)

        def instrument(self, module):
            if self.stack.done:
                return False
            return self.stack.callbacks.instrument(module)

    class GuardSensorChainNative:
        """The callback loader's installer of one native-stacked module load: callback innermost, then the
        native attach over the callback wrappers it declares (NATIVE_STACKED: the shared points)."""
        def __init__(self, points, callbacks):
            self.points, self.callbacks = points, callbacks

        def __getattr__(self, attribute):
            return getattr(self.callbacks, attribute)

        def lost(self):
            # The native part does not observe this module on this boot. Never silently.
            sys.stderr.write('GUARD_SENSOR_CHAIN_NATIVE_STACK_UNAVAILABLE\\n')

        def instrument(self, module):
            try:
                slots = []
                for point in self.points:
                    owner, _, attribute = point.rpartition('.')
                    holder = vars(module).get(owner) if owner else module
                    if not isinstance(holder, (type, types.ModuleType)):
                        raise ValueError('GUARD_SENSOR_CHAIN_NATIVE_STACK_UNAVAILABLE')
                    slots.append((point, holder, attribute))
                natives = [vars(holder).get(attribute) for _, holder, attribute in slots]
            except Exception:
                slots = None
            result = self.callbacks.instrument(module)
            if slots is None:
                self.lost()
                return result
            declared = {}
            for (point, holder, attribute), native in zip(slots, natives):
                value = vars(holder).get(attribute)
                if value is native:
                    continue  # The callback left it: the native attach checks it as when alone.
                if (type(native) is not types.FunctionType or native.__globals__ is not vars(module)
                        or inspect.iscoroutinefunction(native) or inspect.isasyncgenfunction(native)
                        or type(value) is not types.FunctionType or inspect.iscoroutinefunction(value)
                        or vars(value).get('__wrapped__') is not native or 'guard_outer' in vars(value)):
                    self.lost()
                    return result
                declared[point] = value
            try:
                native_observer.attach(module, declared)
            except Exception:
                # The native SourceLoader's own report of a failed attach.
                try:
                    native_writer({'schema': 'guard-native-input-hook-gap/1',
                                   'diagnostic': 'NATIVE_INPUT_SOURCE_UNAVAILABLE', 'source_authenticated': False,
                                   'producer_registered': False, 'scope_complete': False})
                except Exception:
                    pass
                return result
            installed = vars(native_observer).get('installed')
            outers = []
            for point, holder, attribute in slots:
                if point not in declared:
                    continue
                current = vars(holder).get(attribute)
                if current is declared[point]:
                    continue  # A checked point the native part does not wrap: the callback wrapper stays.
                if (type(installed) is not dict or type(current) is not types.FunctionType
                        or installed.get((module.__name__, point)) is not current):
                    # The native attach stays installed; the callback reports its replaced entries as gaps.
                    sys.stderr.write('GUARD_SENSOR_CHAIN_NATIVE_STACK_UNAVAILABLE\\n')
                    return result
                outers.append((declared[point], current))
            for value, wrapper in outers:
                value.guard_outer = wrapper
            return result

    class GuardSensorChainFinder(importlib.abc.MetaPathFinder):
        def find_spec(self, name, path=None, target=None):
            spec = self.compose(name, path, target)
            if spec is None or spec.loader is None or target is not None:
                return spec
            if name in NATIVE_COMPOSED:
                if native_loader is None:
                    sys.stderr.write('GUARD_SENSOR_CHAIN_NATIVE_COMPOSE_UNAVAILABLE\\n')
                else:
                    spec.loader = native_loader(spec.loader, native_observer, native_writer)
            elif name in NATIVE_STACKED:
                # The callback loader keeps its installer in `callbacks`; the native attach follows it, over
                # the callback wrappers of the shared points. A module whose lifecycle and callback wrappers
                # stack already is never native-stacked (render refuses that table).
                fields = getattr(spec.loader, '__dict__', None)
                if (native_observer is None or name in STACKED or type(fields) is not dict
                        or 'callbacks' not in fields or 'loader' not in fields):
                    sys.stderr.write('GUARD_SENSOR_CHAIN_NATIVE_STACK_UNAVAILABLE\\n')
                else:
                    fields['callbacks'] = GuardSensorChainNative(NATIVE_STACKED[name], fields['callbacks'])
            elif name in NATIVE_REFUSED:
                # A native module sharing a point with the lifecycle or callback part: no wrap order keeps
                # every sensor's checks, so the native part loses it. Never silently.
                sys.stderr.write('GUARD_SENSOR_CHAIN_NATIVE_STACK_UNAVAILABLE\\n')
            return spec

        def compose(self, name, path, target):
            spec = outer.find_spec(name, path, target)
            if spec is None:
                return inner.find_spec(name, path, target)
            if name not in COMPOSED and name not in STACKED:
                return spec
            checked = inner.find_spec(name, path, target)
            fields = getattr(spec.loader, '__dict__', None)
            # The callback loader keeps the loader it wraps in `loader`; put the lifecycle
            # loader of the same file there. Anything else keeps the callback spec unchanged.
            if (checked is None or checked.loader is None or type(fields) is not dict
                    or type(fields.get('loader')) is not importlib.machinery.SourceFileLoader
                    or checked.origin != spec.origin):
                return spec
            if name in STACKED:
                # The lifecycle loader keeps its observer in `observer`, the callback loader its
                # installer in `callbacks`; both are replaced for this one load only.
                checks = getattr(checked.loader, '__dict__', None)
                if type(checks) is not dict or 'observer' not in checks or 'callbacks' not in fields:
                    return spec
                stack = GuardSensorChainStack(STACKED[name], checks['observer'], fields['callbacks'])
                checks['observer'] = stack
                fields['callbacks'] = GuardSensorChainOnce(stack)
            fields['loader'] = checked.loader
            return spec

    index = next(i for i, finder in enumerate(sys.meta_path) if finder is outer)
    sys.meta_path[index] = GuardSensorChainFinder()
    sys.meta_path[:] = [finder for finder in sys.meta_path if finder is not inner]
_guard_sensor_chain()
'''


def _sha(value):
    return type(value) is str and re.fullmatch('[0-9a-f]{64}', value) is not None


def render(parts, *, roots=None, composed=(), stacked=None, native_composed=(), native_refused=None,
           native_stacked=None):
    """`parts`: {sensor name: SHA-256 of its sitecustomize.py}. Returns the chain bootstrap bytes.

    `composed`: modules whose lifecycle and callback loaders the chain composes (`ownership`).
    `stacked`: {module: shared points} whose functions carry both wrappers (`ownership`).
    Both empty keep the two Finders as each part installed them.
    `native_composed`: native-input modules the composite Finder loads that share no point with the
    lifecycle or callback part; the chain attaches the native loader outermost (`native_ownership`).
    `native_stacked`: {module: shared points} native-input modules whose shared points carry the callback
    wrapper innermost and the native attach over it (`native_ownership`); never a `stacked` module.
    `native_refused`: {module: shared points} native-input modules that cannot carry the native wrappers
    next to the others; their load is reported on stderr. All three need the native part and both composed parts.
    """
    roots = ROOTS if roots is None else roots
    stacked = {} if stacked is None else stacked
    native_refused = {} if native_refused is None else native_refused
    native_stacked = {} if native_stacked is None else native_stacked
    if (type(parts) is not dict or not parts or set(parts) - set(ORDER) or not all(_sha(v) for v in parts.values())
            or set(roots) != set(ROOTS) or not all(type(v) is str and v.startswith('/') for v in roots.values())):
        raise ValueError('SENSOR_CHAIN_PARTS_INVALID')

    def native_table(value):
        return type(value) is dict and all(
            type(m) is str and re.fullmatch(MODULE_NAME, m) and type(p) in (tuple, list) and p
            and len(set(p)) == len(p) and all(type(v) is str and re.fullmatch(NATIVE_POINT_NAME, v) for v in p)
            for m, p in value.items())
    if (type(native_composed) not in (tuple, list)
            or not all(type(v) is str and re.fullmatch(MODULE_NAME, v) for v in native_composed)
            or len(set(native_composed)) != len(native_composed)
            or not native_table(native_refused) or not native_table(native_stacked)
            or set(native_composed) & set(native_refused) or set(native_composed) & set(native_stacked)
            or set(native_stacked) & set(native_refused) or (type(stacked) is dict and set(native_stacked) & set(stacked))
            or ((native_composed or native_refused or native_stacked)
                and not {'native_input', *COMPOSED_PARTS} <= set(parts))):
        raise ValueError('SENSOR_CHAIN_OWNERSHIP_INVALID')
    if (type(composed) not in (tuple, list) or not all(type(v) is str and re.fullmatch(MODULE_NAME, v) for v in composed)
            or len(set(composed)) != len(composed) or type(stacked) is not dict
            or not all(type(m) is str and re.fullmatch(MODULE_NAME, m) and type(p) in (tuple, list) and p
                       and len(set(p)) == len(p) and all(type(v) is str and re.fullmatch(POINT_NAME, v) for v in p)
                       for m, p in stacked.items())
            or set(composed) & set(stacked)
            or ((composed or stacked) and not set(COMPOSED_PARTS) <= set(parts))):
        raise ValueError('SENSOR_CHAIN_OWNERSHIP_INVALID')
    listed = tuple((name, roots[name], parts[name]) for name in ORDER if name in parts)
    table = {module: tuple(sorted(points)) for module, points in sorted(stacked.items())}
    native = {module: tuple(sorted(points)) for module, points in sorted(native_stacked.items())}
    header = (f'PARTS = {listed!r}\nIMPORT_ROOTS = {tuple(sorted(IMPORT_ROOTS))!r}\n'
              f'COMPOSED = frozenset({tuple(sorted(composed))!r})\n'
              f'STACKED = {table!r}\n'
              f'FINDER_PARTS = frozenset({tuple(sorted(FINDER_PARTS))!r})\n'
              f'NATIVE_COMPOSED = frozenset({tuple(sorted(native_composed))!r})\n'
              f'NATIVE_STACKED = {native!r}\n'
              f'NATIVE_REFUSED = frozenset({tuple(sorted(native_refused))!r})\n')
    return (header + _TEMPLATE).encode()


# Members the /37·/38 composites configure over the /8 base (`vllm_campaign_lifecycle_sensor`).
CAMPAIGN_MEMBERS = ('initialization', 'profiler', 'termination')
# /37 (0.30.0) configures initialization and profiler only; its /23 file supplies the checkpoint writer.
CAMPAIGN_030_MEMBERS = ('initialization', 'profiler')
# Adapter module of each lifecycle member file (installed unchanged; its point tables are read here).
MEMBER_ADAPTERS = {'initialization': 'vllm_initialization_sensor', 'profiler': 'vllm_profiler_sensor',
                   'termination': 'vllm_termination_sensor', 'stream': 'vllm_stream_buffer_sensor'}
# Members left out of the chain tables, as /37·/38 leave them out (`CAMPAIGN_MEMBERS`): the REQ-12 output
# delivery member (`vllm_output_delivery_sensor`) wraps only vllm.v1.engine.output_processor points, a module
# no callback claims, and adds no source pin, so it changes no claimed module and no import ownership.
CHAIN_SILENT_MEMBERS = frozenset({'output'})
# Release composites after 0.31.0 (campaign /41·/42, stream /43·/44): optional until that catalog ships.
RELEASE_CATALOG = 'guard.adapters.vllm_lifecycle_release_catalog'


def release_catalog():
    """The release composite catalog module, or None when this source tree does not carry it.

    Only the catalog module's own absence is tolerated; any other import failure propagates.
    """
    import importlib
    try:
        return importlib.import_module(RELEASE_CATALOG)
    except ModuleNotFoundError as error:
        if error.name != RELEASE_CATALOG:
            raise
        return None


def lifecycle_members(profile=None):
    """Members a composed lifecycle profile configures over the /8 base, or None when the chain does
    not compose that profile.

    `None` (the default tables) and /38 carry initialization, profiler and termination. /37 configures
    initialization and profiler only: its /23 file lends the checkpoint writer and never calls
    `termination.configure(base)` (`vllm_campaign_lifecycle_sensor._private_base`), so the termination
    member claims no module and observes no point there. A release composite carries its catalog
    members (campaign: the same three with the release rows; stream: /12 alone); release rows change
    source pins only, never points. The REQ-12 output delivery member of /37·/38 and of the release
    campaigns is left out (`CHAIN_SILENT_MEMBERS`).
    """
    from guard.adapters import vllm_campaign_lifecycle_sensor as campaign
    if profile is None:
        return CAMPAIGN_MEMBERS
    if type(profile) is not str:
        return None
    if profile == campaign.CAMPAIGN_030_PROFILE:
        return CAMPAIGN_030_MEMBERS
    if profile in campaign.PROFILES:
        return CAMPAIGN_MEMBERS
    catalog = release_catalog()
    if catalog is None or profile not in catalog.COMPOSITE_PROFILES:
        return None
    listed = tuple(catalog.composite_members(profile))
    members = tuple(member for member in listed if member not in CHAIN_SILENT_MEMBERS)
    if (not members or len(set(listed)) != len(listed)
            or set(members) - set(MEMBER_ADAPTERS)):
        raise ValueError('SENSOR_CHAIN_LIFECYCLE_MEMBERS_UNKNOWN')
    return members


def _members(profile):
    members = lifecycle_members(profile)
    if members is None:
        raise ValueError('SENSOR_CHAIN_LIFECYCLE_PROFILE_UNAVAILABLE')
    return members


def _member_sensor(member):
    import importlib
    return importlib.import_module('guard.adapters.' + MEMBER_ADAPTERS[member])


def _class_points(targets):
    return {module: {owner + '.' + method for owner, methods in classes.items() for method in methods}
            for module, classes in targets.items()}


def _member_points(member):
    """{module: points} whose attributes a member replaces. Every member compares the slot's own code
    object with its pins (no unwrap). The /23 termination member observes its targets through PEP 669
    code events and replaces no attribute."""
    sensor = _member_sensor(member)
    if member == 'initialization':
        return {sensor.MP: set(sensor.POINTS)}
    if member == 'profiler':
        points = _class_points(sensor.TARGETS)
        points.setdefault(sensor.ROUTER, set()).update((*sensor.API_POINTS, *sensor.API_POINTS.values()))
        return points
    if member == 'stream':
        return _class_points(sensor.TARGETS)
    return {}


def lifecycle_wrap_points(profile=None):
    """{module: points} whose attributes the lifecycle profile replaces: /8 base, then each member
    (/14 initialization, /15 profiler, /12 stream). The /23 termination member replaces no attribute,
    so a callback wrapper installed after it does not disturb it. /25, the 0.30.0 rows and the release
    catalog rows change source pins only. `profile` None: the /37·/38 tables."""
    from guard.adapters import vllm_lifecycle_sensor as base
    members = _members(profile)
    points = {}
    def add(module, values):
        points.setdefault(module, set()).update(values)
    for module, values in _class_points(base.POINTS).items():
        add(module, values)
    for module, names in base.FUNCTION_POINTS.items():
        add(module, names)
    for member in members:
        for module, values in _member_points(member).items():
            add(module, values)
    return {module: frozenset(values) for module, values in points.items()}


def lifecycle_modules(profile=None):
    """Every module the lifecycle profile's Finder claims (its source pin table: /8 and each member)."""
    from guard.adapters import vllm_lifecycle_sensor as base
    modules = set(base.SOURCE_SHA)
    for member in _members(profile):
        modules.update(_member_sensor(member).SOURCE_ADDITIONS)
    return frozenset(modules)


def callback_points(settings):
    """{module: points the callback sensor may replace with these prepared settings, or None for a module
    it changes as a whole}. A superset: a point of an observer the settings leave off is left out only
    when no other observer owns it."""
    from guard.adapters import vllm_engine_callback_sensor as sensor
    if {attribute for attribute, _ in sensor.OPTIONAL} != set(CALLBACK_OPTIONS):
        raise ValueError('SENSOR_CHAIN_CALLBACK_OPTIONS_CHANGED')
    if type(settings) is not dict:
        raise ValueError('SENSOR_CHAIN_CALLBACK_SETTINGS_INVALID')
    enabled = {attribute for attribute, keys in CALLBACK_OPTIONS.items() if any(settings.get(k) is True for k in keys)}
    whole = set()
    if settings.get('execution_links') is True and settings.get('supply_roots'):
        whole |= set(sensor.auxiliary_link.MODULES)
    if settings.get('baseline_profiler_local') is True:
        whole |= set(sensor.profiler_local.SPECS)
    if settings.get('lab_kernel_checks') is True:
        whole |= {*sensor.kernel_bounds.TARGETS, *sensor.graph_replay.TARGETS}
    if 'shard' in enabled:
        whole.add(sensor.worker_shard.LOADER)
    result = {}
    for module, listed in sensor.MODULES.items():
        if module in whole:
            result[module] = None
            continue
        points = set()
        if module == sensor.SLOT_MODULE:
            points |= {*sensor.SLOT_TARGETS[module], *sensor.BASELINE_SLOT_EXTRA,
                       *sensor.slot_sampling.TARGETS.get(module, ())}
        for point in listed:
            owners = {attribute for attribute, targets in sensor.OPTIONAL if point in targets.get(module, ())}
            if not owners or owners & enabled:
                points.add(point)
        result[module] = frozenset(points)
    return result


def lifecycle_stackable_points(profile=None):
    """{module: lifecycle points that may sit over a callback wrapper}: the /8 base class-method points.

    Left out: every member point of the profile (/14 initialization, /15 profiler and /12 stream
    installs compare the slot's own code object with their pins, without unwrapping) and /8 function
    points (module functions; the route handler registration binds the exact function)."""
    from guard.adapters import vllm_lifecycle_sensor as base
    checked = {}
    for member in _members(profile):
        for module, values in _member_points(member).items():
            checked.setdefault(module, set()).update(values)
    return {module: frozenset(values) - checked.get(module, set())
            for module, values in _class_points(base.POINTS).items()}


def callback_strict_points():
    """{module: callback points whose per-call check accepts only the native function or the callback's
    own wrapper in the slot (no declared outer wrapper)}: the execution-link assignment and grammar
    wrappers (`ExecutionLinkObserver._wrap_function`) and the kernel-bounds module functions. Every other
    callback point is wrapped by `CacheCallbackObserver.wrap` or `QualifiedObserver.wrap`, whose check
    also accepts the wrapper's declared `guard_outer`."""
    from guard.adapters import vllm_engine_callback_sensor as sensor
    strict = {sensor.execution_link.INPUT: {'InputProcessor.assign_request_id'},
              sensor.execution_link.STRUCTURED: {'apply_grammar_bitmask'}}
    for module, points in sensor.kernel_bounds.TARGETS.items():
        strict.setdefault(module, set()).update(points)
    return {module: frozenset(points) for module, points in strict.items()}


def ownership(callback_settings, profile=None):
    """The import ownership table for a composed lifecycle part (`profile`; None: /37·/38) next to the
    callback part.

    Returns, over the modules both Finders claim, {'composed': [...], 'stacked': {module: [points]},
    'callback_owned': [...], 'stack_refused': {module: [points]}}. `stacked` lists the shared points
    that carry both wrappers (callback innermost); `stack_refused` names, per callback-owned module,
    the lifecycle points the callback part takes from the lifecycle part (the blocking shared points,
    or every lifecycle point of a module the callback changes as a whole).
    """
    lifecycle = lifecycle_wrap_points(profile)
    stackable = lifecycle_stackable_points(profile)
    strict = callback_strict_points()
    claimed = lifecycle_modules(profile)
    composed, stacked, owned, refused = [], {}, [], {}
    for module, points in sorted(callback_points(callback_settings).items()):
        if module not in claimed:
            continue
        mine = lifecycle.get(module, frozenset())
        if points is None:
            owned.append(module)
            if mine:
                refused[module] = sorted(mine)
            continue
        shared = points & mine
        if not shared:
            composed.append(module)
            continue
        blocking = {point for point in shared
                    if point not in stackable.get(module, frozenset()) or point in strict.get(module, frozenset())}
        if blocking:
            owned.append(module)
            refused[module] = sorted(blocking)
        else:
            stacked[module] = sorted(shared)
    return {'composed': composed, 'stacked': stacked, 'callback_owned': owned, 'stack_refused': refused}


def native_ownership(native_profile, callback_settings, profile=None):
    """Native-input modules the composite Finder loads (claimed by the composed lifecycle `profile`, None:
    /37·/38, or by the callback part with these settings), split by shared points.

    `native_profile`: the native-input profile row (`vllm_native_input_profiles.select`). The native install
    is all-or-nothing per module: every listed function (hooks and checked functions) must be the module's
    own plain function with its pinned body digest, and on every call each slot must hold the native
    function, the native wrapper, or the inner wrapper the chain declared at attach.

    A listed function only the callback part also wraps stacks per function, callback innermost and native
    outermost (`native_stacked`), when the callback's per-call check accepts a declared outer wrapper (not a
    `callback_strict_points` point), the listed function is an input-validator hook or a checked function
    without a hook (an HTTP handler hook binds the exact function), and the module's lifecycle and callback
    wrappers do not stack already (`ownership` `stacked`). Every other shared function (a lifecycle point,
    a module the callback changes as a whole) blocks the module (`native_refused`): no wrap order keeps
    every check.

    Returns {'native_composed': [modules], 'native_stacked': {module: [shared points]},
    'native_refused': {module: [blocking points]}}.
    """
    if type(native_profile) is not dict or type(native_profile.get('sources')) is not dict:
        raise ValueError('SENSOR_CHAIN_NATIVE_PROFILE_INVALID')
    lifecycle = lifecycle_wrap_points(profile)
    claimed = lifecycle_modules(profile)
    callback = callback_points(callback_settings)
    strict = callback_strict_points()
    stacked = ownership(callback_settings, profile)['stacked']
    composed, native_stacked, refused = [], {}, {}
    for module, pin in sorted(native_profile['sources'].items()):
        if module not in claimed and module not in callback:
            continue  # The native Finder's own SourceFileLoader path keeps it.
        functions = pin.get('functions') if type(pin) is dict else None
        hooks = pin.get('hooks', {}) if type(pin) is dict else None
        if (type(functions) is not list or not functions or not all(type(v) is str for v in functions)
                or type(hooks) is not dict or not all(type(v) is dict for v in hooks.values())):
            raise ValueError('SENSOR_CHAIN_NATIVE_PROFILE_INVALID')
        if module in callback and callback[module] is None:
            refused[module] = sorted(functions)
            continue
        mine = callback.get(module, frozenset())
        blocking = set(functions) & lifecycle.get(module, frozenset())
        shared = (set(functions) & mine) - blocking
        blocking |= {point for point in shared
                     if module in stacked or point in strict.get(module, frozenset())
                     or (point in hooks and hooks[point].get('kind') != 'input-validator')}
        if blocking:
            refused[module] = sorted(blocking)
        elif shared:
            native_stacked[module] = sorted(shared)
        else:
            composed.append(module)
    return {'native_composed': composed, 'native_stacked': native_stacked, 'native_refused': refused}


def _prepared_manifest(directory):
    path = Path(directory) / 'manifest.json'
    if path.is_symlink() or not path.is_file():
        return None
    value = json.loads(path.read_text(encoding='utf-8'))
    return value if type(value) is dict else None


def prepared_ownership(prepared_dirs):
    """The table for prepared parts, or None when the chain keeps the parts' own Finders.

    Composition needs both parts, a composed lifecycle profile (`lifecycle_members`: the /37·/38
    campaign composites, and the release catalog's campaign and stream composites when that catalog
    is present) and the callback manifest's options. With a prepared native-input part the table also
    carries `native_composed`, `native_stacked` and `native_refused` (`native_ownership`) for the profile row of the image
    its manifest names; a native manifest without such a row is refused.
    """
    if not set(COMPOSED_PARTS) <= set(prepared_dirs):
        return None
    lifecycle = _prepared_manifest(prepared_dirs['lifecycle'])
    callbacks = _prepared_manifest(prepared_dirs['engine_callbacks'])
    if lifecycle is None or callbacks is None:
        return None
    profile = lifecycle.get('profile')
    if type(profile) is not str or lifecycle_members(profile) is None:
        return None
    table = ownership(callbacks, profile)
    if 'native_input' in prepared_dirs:
        # The native part's prepared manifest names its image; `native_input.prepare` refuses an image
        # without a profile row, so a missing row here is an error, never a silent skip.
        native = _prepared_manifest(prepared_dirs['native_input'])
        image = native.get('image') if native is not None else None
        if type(image) is not str:
            raise ValueError('SENSOR_CHAIN_NATIVE_PROFILE_UNAVAILABLE')
        from guard.adapters import vllm_native_input_profiles as native_profiles
        try:
            selected = native_profiles.select(image, runtime=NATIVE_RUNTIME)
        except ValueError:
            raise ValueError('SENSOR_CHAIN_NATIVE_PROFILE_UNAVAILABLE') from None
        table.update(native_ownership(selected, callbacks, profile))
    return table


def pythonpath(parts, *, roots=None):
    """The engine container's PYTHONPATH: the chain first, then importable sensor roots."""
    roots = ROOTS if roots is None else roots
    return ':'.join([CHAIN_ROOT, *(roots[name] for name in ORDER if name in parts and name in IMPORT_ROOTS)])


def prepare(output, prepared_dirs):
    """Write the chain for prepared sensor directories {name: dir}; returns its manifest.

    Each directory is that sensor's own prepared output (it holds `sitecustomize.py`).
    """
    if type(prepared_dirs) is not dict or not prepared_dirs or set(prepared_dirs) - set(ORDER):
        raise ValueError('SENSOR_CHAIN_PARTS_INVALID')
    parts = {}
    for name, directory in prepared_dirs.items():
        source = Path(directory) / 'sitecustomize.py'
        if source.is_symlink() or not source.is_file():
            raise ValueError('SENSOR_CHAIN_BOOTSTRAP_UNAVAILABLE')
        parts[name] = hashlib.sha256(source.read_bytes()).hexdigest()
    table = prepared_ownership(prepared_dirs)
    table = {} if table is None else table
    bootstrap = render(parts, composed=tuple(table.get('composed', ())), stacked=table.get('stacked'),
                       native_composed=tuple(table.get('native_composed', ())),
                       native_stacked=table.get('native_stacked'), native_refused=table.get('native_refused'))
    table = table or None
    output = Path(output)
    output.mkdir(parents=True, exist_ok=False)
    (output / 'sitecustomize.py').write_bytes(bootstrap)
    manifest = {'schema': SCHEMA, 'root': CHAIN_ROOT, 'pythonpath': pythonpath(parts),
                'parts': [{'name': name, 'root': ROOTS[name], 'sitecustomize_sha256': parts[name]}
                          for name in ORDER if name in parts],
                'sitecustomize_sha256': hashlib.sha256(bootstrap).hexdigest()}
    if table is not None:
        manifest['import_ownership'] = table
    (output / 'manifest.json').write_text(json.dumps(manifest, sort_keys=True, indent=1) + '\n', encoding='utf-8')
    return manifest
