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

- a module both sensors claim and whose replaced attributes overlap stays
  callback-owned exactly as before (the lifecycle sensor loses it: its install is
  all-or-nothing per module, and the callback install refuses a function that is
  not the module's own);
- a module both claim without overlap is composed: the lifecycle loader runs
  inside (source check, execution of the checked code, lifecycle hooks), then the
  callback loader instruments the resulting module;
- every other module goes to the one sensor that claims it.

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
}
REQUIRED_MOUNTS = {'sensor-chain'}
# Each chain part and the mounts it needs. Callback rows go to the lifecycle data root as well.
PART_MOUNTS = {'lifecycle': {'lifecycle-assets', 'lifecycle-data', 'profiler-traces'},
               'engine_callbacks': {'engine-callbacks', 'lifecycle-data'},
               'native_input': {'native-input', 'native-input-data'}}
# The two parts whose import Finders the chain composes.
COMPOSED_PARTS = ('lifecycle', 'engine_callbacks')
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
            sys.stderr.write('GUARD_SENSOR_CHAIN_' + name.upper() + '_UNAVAILABLE\\n')
        added[name] = [finder for finder in sys.meta_path if not any(finder is old for old in before)]
    if COMPOSED:
        try:
            _guard_sensor_chain_compose(sys, added)
        except Exception:
            sys.stderr.write('GUARD_SENSOR_CHAIN_COMPOSE_UNAVAILABLE\\n')


def _guard_sensor_chain_compose(sys, added):
    """Replace the lifecycle and callback Finders by one Finder with the fixed ownership table."""
    import importlib.abc
    import importlib.machinery
    lifecycle, callbacks = added.get('lifecycle', []), added.get('engine_callbacks', [])
    if not lifecycle and not callbacks:
        return
    if len(lifecycle) != 1 or len(callbacks) != 1:
        # A part that did not install has nothing to compose; anything else is unexpected.
        if len(lifecycle) > 1 or len(callbacks) > 1:
            sys.stderr.write('GUARD_SENSOR_CHAIN_COMPOSE_UNAVAILABLE\\n')
        return
    inner, outer = lifecycle[0], callbacks[0]

    class GuardSensorChainFinder(importlib.abc.MetaPathFinder):
        def find_spec(self, name, path=None, target=None):
            spec = outer.find_spec(name, path, target)
            if spec is None:
                return inner.find_spec(name, path, target)
            if name not in COMPOSED:
                return spec
            checked = inner.find_spec(name, path, target)
            fields = getattr(spec.loader, '__dict__', None)
            # The callback loader keeps the loader it wraps in `loader`; put the lifecycle
            # loader of the same file there. Anything else keeps the callback spec unchanged.
            if (checked is None or checked.loader is None or type(fields) is not dict
                    or type(fields.get('loader')) is not importlib.machinery.SourceFileLoader
                    or checked.origin != spec.origin):
                return spec
            fields['loader'] = checked.loader
            return spec

    index = next(i for i, finder in enumerate(sys.meta_path) if finder is outer)
    sys.meta_path[index] = GuardSensorChainFinder()
    sys.meta_path[:] = [finder for finder in sys.meta_path if finder is not inner]
_guard_sensor_chain()
'''


def _sha(value):
    return type(value) is str and re.fullmatch('[0-9a-f]{64}', value) is not None


def render(parts, *, roots=None, composed=()):
    """`parts`: {sensor name: SHA-256 of its sitecustomize.py}. Returns the chain bootstrap bytes.

    `composed`: modules whose lifecycle and callback loaders the chain composes (`ownership`).
    Empty keeps the two Finders as each part installed them.
    """
    roots = ROOTS if roots is None else roots
    if (type(parts) is not dict or not parts or set(parts) - set(ORDER) or not all(_sha(v) for v in parts.values())
            or set(roots) != set(ROOTS) or not all(type(v) is str and v.startswith('/') for v in roots.values())):
        raise ValueError('SENSOR_CHAIN_PARTS_INVALID')
    if (type(composed) not in (tuple, list) or not all(type(v) is str and re.fullmatch(r'[A-Za-z_][\w.]*', v) for v in composed)
            or len(set(composed)) != len(composed) or (composed and not set(COMPOSED_PARTS) <= set(parts))):
        raise ValueError('SENSOR_CHAIN_OWNERSHIP_INVALID')
    listed = tuple((name, roots[name], parts[name]) for name in ORDER if name in parts)
    header = (f'PARTS = {listed!r}\nIMPORT_ROOTS = {tuple(sorted(IMPORT_ROOTS))!r}\n'
              f'COMPOSED = frozenset({tuple(sorted(composed))!r})\n')
    return (header + _TEMPLATE).encode()


def lifecycle_wrap_points():
    """{module: points} whose attributes the campaign lifecycle members replace (/8 base, /14 initialization,
    /15 profiler). The /23 termination member observes its targets through PEP 669 code events and
    replaces no attribute, so a callback wrapper installed after it does not disturb it. /25 and the
    0.30.0 release rows change source pins only."""
    from guard.adapters import vllm_initialization_sensor as initialization
    from guard.adapters import vllm_lifecycle_sensor as base
    from guard.adapters import vllm_profiler_sensor as profiler
    points = {}
    def add(module, values):
        points.setdefault(module, set()).update(values)
    for module, classes in base.POINTS.items():
        add(module, (owner + '.' + method for owner, methods in classes.items() for method in methods))
    for module, names in base.FUNCTION_POINTS.items():
        add(module, names)
    add(initialization.MP, initialization.POINTS)
    for module, classes in profiler.TARGETS.items():
        add(module, (owner + '.' + method for owner, methods in classes.items() for method in methods))
    add(profiler.ROUTER, (*profiler.API_POINTS, *profiler.API_POINTS.values()))
    return {module: frozenset(values) for module, values in points.items()}


def lifecycle_modules():
    """Every module the campaign lifecycle Finder claims (its source pin table, all members)."""
    from guard.adapters import vllm_initialization_sensor as initialization
    from guard.adapters import vllm_lifecycle_sensor as base
    from guard.adapters import vllm_profiler_sensor as profiler
    from guard.adapters import vllm_termination_sensor as termination
    return frozenset({*base.SOURCE_SHA, *initialization.SOURCE_ADDITIONS, *profiler.SOURCE_ADDITIONS,
                      *termination.SOURCE_ADDITIONS})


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


def ownership(callback_settings):
    """The import ownership table for a campaign lifecycle part next to the callback part.

    Returns {'composed': [...], 'callback_owned': [...]} over the modules both Finders claim.
    """
    lifecycle = lifecycle_wrap_points()
    claimed = lifecycle_modules()
    composed, owned = [], []
    for module, points in sorted(callback_points(callback_settings).items()):
        if module not in claimed:
            continue
        if points is None or points & lifecycle.get(module, frozenset()):
            owned.append(module)
        else:
            composed.append(module)
    return {'composed': composed, 'callback_owned': owned}


def _prepared_manifest(directory):
    path = Path(directory) / 'manifest.json'
    if path.is_symlink() or not path.is_file():
        return None
    value = json.loads(path.read_text(encoding='utf-8'))
    return value if type(value) is dict else None


def prepared_ownership(prepared_dirs):
    """The table for prepared parts, or None when the chain keeps the parts' own Finders.

    Composition needs both parts, a campaign lifecycle profile (its members' points are the
    ones `lifecycle_wrap_points` knows) and the callback manifest's options.
    """
    if not set(COMPOSED_PARTS) <= set(prepared_dirs):
        return None
    from guard.adapters import vllm_campaign_lifecycle_sensor as campaign
    lifecycle = _prepared_manifest(prepared_dirs['lifecycle'])
    callbacks = _prepared_manifest(prepared_dirs['engine_callbacks'])
    if lifecycle is None or callbacks is None or lifecycle.get('profile') not in campaign.PROFILES:
        return None
    return ownership(callbacks)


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
    bootstrap = render(parts, composed=tuple(table['composed']) if table is not None else ())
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
