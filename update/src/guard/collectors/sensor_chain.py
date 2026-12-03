"""One engine Pod, several guard sensors: a chain bootstrap (2026-11-30 decision A).

Python imports a single `sitecustomize`. Each guard sensor ships its own bootstrap
in its own directory, so only one of them could start in a Pod. The chain directory
is placed first on PYTHONPATH; its `sitecustomize` executes each selected sensor's
own bootstrap file once, in a fixed order, under a distinct module name, after
checking that file's SHA-256. Sensor files, their hashes and their manifests are
unchanged. A bootstrap that looks for the next `sitecustomize` on sys.path (the
native-input one does) finds the chain again; the chain then does nothing.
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

_TEMPLATE = '''"""guard sensor chain: start each listed sensor bootstrap once."""
def _guard_sensor_chain():
    import hashlib
    import importlib.util
    import sys
    import types
    if '_guard_sensor_chain_started' in sys.modules:
        return
    sys.modules['_guard_sensor_chain_started'] = types.ModuleType('_guard_sensor_chain_started')
    for name, root, digest in PARTS:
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
_guard_sensor_chain()
'''


def _sha(value):
    return type(value) is str and re.fullmatch('[0-9a-f]{64}', value) is not None


def render(parts, *, roots=None):
    """`parts`: {sensor name: SHA-256 of its sitecustomize.py}. Returns the chain bootstrap bytes."""
    roots = ROOTS if roots is None else roots
    if (type(parts) is not dict or not parts or set(parts) - set(ORDER) or not all(_sha(v) for v in parts.values())
            or set(roots) != set(ROOTS) or not all(type(v) is str and v.startswith('/') for v in roots.values())):
        raise ValueError('SENSOR_CHAIN_PARTS_INVALID')
    listed = tuple((name, roots[name], parts[name]) for name in ORDER if name in parts)
    header = f'PARTS = {listed!r}\nIMPORT_ROOTS = {tuple(sorted(IMPORT_ROOTS))!r}\n'
    return (header + _TEMPLATE).encode()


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
    bootstrap = render(parts)
    output = Path(output)
    output.mkdir(parents=True, exist_ok=False)
    (output / 'sitecustomize.py').write_bytes(bootstrap)
    manifest = {'schema': SCHEMA, 'root': CHAIN_ROOT, 'pythonpath': pythonpath(parts),
                'parts': [{'name': name, 'root': ROOTS[name], 'sitecustomize_sha256': parts[name]}
                          for name in ORDER if name in parts],
                'sitecustomize_sha256': hashlib.sha256(bootstrap).hexdigest()}
    (output / 'manifest.json').write_text(json.dumps(manifest, sort_keys=True, indent=1) + '\n', encoding='utf-8')
    return manifest
