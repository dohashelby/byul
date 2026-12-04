"""One engine Pod, several guard sensors: a chain bootstrap (2026-11-30 decision A).

Python imports a single `sitecustomize`. Each guard sensor ships its own bootstrap
in its own directory, so only one of them could start in a Pod. The chain directory
is placed first on PYTHONPATH; its `sitecustomize` executes each selected sensor's
own bootstrap file once, in a fixed order, under a distinct module name, after
checking that file's SHA-256. Sensor files, their hashes and their manifests are
unchanged. A bootstrap that looks for the next `sitecustomize` on sys.path (the
native-input one does) finds the chain again; the chain then does nothing.

When the lifecycle and callback sensors both start, the chain lets them share each engine
module they both claim (lifecycle check and wrap first, callback wrap after it) instead of
the last-installed finder taking it alone (2026-12-04 GPU boot check finding).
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
    _guard_sensor_chain_share(added)


def _guard_sensor_chain_share(added):
    # The lifecycle and callback sensors each claim some of the same engine modules, and
    # one import can take only one finder: the later-installed callback finder used to take
    # them all, so the lifecycle sensor never checked or recorded them. Share one import
    # instead: the lifecycle loader checks, runs and wraps the original module first, then the
    # callback loader wraps it. A point both sensors wrap stays the lifecycle one; the
    # callback sensor then leaves its own gap for that module, as for any changed entry.
    import sys
    lifecycle, callbacks = added.get('lifecycle', ()), added.get('engine_callbacks', ())
    if not lifecycle or not callbacks:
        return
    if len(lifecycle) != 1 or len(callbacks) != 1:
        sys.stderr.write('GUARD_SENSOR_CHAIN_SHARED_IMPORT_UNAVAILABLE\\n')
        return
    lifecycle, callbacks = lifecycle[0], callbacks[0]

    class SharedFinder:
        def find_spec(self, fullname, path=None, target=None):
            spec = callbacks.find_spec(fullname, path, target)
            if spec is None:
                return None  # the lifecycle finder, later on sys.meta_path, still sees it
            try:
                checked = lifecycle.find_spec(fullname, path, target)
            except Exception:
                checked = None
            if (checked is not None and checked.loader is not None and checked.origin == spec.origin
                    and getattr(spec.loader, 'loader', None) is not None):
                spec.loader.loader = checked.loader
            return spec

        def invalidate_caches(self):
            callbacks.invalidate_caches()

    for index, finder in enumerate(sys.meta_path):
        if finder is callbacks:
            sys.meta_path[index] = SharedFinder()
            return
    sys.stderr.write('GUARD_SENSOR_CHAIN_SHARED_IMPORT_UNAVAILABLE\\n')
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
