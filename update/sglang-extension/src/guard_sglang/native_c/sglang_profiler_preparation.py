"""Assemble opt-in candidate assets; does not start or qualify an engine."""
from pathlib import Path
import re
import uuid
from guard.models import canonical_json, sha256_hex
from guard.adapters import vllm_lifecycle_sensor as lifecycle_base
from . import sglang_profiler_sensor as sensor
from .sglang_serving_sources import source_profile

ROOT = Path(__file__).parent
PRIVACY_SHA256 = '99856447cc643b4597851b6e330d6744e6ca11d3ff0c94493b6df07a8a5b7e4a'
SESSION_SENSOR_SHA256 = 'ff9388f4512175f4ea51e99605f720015436e19bfb0728f83940345e1556cdd9'
SESSION_SENSOR_FILE = 'guard_profiler_session_sensor.py'
SESSION_PROFILE = 'sglang-native-profiler-session-metadata/1'


def entry_assets(bootstrap, *, filename="bootstrap.py", namespace="_guard_sglang_profiler_bootstrap"):
    """Render one checked entry for the selected private bootstrap."""
    if filename not in {"bootstrap.py", "combined-bootstrap.py"} or namespace not in {
            "_guard_sglang_profiler_bootstrap", "_guard_sglang_combined_bootstrap"}:
        raise ValueError("SGLANG_BOOTSTRAP_ENTRY_INVALID")
    entries = {}
    # Both entries load exactly the same private module; explicit launch also
    # checks installation if interpreter startup skipped the child hook.
    load = f'''import hashlib, importlib.util, sys
from pathlib import Path
path = Path('/guard-lifecycle/{filename}')
raw = path.read_bytes()
if (path.is_symlink() or path.parent.is_symlink() or len(raw) > 262144
        or hashlib.sha256(raw).hexdigest() != {sha256_hex(bootstrap)!r}):
    raise RuntimeError('SGLANG_PROFILER_BOOTSTRAP_SOURCE_CHANGED')
name = {namespace!r}
module = sys.modules.get(name)
if module is None:
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    exec(compile(raw, str(path), 'exec', dont_inherit=True, optimize=0), vars(module))
elif getattr(module, '__file__', None) != str(path):
    raise RuntimeError('SGLANG_PROFILER_BOOTSTRAP_NAMESPACE_IN_USE')
'''
    entries['launch.py'] = (load + '\nmodule.launch(sys.argv[1:])\n').encode()
    # Python swallows sitecustomize exceptions by default. Exit before native
    # startup instead, and do not print exception text or configuration values.
    entries['sitecustomize.py'] = ('''def _guard_profiler_start():
    import os
    try:
        import importlib.machinery
        import sys
        from pathlib import Path
        current = sys.modules[__name__]
        current.__dict__.pop('_guard_profiler_start', None)
        own = Path('/guard-lifecycle').resolve()
        search = [entry for entry in sys.path if Path(entry or '.').resolve() != own]
        sys.path[:] = search
        original = importlib.machinery.PathFinder.find_spec('sitecustomize', search)
        if original is not None and original.loader is not None:
            current.__file__, current.__loader__, current.__spec__ = original.origin, original.loader, original
            current.__package__, current.__cached__ = original.parent, original.cached
            original.loader.exec_module(current)
''' + ''.join('        ' + line + '\n' for line in load.splitlines()) + '''        module.install()
    except BaseException:
        os.write(2, b'SGLANG_PROFILER_CHILD_BOOTSTRAP_UNAVAILABLE\\n')
        os._exit(78)
_guard_profiler_start()
''').encode()
    if namespace == '_guard_sglang_combined_bootstrap':
        entries = {name: raw.replace(b'SGLANG_PROFILER_', b'SGLANG_COMBINED_') for name, raw in entries.items()}
    return entries


def candidate_assets(version, *, session_identity=False):
    if type(session_identity) is not bool:
        raise ValueError('SGLANG_PROFILER_SESSION_MODE_INVALID')
    profile = source_profile(version)
    # Read the unchanged upstream helper, rather than shipping a second copy.
    base = Path(lifecycle_base.__file__).read_bytes()
    catalog = (ROOT / 'assets/sglang_serving_sources.json').read_bytes()
    if sha256_hex(base) != sensor.BASE_SHA256 or sha256_hex(catalog) != sensor.CATALOG_SHA256:
        raise ValueError('SGLANG_PROFILER_PREPARATION_SOURCE_CHANGED')
    observer = (ROOT / 'sglang_profiler_sensor.py').read_bytes()
    sealed_helper = (ROOT / 'sglang_sealed_session.py').read_bytes()
    if sha256_hex(sealed_helper) != sensor.SEALED_HELPER_SHA256:
        raise ValueError('SGLANG_PROFILER_PREPARATION_SOURCE_CHANGED')
    privacy = (ROOT / 'sglang_termination_launcher.py').read_bytes()
    if sha256_hex(privacy) != PRIVACY_SHA256:
        raise ValueError('SGLANG_PROFILER_PREPARATION_SOURCE_CHANGED')
    assets = {'guard_lifecycle_base.py': base, 'guard_lifecycle_sensor.py': observer,
              'sglang_serving_sources.json': catalog, 'guard_private_args_base.py': privacy,
              'guard_sealed_session.py': sealed_helper}
    if session_identity:
        session_sensor = (ROOT.parent / 'native_b/assets/sglang_profiler_session_overlay_v1.py.txt').read_bytes()
        if sha256_hex(session_sensor) != SESSION_SENSOR_SHA256:
            raise ValueError('SGLANG_PROFILER_PREPARATION_SOURCE_CHANGED')
        assets[SESSION_SENSOR_FILE] = session_sensor
    privacy_sources = {name: profile['sources'][name.replace('.', '/') + '.py']['sha256'] for name in (
        'sglang.srt.server_args', 'sglang.srt.entrypoints.engine', 'sglang.launch_server',
        'sglang.srt.entrypoints.http_server')}
    template = (ROOT / 'assets/sglang_profiler_bootstrap_v1.py.txt').read_text(encoding='utf-8')
    bootstrap = template.replace('__GUARD_VERSION__', repr(version)).replace(
        '__GUARD_ASSETS__', repr({name: sha256_hex(raw) for name, raw in assets.items()})).replace(
        '__GUARD_PRIVACY_SOURCES__', repr(privacy_sources))
    if session_identity:
        observer_line = ("observer = _private_module(_OBSERVER_NAME, 'guard_lifecycle_sensor.py', "
                         "raw['guard_lifecycle_sensor.py'])")
        if bootstrap.count(observer_line) != 1:
            raise ValueError('SGLANG_PROFILER_PREPARATION_TEMPLATE_INVALID')
        bootstrap = bootstrap.replace(observer_line,
            "observer = _private_module(_OBSERVER_NAME, " + repr(SESSION_SENSOR_FILE) +
            ", raw[" + repr(SESSION_SENSOR_FILE) + "])")
    bootstrap = bootstrap.encode()
    assets['bootstrap.py'] = bootstrap
    assets.update(entry_assets(bootstrap))
    return assets, {'schema': 'guard-sglang-profiler-candidate-assets/1', 'engine': 'sglang', 'version': version,
                    'profile': SESSION_PROFILE if session_identity else sensor.PROFILE,
                    'source_commit_claim': profile['source_commit'],
                    'source_reference_kind': 'official-git-tag-candidate',
                    **({'session_identity_requested': True} if session_identity else {}),
                    'assets': {name: {'bytes': len(raw), 'sha256': sha256_hex(raw)} for name, raw in assets.items()},
                    'required_before_execution': ['installed source/image binding', 'private settings/data mount',
                        'readonly bootstrap asset mount and current target binding',
                        'Linux original-sitecustomize and spawned-process qualification',
                        'actual trace collection termination and GPU verification'],
                    'launch_command': ['python3', '/guard-lifecycle/launch.py'],
                    'required_environment': {'PYTHONPATH': '/guard-lifecycle'},
                    'settings_path': '/guard-lifecycle/profiler-settings.json',
                    'same_process_and_child_launch_integrated': True,
                    'native_producer_registered': False, 'runtime_qualified': False, 'gpu_execution': False}


def asset_inventory_profile(version, *, session_identity=False):
    assets, _ = candidate_assets(version, session_identity=session_identity)
    reader = (ROOT / 'assets/sglang_profiler_asset_inventory_v1.py.txt').read_text(encoding='utf-8').replace(
        '__GUARD_FILES__', repr(tuple(assets))).replace('__GUARD_PRIVATE_FILES__', '()').replace(
        '__GUARD_INVENTORY_SCHEMA__', repr('guard-sglang-profiler-asset-inventory/1'))

    def assess(packet):
        if (type(packet) is not dict or set(packet) != {'schema', 'assets', 'mountinfo_sha256', 'producer_authenticated'}
                or packet['schema'] != 'guard-sglang-profiler-asset-inventory/1'
                or packet['producer_authenticated'] is not False
                or type(packet['mountinfo_sha256']) is not str
                or re.fullmatch('[0-9a-f]{64}', packet['mountinfo_sha256']) is None
                or type(packet['assets']) is not dict or packet['assets'].keys() != assets.keys()
                or any(packet['assets'][name] != {'sha256': sha256_hex(raw), 'bytes': len(raw), 'mount_readonly': True}
                       for name, raw in assets.items())):
            raise ValueError('SGLANG_PROFILER_BOOTSTRAP_ASSETS_UNVERIFIED')
        return {'asset_count': len(assets), 'asset_bytes_match': True, 'mount_readonly': True,
                'runtime_qualified': False, 'native_producer_registered': False}

    return {'reader': {'inventory_script': reader, 'inventory_script_sha256': sha256_hex(reader.encode())},
            'assess': assess}


def candidate_session(version, session=None, *, session_identity=False):
    """Render private settings; does not create the engine's data directory."""
    if type(session_identity) is not bool:
        raise ValueError('SGLANG_PROFILER_SESSION_MODE_INVALID')
    session = uuid.uuid4().hex if session is None else session
    if type(session) is not str or re.fullmatch('[0-9a-f]{32}', session) is None:
        raise ValueError('SGLANG_PROFILER_SESSION_INVALID')
    assets, receipt = candidate_assets(version, session_identity=session_identity)
    directory = '/guard-lifecycle/data/' + session
    settings = {'schema': 'guard-native-lifecycle-settings/1', 'session': session,
                'output_dir': directory, 'control_path': directory + '/SEALED'}
    raw = canonical_json(settings)
    assets['profiler-settings.json'] = raw
    receipt = {**receipt, 'schema': 'guard-sglang-profiler-candidate-session/1', 'session': session,
               'data_directory': directory, 'data_directory_mode': '0700', 'record_file_mode': '0600',
               'assets': {name: {'bytes': len(raw), 'sha256': sha256_hex(raw)} for name, raw in assets.items()},
               'data_directory_created': False, 'collection_complete': False}
    return assets, receipt


def validate_session(receipt):
    if type(receipt) is not dict or type(receipt.get('version')) is not str:
        raise ValueError('SGLANG_PROFILER_SESSION_UNVERIFIED')
    try:
        if type(receipt.get('session')) is not str:
            raise ValueError
        flag = receipt.get('session_identity_requested', False)
        if type(flag) is not bool:
            raise ValueError
        assets, expected = candidate_session(receipt['version'], receipt['session'],
                                             session_identity=flag)
        if receipt != expected:
            raise ValueError
    except (KeyError, TypeError, ValueError):
        raise ValueError('SGLANG_PROFILER_SESSION_UNVERIFIED') from None
    return assets
