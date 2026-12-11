"""Private REQ-05 source session over existing immutable shared assets."""
from pathlib import Path
import re
import secrets
import uuid
from guard.models import canonical_json, sha256_hex
from guard.adapters.vllm_file_read_sensor import dependency
from .sglang_reuse_a_input_preparation import input_source_bundle
from .sglang_reuse_a_model_sources import release
from . import sglang_reuse_a_model_selection_sensor as sensor


def _assets(version, session):
    if type(session) is not str or re.fullmatch('[0-9a-f]{32}', session) is None:
        raise ValueError('SGLANG_MODEL_SELECTION_SESSION_INVALID')
    release(version)
    assets = input_source_bundle()
    from .sglang_reuse_a_source_bundle import identity_source_bundle
    for name, raw in identity_source_bundle()['assets'].items():
        if name in assets and assets[name] != raw:
            raise ValueError('SGLANG_MODEL_SOURCE_ASSET_CONFLICT')
        assets[name] = raw
    root = Path(__file__).parent
    assets['owned_a/sglang_reuse_a_model_selection_sensor.py'] = dependency(root / 'sglang_reuse_a_model_selection_sensor.py', None)
    assets['sglang_model_selection_sources.json'] = dependency(root / 'assets' / 'sglang_reuse_a_model_selection_sources.json', sensor.CATALOG_SHA256)
    directory = '/guard-lifecycle/data/' + session
    assets['model-selection-settings.json'] = canonical_json({'schema': 'guard-native-lifecycle-settings/1',
        'session': session, 'output_dir': directory, 'control_path': directory + '/SEALED'})
    return assets


def _receipt(version, session, assets, private, selection=None):
    if selection is not None:
        from .sglang_reuse_a_exact_asgi import ExactInvocationRegistry
        selected = ExactInvocationRegistry(selection, fingerprint=lambda *args: None,
                                           context_provider=lambda: None)
        if (selected.scope['version'] != version
                or selected.scope['identity_session_sha256'] != private[sensor.KEY_FILE]['sha256']):
            raise ValueError('SGLANG_MODEL_EXACT_SCOPE_UNMATCHED')
        selection = selected.scope
    return {'schema': 'guard-sglang-owned-a-model-session/1', 'version': version,
        'profile': sensor.PROFILE, 'session': session, 'source_commit_claim': release(version)['source_commit'],
        'assets': {name: {'bytes': len(raw), 'sha256': sha256_hex(raw)} for name, raw in assets.items()},
        'private_files': private, 'private_file_mode': '0600', 'data_directory_mode': '0700',
        'data_directory': '/guard-lifecycle/data/' + session, 'request_id_prefix': 'byul-req05-',
        'exact_selection_scope': selection,
        'bootstrap_integrated': False, 'native_producer_registered': False,
        'runtime_qualified': False, 'gpu_execution': False, 'whole_check_complete': False}


def candidate_session(version):
    session = uuid.uuid4().hex
    assets = _assets(version, session)
    raw = canonical_json({'schema': 'guard-lifecycle-request-key/1', 'session': session,
                          'key_hex': secrets.token_hex(32)})
    private = {sensor.KEY_FILE: {'bytes': len(raw), 'sha256': sha256_hex(raw)}}
    return assets, {sensor.KEY_FILE: raw}, _receipt(version, session, assets, private)


def validate_session(receipt):
    if type(receipt) is dict and receipt.get('schema') == 'guard-sglang-owned-a-model-session/2':
        from .sglang_reuse_a_model_cohort import validate_model_cohort
        return validate_model_cohort(receipt)
    try:
        if type(receipt) is not dict:
            raise ValueError
        assets = _assets(receipt['version'], receipt['session'])
        private = receipt['private_files']
        if (type(private) is not dict or set(private) != {sensor.KEY_FILE}
                or type(private[sensor.KEY_FILE]) is not dict
                or set(private[sensor.KEY_FILE]) != {'bytes', 'sha256'}
                or type(private[sensor.KEY_FILE]['bytes']) is not int
                or not 0 < private[sensor.KEY_FILE]['bytes'] <= 256
                or type(private[sensor.KEY_FILE]['sha256']) is not str
                or re.fullmatch('[0-9a-f]{64}', private[sensor.KEY_FILE]['sha256']) is None
                or receipt != _receipt(receipt['version'], receipt['session'], assets, private,
                                       receipt['exact_selection_scope'])):
            raise ValueError
        return assets
    except (KeyError, TypeError, ValueError):
        raise ValueError('SGLANG_MODEL_SELECTION_SESSION_UNVERIFIED') from None


def bind_exact_selection(receipt, scope):
    if type(receipt) is not dict or receipt.get('schema') != 'guard-sglang-owned-a-model-session/1':
        raise ValueError('SGLANG_MODEL_EXACT_SELECTION_MODE_REQUIRED')
    assets = validate_session(receipt)
    return _receipt(receipt['version'], receipt['session'], assets, receipt['private_files'], scope)
