"""Independent OBS-09 candidate assets; public manifest never contains keys."""
from pathlib import Path
from .asset_sources import asset_bytes
import re
import secrets
import uuid

from guard.models import canonical_json, sha256_hex
from . import sglang_log_integrity_sensor as sensor
from .sglang_serving_sources import source_profile

ROOT = Path(__file__).parent


def _assets(version, session):
    release = source_profile(version)
    if type(session) is not str or re.fullmatch('[0-9a-f]{32}', session) is None:
        raise ValueError('SGLANG_LOG_INTEGRITY_SESSION_INVALID')
    dependencies = {
        'guard_lifecycle_base.py': ('vllm_lifecycle_sensor.py', sensor.BASE_SHA256),
        'sglang_serving_sources.json': ('assets/sglang_serving_sources.json', sensor.CATALOG_SHA256),
        'guard_request_identity_sensor.py': ('sglang_request_identity_sensor.py', sensor.HELPER_SHA256),
        'guard_sealed_session.py': ('sglang_sealed_session.py', sensor.SEALED_HELPER_SHA256)}
    assets = {}
    for name, (filename, digest) in dependencies.items():
        raw = asset_bytes(filename)
        if sha256_hex(raw) != digest:
            raise ValueError('SGLANG_LOG_INTEGRITY_ASSET_CHANGED')
        assets[name] = raw
    directory = '/guard-lifecycle/data/' + session
    assets['guard_log_integrity_sensor.py'] = (ROOT / 'sglang_log_integrity_sensor.py').read_bytes()
    assets['log-integrity-settings.json'] = canonical_json({
        'schema': 'guard-native-lifecycle-settings/1', 'session': session,
        'output_dir': directory, 'control_path': directory + '/SEALED'})
    return assets, release


def _receipt(version, session, assets, key, release):
    return {'schema': 'guard-sglang-log-integrity-candidate-session/1', 'version': version,
        'profile': sensor.PROFILE, 'session': session, 'source_commit_claim': release['source_commit'],
        'assets': {name: {'bytes': len(raw), 'sha256': sha256_hex(raw)} for name, raw in assets.items()},
        'private_files': {sensor.KEY_FILE: key}, 'private_file_mode': '0600',
        'data_directory': '/guard-lifecycle/data/' + session, 'data_directory_mode': '0700',
        'request_id_prefix': sensor.PREFIX,
        'required_before_execution': ['combined pre-engine bootstrap', 'exact installed source/image binding',
            'owned readonly assets/key and bounded sealed recording', 'raw stdout boundary and display capture',
            'Linux process/spawn and GPU qualification'],
        'bootstrap_integrated': False, 'native_producer_registered': False,
        'runtime_qualified': False, 'gpu_execution': False, 'whole_check_complete': False}


def candidate_session(version):
    session = uuid.uuid4().hex
    assets, release = _assets(version, session)
    raw = canonical_json({'schema': 'guard-lifecycle-request-key/1', 'session': session,
                          'key_hex': secrets.token_hex(32)})
    key = {'bytes': len(raw), 'sha256': sha256_hex(raw)}
    return assets, {sensor.KEY_FILE: raw}, _receipt(version, session, assets, key, release)


def validate_session(receipt):
    try:
        if type(receipt) is not dict:
            raise ValueError
        assets, release = _assets(receipt['version'], receipt['session'])
        key = receipt['private_files'][sensor.KEY_FILE]
        if (type(key) is not dict or set(key) != {'bytes', 'sha256'}
                or type(key['bytes']) is not int or not 0 < key['bytes'] <= 256
                or type(key['sha256']) is not str or re.fullmatch('[0-9a-f]{64}', key['sha256']) is None
                or receipt != _receipt(receipt['version'], receipt['session'], assets, key, release)):
            raise ValueError
        return assets
    except (KeyError, TypeError, ValueError):
        raise ValueError('SGLANG_LOG_INTEGRITY_SESSION_UNVERIFIED') from None
