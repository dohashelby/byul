"""Independent input-path sessions; no token/code consumption verdict."""
from pathlib import Path
import os
import re
import uuid

from guard.models import canonical_json, sha256_hex
from . import sglang_input_path_sensor as sensor
from .sglang_input_path_sources import release

ROOT = Path(__file__).parent


def _assets(version, slot, session):
    if type(session) is not str or re.fullmatch('[0-9a-f]{32}', session) is None:
        raise ValueError('SGLANG_INPUT_PATH_SESSION_INVALID')
    settings, filename = sensor.session_paths(slot)
    release(version)
    assets = {}
    for source, name, digest in (
        ('vllm_lifecycle_sensor.py', 'guard_lifecycle_base.py', sensor.BASE_SHA256),
        ('sglang_request_identity_sensor.py', 'guard_request_identity_sensor.py', sensor.HELPER_SHA256),
        ('sglang_sealed_session.py', 'guard_sealed_session.py', sensor.SEALED_HELPER_SHA256),
        ('assets/sglang_input_path_sources.json', 'sglang_input_path_sources.json', sensor.CATALOG_SHA256)):
        raw = (ROOT / source).read_bytes()
        if sha256_hex(raw) != digest: raise ValueError('SGLANG_INPUT_PATH_ASSET_CHANGED')
        assets[name] = raw
    assets['guard_input_path_sensor.py'] = (ROOT / 'sglang_input_path_sensor.py').read_bytes()
    directory = '/guard-lifecycle/data/' + session
    assets[settings.rsplit('/', 1)[-1]] = canonical_json({'schema': 'guard-native-lifecycle-settings/1',
        'session': session, 'output_dir': directory, 'control_path': directory + '/SEALED'})
    return assets


def _receipt(version, slot, session, assets, private):
    return {'schema': 'guard-sglang-input-path-candidate-session/1', 'version': version, 'slot': slot,
        'profile': sensor.PROFILE, 'session': session, 'source_commit_claim': release(version)['source_commit'],
        'assets': {name: {'bytes': len(raw), 'sha256': sha256_hex(raw)} for name, raw in assets.items()},
        'private_files': private, 'private_file_mode': '0600', 'data_directory_mode': '0700',
        'data_directory': '/guard-lifecycle/data/' + session, 'request_id_prefix': 'byul-' + slot + '-',
        'bootstrap_integrated': False, 'native_producer_registered': False, 'runtime_qualified': False,
        'gpu_execution': False, 'whole_check_complete': False,
        'required_before_execution': ['pre-engine combined installation and owned readonly private key',
            'exact installed conversion/validation/tokenizer source and owned process metadata',
            'explicit per-check policy and bound normal/challenge controls',
            'actual worker token consumption and final code/tokenizer identity', 'Linux/image/GPU qualification']}


def candidate_session(version, *, slot):
    session = uuid.uuid4().hex
    assets = _assets(version, slot, session)
    raw = canonical_json({'schema': 'guard-lifecycle-request-key/1', 'session': session, 'key_hex': os.urandom(32).hex()})
    private = {sensor.session_paths(slot)[1]: {'bytes': len(raw), 'sha256': sha256_hex(raw)}}
    return assets, {sensor.session_paths(slot)[1]: raw}, _receipt(version, slot, session, assets, private)


def validate_session(receipt):
    try:
        slot = receipt['slot']
        assets = _assets(receipt['version'], slot, receipt['session'])
        _, filename = sensor.session_paths(slot)
        metadata = receipt['private_files']
        if (type(metadata) is not dict or set(metadata) != {filename}
                or type(metadata[filename]) is not dict or set(metadata[filename]) != {'bytes', 'sha256'}
                or type(metadata[filename]['bytes']) is not int or not 0 < metadata[filename]['bytes'] <= 256
                or type(metadata[filename]['sha256']) is not str or re.fullmatch('[0-9a-f]{64}', metadata[filename]['sha256']) is None
                or receipt != _receipt(receipt['version'], slot, receipt['session'], assets, metadata)):
            raise ValueError
        return assets
    except (KeyError, TypeError, ValueError):
        raise ValueError('SGLANG_INPUT_PATH_SESSION_UNVERIFIED') from None
