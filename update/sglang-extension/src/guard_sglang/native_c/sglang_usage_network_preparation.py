"""Independent per-check keys/sinks; not an OBS-04/05/PLT-07 implementation claim."""
import os
from pathlib import Path
from .asset_sources import asset_bytes
import re
import uuid

from guard.models import canonical_json, sha256_hex
from . import sglang_usage_network_sensor as sensor
from .sglang_usage_network_sources import source_profile

ROOT = Path(__file__).parent


def _assets(version, slot, session):
    settings, _ = sensor.session_paths(slot)
    if type(session) is not str or re.fullmatch('[0-9a-f]{32}', session) is None:
        raise ValueError('SGLANG_USAGE_NETWORK_SESSION_INVALID')
    profile = source_profile(version)
    files = {}
    for source, name, digest in (
        ('vllm_lifecycle_sensor.py', 'guard_lifecycle_base.py', sensor.BASE_SHA256),
        ('sglang_request_identity_sensor.py', 'guard_request_identity_sensor.py', sensor.HELPER_SHA256),
        ('sglang_sealed_session.py', 'guard_sealed_session.py', sensor.SEALED_HELPER_SHA256),
        ('assets/sglang_usage_network_sources.json', 'sglang_usage_network_sources.json', sensor.CATALOG_SHA256)):
        raw = asset_bytes(source)
        if sha256_hex(raw) != digest: raise ValueError('SGLANG_USAGE_NETWORK_ASSET_CHANGED')
        files[name] = raw
    files['guard_usage_network_sensor.py'] = (ROOT / 'sglang_usage_network_sensor.py').read_bytes()
    directory = '/guard-lifecycle/data/' + session
    files[settings.rsplit('/', 1)[-1]] = canonical_json({'schema': 'guard-native-lifecycle-settings/1',
        'session': session, 'output_dir': directory, 'control_path': directory + '/SEALED'})
    return files, profile


def _receipt(version, slot, session, assets, private):
    return {'schema': 'guard-sglang-usage-network-candidate-session/1', 'version': version,
        'slot': slot, 'session': session, 'profile': sensor.PROFILE,
        'source_commit_claim': source_profile(version)['source_commit'],
        'assets': {name: {'bytes': len(raw), 'sha256': sha256_hex(raw)} for name, raw in assets.items()},
        'private_files': private, 'private_file_mode': '0600', 'data_directory_mode': '0700',
        'data_directory': '/guard-lifecycle/data/' + session, 'bootstrap_integrated': False,
        'required_before_execution': ['pre-engine combined boot and independent owned key/directory mounts',
            'exact installed source/assets/physical process comparison', 'policy and per-check normal/challenge control',
            'actual report generation, payload fields, syscall outcome and independent sink receipts',
            'Linux/image/GPU qualification'],
        'audit_notifications_only': True, 'all_network_traffic_observed': False,
        'usage_feature_absence_proven': False, 'native_producer_registered': False,
        'runtime_qualified': False, 'gpu_execution': False, 'whole_check_complete': False}


def candidate_session(version, *, slot):
    session = uuid.uuid4().hex
    assets, _ = _assets(version, slot, session)
    _, filename = sensor.session_paths(slot)
    private = {filename: canonical_json({'schema': 'guard-lifecycle-request-key/1',
        'session': session, 'key_hex': os.urandom(32).hex()})}
    metadata = {name: {'bytes': len(raw), 'sha256': sha256_hex(raw)} for name, raw in private.items()}
    return assets, private, _receipt(version, slot, session, assets, metadata)


def validate_session(receipt):
    try:
        if type(receipt) is not dict: raise ValueError
        assets, _ = _assets(receipt['version'], receipt['slot'], receipt['session'])
        _, filename = sensor.session_paths(receipt['slot'])
        metadata = receipt['private_files']
        if (type(metadata) is not dict or set(metadata) != {filename}
                or type(metadata[filename]) is not dict or set(metadata[filename]) != {'bytes', 'sha256'}
                or type(metadata[filename]['bytes']) is not int or not 0 < metadata[filename]['bytes'] <= 256
                or type(metadata[filename]['sha256']) is not str or re.fullmatch('[0-9a-f]{64}', metadata[filename]['sha256']) is None
                or receipt != _receipt(receipt['version'], receipt['slot'], receipt['session'], assets, metadata)):
            raise ValueError
        return assets
    except (KeyError, TypeError, ValueError):
        raise ValueError('SGLANG_USAGE_NETWORK_SESSION_UNVERIFIED') from None
