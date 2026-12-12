"""Unregistered request identity assets with a separately handled private key."""
from pathlib import Path
from .asset_sources import asset_bytes
import re
import secrets
import uuid

from guard.models import canonical_json, sha256_hex
from . import sglang_request_identity_sensor as sensor
from .sglang_serving_sources import source_profile

ROOT = Path(__file__).parent


def _assets(version, session, slot=None, include_flow=False, include_scheduler=False):
    release = source_profile(version)
    if type(session) is not str or re.fullmatch('[0-9a-f]{32}', session) is None:
        raise ValueError('SGLANG_REQUEST_IDENTITY_SESSION_INVALID')
    base = asset_bytes('vllm_lifecycle_sensor.py')
    catalog = (ROOT / 'assets/sglang_serving_sources.json').read_bytes()
    sealed_helper = (ROOT / 'sglang_sealed_session.py').read_bytes()
    if (sha256_hex(base) != sensor.BASE_SHA256 or sha256_hex(catalog) != sensor.CATALOG_SHA256
            or sha256_hex(sealed_helper) != sensor.SEALED_HELPER_SHA256):
        raise ValueError('SGLANG_REQUEST_IDENTITY_ASSETS_CHANGED')
    directory = '/guard-lifecycle/data/' + session
    settings = {'schema': 'guard-native-lifecycle-settings/1', 'session': session,
                'output_dir': directory, 'control_path': directory + '/SEALED'}
    settings_name = Path(sensor.session_paths(slot)[0]).name
    assets = {'guard_request_identity_sensor.py': (ROOT / 'sglang_request_identity_sensor.py').read_bytes(),
            'guard_lifecycle_base.py': base, 'sglang_serving_sources.json': catalog,
            'guard_sealed_session.py': sealed_helper,
            settings_name: canonical_json(settings)}
    if type(include_flow) is not bool or include_flow and slot not in {'lif10', 'lif12', 'req12'}:
        raise ValueError('SGLANG_REQUEST_FLOW_SCOPE_INVALID')
    if include_flow:
        raw = (ROOT / 'sglang_request_flow_sensor.py').read_bytes()
        if sha256_hex(raw) != sensor.FLOW_HELPER_SHA256:
            raise ValueError('SGLANG_REQUEST_FLOW_ASSET_CHANGED')
        assets['guard_request_flow_sensor.py'] = raw
    if type(include_scheduler) is not bool or include_scheduler and not include_flow:
        raise ValueError('SGLANG_SCHEDULER_FLOW_SCOPE_INVALID')
    if include_scheduler:
        from .sglang_scheduler_flow_sources import release as scheduler_release
        if scheduler_release(version)['source_commit'] != release['source_commit']:
            raise ValueError('SGLANG_SCHEDULER_FLOW_SOURCE_CONFLICT')
        for source, name, digest in (
            ('sglang_scheduler_flow_sensor.py', 'guard_scheduler_flow_sensor.py', sensor.SCHEDULER_HELPER_SHA256),
            ('assets/sglang_scheduler_flow_sources.json', 'sglang_scheduler_flow_sources.json', sensor.SCHEDULER_CATALOG_SHA256)):
            raw = asset_bytes(source)
            if sha256_hex(raw) != digest: raise ValueError('SGLANG_SCHEDULER_FLOW_ASSET_CHANGED')
            assets[name] = raw
    return assets, release


def _receipt(version, session, assets, key_metadata, release, slot=None, include_flow=False, include_scheduler=False):
    receipt = {'schema': 'guard-sglang-request-identity-candidate-session/2', 'version': version, 'slot': slot,
        'profile': sensor.PROFILE, 'session': session, 'source_commit_claim': release['source_commit'],
        'assets': {name: {'bytes': len(raw), 'sha256': sha256_hex(raw)} for name, raw in assets.items()},
        # These bytes must never be copied by public manifest_assets/bundle code.
        'private_files': {sensor.session_paths(slot)[1]: key_metadata}, 'private_file_mode': '0600',
        'data_directory': '/guard-lifecycle/data/' + session, 'data_directory_mode': '0700',
        'required_before_execution': ['combined single-boot bootstrap and explicit ASGI installation',
            'installed source/image qualification', 'private readonly key mount and owned data mount',
            'per-check collection boundaries', 'Linux process/spawn qualification and GPU verification'],
        'bootstrap_integrated': False, 'native_producer_registered': False, 'runtime_qualified': False,
        'gpu_execution': False, 'whole_check_complete': False}
    if include_flow:
        receipt.update(schema='guard-sglang-request-identity-candidate-session/3',
            profile=sensor.FLOW_PROFILE, native_flow_enabled=True)
    if include_scheduler:
        receipt.update(schema='guard-sglang-request-identity-candidate-session/4',
            profile=sensor.SCHEDULER_PROFILE, native_scheduler_flow_enabled=True)
    return receipt


def candidate_session(version, *, slot=None, include_flow=False, include_scheduler=False):
    """Return public assets, private files and hash-only receipt separately."""
    session = uuid.uuid4().hex
    assets, release = _assets(version, session, slot, include_flow, include_scheduler)
    key = canonical_json({'schema': 'guard-lifecycle-request-key/1', 'session': session,
                         'key_hex': secrets.token_hex(32)})
    receipt = _receipt(version, session, assets, {'bytes': len(key), 'sha256': sha256_hex(key)}, release, slot, include_flow, include_scheduler)
    return assets, {sensor.session_paths(slot)[1]: key}, receipt


def validate_session(receipt):
    try:
        if type(receipt) is not dict:
            raise ValueError
        flow = receipt.get('native_flow_enabled', False)
        scheduler = receipt.get('native_scheduler_flow_enabled', False)
        assets, release = _assets(receipt['version'], receipt['session'], receipt['slot'], flow, scheduler)
        key = receipt['private_files'][sensor.session_paths(receipt['slot'])[1]]
        if (type(key) is not dict or set(key) != {'bytes', 'sha256'} or type(key['bytes']) is not int
                or not 0 < key['bytes'] <= 256 or type(key['sha256']) is not str
                or re.fullmatch('[0-9a-f]{64}', key['sha256']) is None
                or receipt != _receipt(receipt['version'], receipt['session'], assets, key, release, receipt['slot'], flow, scheduler)):
            raise ValueError
        return assets
    except (KeyError, TypeError, ValueError):
        raise ValueError('SGLANG_REQUEST_IDENTITY_SESSION_UNVERIFIED') from None
