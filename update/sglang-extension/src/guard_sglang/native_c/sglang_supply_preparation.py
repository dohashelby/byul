"""Independent cache/reader sessions sharing one engine boot."""
import json
import os
from pathlib import Path
from .asset_sources import asset_bytes
import re
import uuid

from guard.models import canonical_json, sha256_hex
from . import sglang_supply_sensor as sensor
from . import sglang_model_selection_sensor as pins

ROOT = Path(__file__).parent


def release(version):
    raw = (ROOT/'assets/sglang_supply_sources.json').read_bytes()
    if sha256_hex(raw) != sensor.CATALOG_SHA256:
        raise ValueError('SGLANG_SUPPLY_CATALOG_CHANGED')
    catalog = json.loads(raw)
    if catalog['schema'] != 'guard-sglang-supply-source-candidates/1':
        raise ValueError('SGLANG_SUPPLY_CATALOG_INVALID')
    row, = [r for r in catalog['releases'] if r['version'] == version]
    return row


def _assets(version, session, slot):
    settings, _ = sensor.paths(slot); release(version)
    if type(session) is not str or re.fullmatch('[0-9a-f]{32}', session) is None:
        raise ValueError('SGLANG_SUPPLY_SESSION_INVALID')
    assets = {}
    for filename, public, expected in (
        ('vllm_lifecycle_sensor.py', 'guard_lifecycle_base.py', pins.BASE_SHA256),
        ('sglang_request_identity_sensor.py', 'guard_request_identity_sensor.py', pins.HELPER_SHA256),
        ('sglang_sealed_session.py', 'guard_sealed_session.py', pins.SEALED_HELPER_SHA256),
        ('sglang_profiler_sensor.py', 'guard_reuse_b_dispatch.py', sensor.DISPATCH_HELPER_SHA256),
        ('assets/sglang_supply_sources.json', 'sglang_supply_sources.json', sensor.CATALOG_SHA256)):
        raw = asset_bytes(filename)
        if sha256_hex(raw) != expected:
            raise ValueError('SGLANG_SUPPLY_ASSET_CHANGED')
        assets[public] = raw
    assets['guard_supply_sensor.py'] = (ROOT/'sglang_supply_sensor.py').read_bytes()
    assets[settings] = canonical_json({'schema': 'guard-native-lifecycle-settings/1', 'session': session,
        'output_dir': '/guard-lifecycle/data/'+session, 'control_path': '/guard-lifecycle/data/'+session+'/SEALED'})
    return assets


def _receipt(version, session, slot, assets, private):
    return {'schema': 'guard-sglang-supply-candidate-session/1', 'profile': sensor.PROFILE,
        'version': version, 'session': session, 'slot': slot, 'source_commit_claim': release(version)['source_commit'],
        'assets': {n: {'bytes': len(v), 'sha256': sha256_hex(v)} for n, v in assets.items()},
        'private_files': private, 'private_file_mode': '0600', 'data_directory_mode': '0700',
        'data_directory': '/guard-lifecycle/data/'+session, 'native_producer_registered': False,
        'runtime_qualified': False, 'gpu_execution': False, 'whole_check_complete': False,
        'required_before_execution': ['pre-engine installation and exact image/source/dependency validation',
            'same physical process and approved model/cache file correspondence',
            'reader effects or cache writer/integrity/enforcement and normal controls']}


def candidate_session(version, slot):
    session = uuid.uuid4().hex
    assets = _assets(version, session, slot); _, filename = sensor.paths(slot)
    raw = canonical_json({'schema': 'guard-lifecycle-request-key/1', 'session': session,
                          'key_hex': os.urandom(32).hex()})
    private = {filename: raw}
    return assets, private, _receipt(version, session, slot, assets,
        {filename: {'bytes': len(raw), 'sha256': sha256_hex(raw)}})


def validate_session(receipt):
    try:
        _, filename = sensor.paths(receipt['slot']); private = receipt['private_files']
        metadata = private[filename]
        if (type(private) is not dict or set(private) != {filename}
                or type(metadata) is not dict or set(metadata) != {'bytes', 'sha256'}
                or type(metadata['bytes']) is not int or not 0 < metadata['bytes'] <= 256
                or type(metadata['sha256']) is not str or re.fullmatch('[0-9a-f]{64}', metadata['sha256']) is None):
            raise ValueError
        assets = _assets(receipt['version'], receipt['session'], receipt['slot'])
        if canonical_json(receipt) != canonical_json(_receipt(receipt['version'], receipt['session'], receipt['slot'], assets, private)):
            raise ValueError
        return assets
    except (KeyError, TypeError, ValueError):
        raise ValueError('SGLANG_SUPPLY_SESSION_UNVERIFIED') from None
