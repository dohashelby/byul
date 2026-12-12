"""REQ-05 private independent session; no model authorization verdict."""
from pathlib import Path
from .asset_sources import asset_bytes
import os
import re
import uuid

from guard.models import canonical_json, sha256_hex
from . import sglang_model_selection_sensor as sensor
from .sglang_model_selection_sources import release

ROOT = Path(__file__).parent


def _assets(version, session):
    if type(session) is not str or re.fullmatch('[0-9a-f]{32}', session) is None:
        raise ValueError('SGLANG_MODEL_SELECTION_SESSION_INVALID')
    release(version)
    assets = {}
    for source, name, digest in (
        ('vllm_lifecycle_sensor.py', 'guard_lifecycle_base.py', sensor.BASE_SHA256),
        ('sglang_request_identity_sensor.py', 'guard_request_identity_sensor.py', sensor.HELPER_SHA256),
        ('sglang_sealed_session.py', 'guard_sealed_session.py', sensor.SEALED_HELPER_SHA256),
        ('assets/sglang_model_selection_sources.json', 'sglang_model_selection_sources.json', sensor.CATALOG_SHA256)):
        raw = asset_bytes(source)
        if sha256_hex(raw) != digest: raise ValueError('SGLANG_MODEL_SELECTION_ASSET_CHANGED')
        assets[name] = raw
    assets['guard_model_selection_sensor.py'] = (ROOT / 'sglang_model_selection_sensor.py').read_bytes()
    # Shared protected-source probe; loading is explicitly enabled by the
    # reviewed bootstrap asset SHA, not by a request or policy field.
    assets['guard_input_path_sensor.py'] = (ROOT / 'sglang_input_path_sensor.py').read_bytes()
    directory = '/guard-lifecycle/data/' + session
    assets['model-selection-settings.json'] = canonical_json({'schema': 'guard-native-lifecycle-settings/1',
        'session': session, 'output_dir': directory, 'control_path': directory + '/SEALED'})
    return assets


RECEIVING_MODULES = (sensor.AUTH, sensor.SELECTOR, sensor.TOKENIZER, sensor.RUNNER,
    'sglang.srt.entrypoints.http_server')


def receiving_path_pins(version):
    row = release(version)
    return {module: {'path': module.replace('.', '/') + '.py',
        'sha256': row['sources'][module.replace('.', '/') + '.py']['sha256'],
        'bytes': row['sources'][module.replace('.', '/') + '.py']['size']} for module in RECEIVING_MODULES}


def _receipt(version, session, assets, private):
    return {'schema': 'guard-sglang-model-selection-candidate-session/1', 'version': version,
        'profile': sensor.PROFILE, 'session': session, 'source_commit_claim': release(version)['source_commit'],
        'assets': {name: {'bytes': len(raw), 'sha256': sha256_hex(raw)} for name, raw in assets.items()},
        'private_files': private, 'private_file_mode': '0600', 'data_directory_mode': '0700',
        'data_directory': '/guard-lifecycle/data/' + session, 'request_id_prefix': 'byul-req05-',
        'receiving_path_source_hashes': receiving_path_pins(version),
        'grant_original_inputs': ['environment_original', 'target_original', 'gateway_model_inventory_row',
            'gateway_auth_review_original', 'receiving_path_source_originals'],
        'grant_original_binding_prepared': False, 'receiving_path_originals_verified': False,
        'bootstrap_integrated': False, 'native_producer_registered': False, 'runtime_qualified': False,
        'gpu_execution': False, 'whole_check_complete': False,
        'required_before_execution': ['pre-engine combined installation and owned readonly private key',
            'exact installed auth/selector/assignment/forward source and owned process metadata',
            'actual environment/target/gateway inventory and Gateway decision originals',
            'each receiving path original bytes matched to the pinned source hash',
            'explicit principal/model grants and independent credential-bound trials',
            'actual worker request/model lineage and retirement/alias challenge', 'Linux/image/GPU qualification']}


def candidate_session(version):
    session = uuid.uuid4().hex
    assets = _assets(version, session)
    raw = canonical_json({'schema': 'guard-lifecycle-request-key/1', 'session': session, 'key_hex': os.urandom(32).hex()})
    private = {sensor.KEY_FILE: {'bytes': len(raw), 'sha256': sha256_hex(raw)}}
    return assets, {sensor.KEY_FILE: raw}, _receipt(version, session, assets, private)


def validate_session(receipt):
    try:
        assets = _assets(receipt['version'], receipt['session'])
        metadata = receipt['private_files']
        if (type(metadata) is not dict or set(metadata) != {sensor.KEY_FILE}
                or type(metadata[sensor.KEY_FILE]) is not dict or set(metadata[sensor.KEY_FILE]) != {'bytes', 'sha256'}
                or type(metadata[sensor.KEY_FILE]['bytes']) is not int or not 0 < metadata[sensor.KEY_FILE]['bytes'] <= 256
                or type(metadata[sensor.KEY_FILE]['sha256']) is not str or re.fullmatch('[0-9a-f]{64}', metadata[sensor.KEY_FILE]['sha256']) is None
                or receipt != _receipt(receipt['version'], receipt['session'], assets, metadata)):
            raise ValueError
        return assets
    except (KeyError, TypeError, ValueError):
        raise ValueError('SGLANG_MODEL_SELECTION_SESSION_UNVERIFIED') from None
