"""One LIF-07 pre-engine session: existing key plus worker-window observer.

The receipt embeds the ordinary ``lif07`` identity admission receipt and adds
the worker-window sensor/scheduler source assets.  The key file, settings and
session are the same existing ones; no second key or producer authority is
created.
"""
from pathlib import Path

from guard.models import canonical_json, sha256_hex

from . import sglang_lif07_window_sensor as window
from . import sglang_request_identity_preparation as identity
from . import sglang_request_identity_sensor as identity_sensor
from .sglang_serving_sources import source_profile

ROOT = Path(__file__).parent
SCHEMA = 'guard-sglang-lif07-window-candidate-session/1'
WINDOW_ASSET = 'guard_lif07_window_sensor.py'
SCHEDULER_CATALOG_ASSET = 'sglang_scheduler_flow_sources.json'


def _assets(version, admission):
    identity_assets = identity.validate_session(admission)
    release = source_profile(version)
    if admission['version'] != version or admission['slot'] != 'lif07':
        raise ValueError('SGLANG_LIF07_WINDOW_SESSION_INVALID')
    raw = (ROOT / 'sglang_lif07_window_sensor.py').read_bytes()
    catalog = (ROOT / 'assets/sglang_scheduler_flow_sources.json').read_bytes()
    if (len(raw) > 262144 or len(catalog) > 262144
            or sha256_hex(catalog) != window.SCHEDULER_CATALOG_SHA256):
        raise ValueError('SGLANG_LIF07_WINDOW_ASSET_CHANGED')
    assets = {**identity_assets, WINDOW_ASSET: raw, SCHEDULER_CATALOG_ASSET: catalog}
    return assets, release


def _receipt(version, admission, assets, release):
    if (admission['source_commit_claim'] != release['source_commit']
            or admission['version'] != version or admission['slot'] != 'lif07'):
        raise ValueError('SGLANG_LIF07_WINDOW_SESSION_INVALID')
    return {
        'schema': SCHEMA, 'version': version, 'profile': window.PROFILE,
        'session': admission['session'], 'source_commit_claim': release['source_commit'],
        'admission': admission,
        'assets': {name: {'bytes': len(raw), 'sha256': sha256_hex(raw)}
                   for name, raw in assets.items()},
        'private_files': admission['private_files'],
        'private_file_mode': admission['private_file_mode'],
        'data_directory': admission['data_directory'],
        'data_directory_mode': admission['data_directory_mode'],
        'required_before_execution': [
            'combined pre-engine installation of the existing lif07 identity key and worker-window observer',
            'exact installed tokenizer/worker/runner source and current physical process binding',
            'explicit approved before/during/after request window and actual gate decision originals',
            'actual worker receive/assignment consumer and same boot/worker clock',
            'Linux image/GPU/worker qualification'],
        'identity_session_sha256': sha256_hex(canonical_json(admission)),
        'bootstrap_integrated': False, 'native_producer_registered': False,
        'runtime_qualified': False, 'gpu_execution': False, 'whole_check_complete': False,
    }


def candidate_session(version):
    _, private, admission = identity.candidate_session(version, slot='lif07')
    return adopt_admission(version, admission, private)


def adopt_admission(version, admission, private):
    """Extend an already issued lif07 identity session without a second key."""
    assets, release = _assets(version, admission)
    key_name = identity_sensor.session_paths('lif07')[1]
    raw = private.get(key_name) if type(private) is dict else None
    if (type(raw) is not bytes or sha256_hex(raw) != admission['private_files'][key_name]['sha256']):
        raise ValueError('SGLANG_LIF07_WINDOW_SESSION_INVALID')
    return assets, {key_name: raw}, _receipt(version, admission, assets, release)


def validate_session(receipt):
    try:
        if type(receipt) is not dict:
            raise ValueError
        admission = receipt['admission']
        assets, release = _assets(receipt['version'], admission)
        if (receipt['schema'] != SCHEMA or receipt['session'] != admission['session']
                or receipt['private_files'] != admission['private_files']
                or receipt != _receipt(receipt['version'], admission, assets, release)):
            raise ValueError
        return assets
    except (KeyError, TypeError, ValueError):
        raise ValueError('SGLANG_LIF07_WINDOW_SESSION_UNVERIFIED') from None


def window_assets(receipt):
    return validate_session(receipt)


def bootstrap_contract(receipt):
    """Public pre-engine asset list; the private key bytes stay caller-owned."""
    from . import sglang_request_identity_sensor as identity

    assets = validate_session(receipt)
    settings, key_filename = identity.session_paths('lif07')
    return {
        'schema': 'guard-sglang-lif07-window-bootstrap/1',
        'version': receipt['version'], 'session': receipt['session'],
        'settings_path': settings, 'key_filename': key_filename,
        'key_sha256': receipt['private_files'][key_filename]['sha256'],
        'sensor_asset': WINDOW_ASSET, 'sensor_sha256': receipt['assets'][WINDOW_ASSET]['sha256'],
        'assets': {name: dict(meta) for name, meta in receipt['assets'].items()},
        'install_entrypoint': 'guard_lif07_window_sensor.install',
        'same_existing_identity_key': True,
        'private_key_bytes_returned': False,
        'bootstrap_integrated': False, 'runtime_qualified': False,
        'gpu_execution': False, 'whole_check_complete': False,
    }


__all__ = ['SCHEMA', 'WINDOW_ASSET', 'SCHEDULER_CATALOG_ASSET', 'candidate_session',
           'adopt_admission', 'validate_session', 'window_assets', 'bootstrap_contract']
