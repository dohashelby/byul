"""Startup stage observer plus an independent LIF-07 admission identity slot."""
from pathlib import Path
import re
import uuid

from guard.models import canonical_json, sha256_hex
from . import sglang_initialization_sensor as sensor
from . import sglang_initialization_actuator as actuator
from . import sglang_request_identity_preparation as identity
from .sglang_serving_sources import source_profile

ROOT = Path(__file__).parent


def _assets(version, session, admission, delay=None):
    release = source_profile(version)
    if type(session) is not str or re.fullmatch('[0-9a-f]{32}', session) is None:
        raise ValueError('SGLANG_INITIALIZATION_SESSION_INVALID')
    assets = identity.validate_session(admission)
    if admission['version'] != version or admission['slot'] != 'lif07' or admission['session'] == session:
        raise ValueError('SGLANG_INITIALIZATION_ADMISSION_SESSION_INVALID')
    for name, digest in (('guard_lifecycle_base.py', sensor.BASE_SHA256),
        ('sglang_serving_sources.json', sensor.CATALOG_SHA256),
        ('guard_request_identity_sensor.py', sensor.HELPER_SHA256), ('guard_sealed_session.py', sensor.SEALED_HELPER_SHA256)):
        if sha256_hex(assets[name]) != digest:
            raise ValueError('SGLANG_INITIALIZATION_ASSET_CHANGED')
    directory = '/guard-lifecycle/data/' + session
    assets['guard_initialization_sensor.py'] = (ROOT / 'sglang_initialization_sensor.py').read_bytes()
    assets['initialization-settings.json'] = canonical_json({'schema': 'guard-native-lifecycle-settings/1',
        'session': session, 'output_dir': directory, 'control_path': directory + '/SEALED'})
    if delay is not None:
        plan = actuator.validate_plan(delay)
        if (plan['initialization_session'] != session or plan['source_commit'] != release['source_commit']
                or plan['source_sha256'] != release['sources'][actuator.SCHEDULER.replace('.', '/') + '.py']['sha256']
                or plan['session'] == admission['session']
                or sha256_hex(assets['guard_initialization_sensor.py']) != actuator.INIT_SENSOR_SHA256):
            raise ValueError('SGLANG_INITIALIZATION_DELAY_PLAN_INVALID')
        assets['guard_initialization_actuator.py'] = (ROOT / 'sglang_initialization_actuator.py').read_bytes()
        assets[actuator.PLAN] = canonical_json(plan)
        directory = '/guard-lifecycle/data/' + plan['session']
        assets['initialization-delay-settings.json'] = canonical_json({'schema': 'guard-native-lifecycle-settings/1',
            'session': plan['session'], 'output_dir': directory, 'control_path': directory + '/SEALED'})
    return assets, release


def _receipt(version, session, admission, assets, release, delay=None):
    receipt = {'schema': 'guard-sglang-initialization-candidate-session/1', 'version': version,
        'profile': sensor.PROFILE, 'session': session, 'source_commit_claim': release['source_commit'],
        'admission': admission, 'private_files': admission['private_files'],
        'assets': {name: {'bytes': len(raw), 'sha256': sha256_hex(raw)} for name, raw in assets.items()},
        'private_file_mode': '0600', 'data_directory_mode': '0700',
        'data_directory': '/guard-lifecycle/data/' + session,
        'required_before_execution': ['combined pre-engine installation and separate startup controller',
            'exact installed source/assets/key/owner verification', 'native stage/admission process and clock binding',
            'explicit bounded preparation-delay actuator and paired gate observations', 'actual Linux/image/GPU qualification'],
        'bootstrap_integrated': False, 'worker_delay_integrated': False,
        'native_producer_registered': False, 'runtime_qualified': False, 'gpu_execution': False, 'whole_check_complete': False}
    if delay is not None:
        receipt.update(schema='guard-sglang-initialization-candidate-session/2', delay=delay,
            worker_delay_integrated=True, delay_directory='/guard-lifecycle/data/' + delay['session'],
            delay_budget_is_policy_deadline=False, delay_proves_service_gate=False)
    return receipt


def candidate_session(version, *, delay=None):
    _, private, admission = identity.candidate_session(version, slot='lif07')
    session = uuid.uuid4().hex
    plan = None
    if delay is not None:
        if type(delay) is not dict or set(delay) != {'stage', 'tp_rank', 'pp_rank', 'max_hold_ms'}:
            raise ValueError('SGLANG_INITIALIZATION_DELAY_OPTIONS_INVALID')
        release = source_profile(version)
        plan = {'schema': 'guard-sglang-initialization-delay-plan/1', 'session': uuid.uuid4().hex,
            'initialization_session': session, **delay,
            'point': actuator.POINTS.get(delay['stage']) if type(delay['stage']) is str else None,
            'source_commit': release['source_commit'],
            'source_sha256': release['sources'][actuator.SCHEDULER.replace('.', '/') + '.py']['sha256']}
    assets, release = _assets(version, session, admission, plan)
    return assets, private, _receipt(version, session, admission, assets, release, plan)


def validate_session(receipt):
    try:
        if type(receipt) is not dict: raise ValueError
        delay = receipt.get('delay')
        assets, release = _assets(receipt['version'], receipt['session'], receipt['admission'], delay)
        if receipt != _receipt(receipt['version'], receipt['session'], receipt['admission'], assets, release, delay):
            raise ValueError
        return assets
    except (KeyError, TypeError, ValueError):
        raise ValueError('SGLANG_INITIALIZATION_SESSION_UNVERIFIED') from None
