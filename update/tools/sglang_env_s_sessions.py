"""Prepare and validate the two private session directories for environment S."""
from pathlib import Path
import os
import re
from secrets import token_hex
import stat

from guard.adapters import sglang_combined_preparation as combined
from guard.adapters.sglang_initialization_control import scenario
from guard.adapters.vllm_file_read_sensor import dependency
from guard.collectors.file import load_bounded_json
from guard.configuration import (
    GATEWAY_ROUTE_CONTROL, RECORD_DELIVERY_SESSION_OPTION, SGLANG_GATEWAY_PRODUCER_SHA256,
    SGLANG_GATEWAY_RECORD_PATH, SUPPLY_SOURCE_CONSUMPTION_CHECKS, SUPPLY_SOURCE_CONSUMPTION_OPTION,
    for_check, for_side,
)
from guard.models import canonical_json, sha256_hex

RELEASES = {'baseline': '0.5.22', 'candidate': '0.5.23'}
FEATURES = (
    'log_integrity', 'initialization', 'usage_network', 'model_selection', 'input_path',
    'request_flow', 'scheduler_flow', 'cuda_graph', 'stored_responses', 'audit_auth', 'supply',
)
PREPARED_CHECKS = (
    'LIF-01', 'LIF-07', 'LIF-10', 'LIF-12', 'LIF-14', 'OBS-01', 'OBS-04', 'OBS-05', 'OBS-09', 'PLT-12',
    'REQ-05', 'REQ-06', 'REQ-08', 'REQ-12', 'REQ-20',
    'SUP-05', 'SUP-07', 'SUP-08', 'SUP-09', 'SUP-11', 'SUP-12', 'SUP-13',
)
CONTENT_ADDRESSED_CHECKS = frozenset({'LIF-01', 'SUP-05', 'SUP-07', 'SUP-09', 'SUP-11', 'SUP-12'})
RECEIPT = 'candidate-session.json'
SCENARIO = 'lif07-scenario.json'
ROUND = 'round.json'


def validate_releases(spec):
    if {side: release['version'] for side, release in spec['releases'].items()} != RELEASES:
        raise ValueError('SGLANG_ENV_S_SESSION_RELEASE_MISMATCH')


def _check_private(path, *, directory=False):
    if os.name != 'posix':
        raise ValueError('SGLANG_COMBINED_PRIVATE_LINUX_OUTPUT_REQUIRED')
    metadata = path.lstat()
    kind, mode = (stat.S_ISDIR, 0o700) if directory else (stat.S_ISREG, 0o600)
    if (not kind(metadata.st_mode) or stat.S_IMODE(metadata.st_mode) != mode
            or metadata.st_uid != os.geteuid()):
        raise ValueError('SGLANG_ENV_S_SESSION_FILE_OWNER_UNVERIFIED')


def _write_document(path, value):
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'wb') as stream:
        os.fchmod(stream.fileno(), 0o600)
        stream.write(canonical_json(value))


def _side_record(receipt, startup, record_session):
    return {
        'version': receipt['version'],
        'prepared_sha256': sha256_hex(canonical_json(receipt)),
        'startup_scenario_sha256': sha256_hex(canonical_json(startup)),
        'public_assets': len(receipt['assets']),
        'private_files': len(receipt['private_files']),
        'obs11_record_session': record_session,
        'obs11_probe_path': f'/guard-collection/data/{record_session}/collection-status.json',
        'obs11_record_prepared': False,
    }


def prepare(path, *, delay_stage, delay_max_hold_ms, observe_source_consumption=False,
            observe_reader_native_calls=False):
    """Write a new round, publishing its index only after both sides are complete."""
    from guard.adapters.sglang_initialization_actuator import POINTS

    if type(observe_reader_native_calls) is not bool:
        raise ValueError('SGLANG_ENV_S_SUP12_MONITOR_SCOPE_INVALID')
    if os.name != 'posix':
        raise ValueError('SGLANG_COMBINED_PRIVATE_LINUX_OUTPUT_REQUIRED')
    if (delay_stage not in POINTS or type(delay_max_hold_ms) is not int
            or not 1 <= delay_max_hold_ms <= 300000):
        raise ValueError('SGLANG_ENV_S_STARTUP_DELAY_INVALID')
    path = Path(path).absolute()
    path.mkdir(mode=0o700)
    _check_private(path, directory=True)
    delay = {'stage': delay_stage, 'tp_rank': 0, 'pp_rank': 0, 'max_hold_ms': delay_max_hold_ms}
    options = {f'include_{name}': True for name in FEATURES}
    options['include_supply_consumption'] = observe_source_consumption
    options['include_reader_native_monitor'] = observe_reader_native_calls
    rows = {}
    for side, version in RELEASES.items():
        receipt = combined.write_session(path / side, version, initialization_delay=delay, **options)
        pinned_name = sha256_hex(canonical_json(receipt)) + '.json'
        _write_document(path / side / pinned_name, receipt)
        startup = scenario(receipt)
        _write_document(path / side / SCENARIO, startup)
        rows[side] = _side_record(receipt, startup, token_hex(16))
    document = {'schema': 'guard-sglang-env-s-sessions/1', 'sides': rows,
                'runtime_qualified': False, 'gpu_execution': False}
    _write_document(path / ROUND, document)
    return document


def verified_round(path):
    """Verify both versioned receipts, assets and private keys before use."""
    path = Path(path).absolute()
    _check_private(path, directory=True)
    _check_private(path / ROUND)
    document = load_bounded_json(path / ROUND)
    if (type(document) is not dict or set(document) != {'schema', 'sides', 'runtime_qualified', 'gpu_execution'}
            or document['schema'] != 'guard-sglang-env-s-sessions/1' or document['runtime_qualified'] is not False
            or document['gpu_execution'] is not False or type(document['sides']) is not dict
            or set(document['sides']) != set(RELEASES)):
        raise ValueError('SGLANG_ENV_S_SESSION_INDEX_INVALID')
    obs_sessions, key_digests, sides = set(), set(), {}
    required_sections = set(FEATURES) - {'request_flow', 'scheduler_flow'}
    for side, version in RELEASES.items():
        directory = path / side
        _check_private(directory, directory=True)
        _check_private(directory / RECEIPT)
        _check_private(directory / SCENARIO)
        receipt, startup = (load_bounded_json(directory / name) for name in (RECEIPT, SCENARIO))
        combined.validate_session(receipt)
        if (receipt['version'] != version or not required_sections <= receipt.keys()
                or receipt.get('native_request_flow_integrated') is not True
                or receipt.get('native_scheduler_flow_integrated') is not True
                or canonical_json(startup) != canonical_json(scenario(receipt))):
            raise ValueError('SGLANG_ENV_S_SESSION_BINDING_INVALID')
        row = document['sides'][side]
        session = row.get('obs11_record_session') if type(row) is dict else None
        if (type(session) is not str or not re.fullmatch('[0-9a-f]{32}', session)
                or canonical_json(row) != canonical_json(_side_record(receipt, startup, session))
                or session in obs_sessions):
            raise ValueError('SGLANG_ENV_S_SESSION_BINDING_INVALID')
        obs_sessions.add(session)
        for name, expected in {**receipt['assets'], **receipt['private_files']}.items():
            file = directory / name
            _check_private(file)
            with file.open('rb') as stream:
                raw = stream.read(expected['bytes'] + 1)
            if len(raw) != expected['bytes'] or sha256_hex(raw) != expected['sha256']:
                raise ValueError('SGLANG_ENV_S_SESSION_BYTES_CHANGED')
            if name in receipt['private_files']:
                if expected['sha256'] in key_digests:
                    raise ValueError('SGLANG_ENV_S_SESSION_KEY_REUSED')
                key_digests.add(expected['sha256'])
        sides[side] = (directory, receipt, row)
    return sides


def fragment(path, *, obs01_producer=None, obs01_producer_sha256=None, plt12_mounted_file=False,
             observe_source_consumption=False):
    """Return the verified round's per-check configuration."""
    if obs01_producer is not None or obs01_producer_sha256 is not None:
        if obs01_producer is None or type(obs01_producer_sha256) is not str or not re.fullmatch(
                '[0-9a-f]{64}', obs01_producer_sha256):
            raise ValueError('SGLANG_GATEWAY_RECORD_PRODUCER_PIN_REQUIRED')
        dependency(obs01_producer, obs01_producer_sha256)
    if plt12_mounted_file:
        from guard.executors import sglang_copy_mount

        sglang_copy_mount.source()
    sides = {}
    for side, (directory, receipt, row) in verified_round(path).items():
        addressed = directory / (row['prepared_sha256'] + '.json')
        _check_private(addressed)
        with addressed.open('rb') as stream:
            expected = canonical_json(receipt)
            if stream.read(len(expected) + 1) != expected:
                raise ValueError('SGLANG_ENV_S_SESSION_BYTES_CHANGED')
        sides[side] = {
            'check_config': {check: {'prepared': str(addressed if check in CONTENT_ADDRESSED_CHECKS
                                                     else directory / RECEIPT)} for check in PREPARED_CHECKS},
            'run_binding': {'LIF-07': {'scenario': str(directory / SCENARIO)},
                            'OBS-11': {'record_session': row['obs11_record_session']},
                            'REQ-06': {'record_session': receipt['stored_responses']['session']}},
        }
        if observe_source_consumption:
            if 'supconsumption' not in receipt.get('supply', {}):
                raise ValueError('SGLANG_ENV_S_SOURCE_CONSUMPTION_SESSION_REQUIRED')
            for check in sorted(SUPPLY_SOURCE_CONSUMPTION_CHECKS):
                sides[side]['check_config'][check] = {
                    'prepared': str(addressed), SUPPLY_SOURCE_CONSUMPTION_OPTION: True,
                }
        sides[side]['check_config']['PLT-09'] = {RECORD_DELIVERY_SESSION_OPTION: row['obs11_record_session']}
        if obs01_producer is not None:
            from guard.executors.kubernetes_gateway_route_control import CONTROL_FILE

            destination = directory / 'obs01-gateway-record'
            if destination.exists() or destination.is_symlink():
                raise ValueError('SGLANG_GATEWAY_RECORD_DESTINATION_MUST_BE_FRESH')
            sides[side]['check_config']['OBS-01'][SGLANG_GATEWAY_RECORD_PATH] = str(destination / 'obs01-original-record.json')
            sides[side]['check_config']['OBS-01'][SGLANG_GATEWAY_PRODUCER_SHA256] = obs01_producer_sha256
            sides[side]['run_binding']['OBS-01'] = {'record_session': receipt['audit_auth']['obs01']['session'],
                                                   'record_producer': str(Path(obs01_producer).absolute())}
            for cid in ('REQ-01', 'REQ-03', 'REQ-13'):
                sides[side]['check_config'][cid] = {GATEWAY_ROUTE_CONTROL: {
                    'path': str(destination / CONTROL_FILE), 'producer_sha256': obs01_producer_sha256,
                    'session': receipt['audit_auth']['obs01']['session']}}
        if plt12_mounted_file:
            sides[side]['run_binding']['PLT-12'] = {'record_session': receipt['audit_auth']['plt12']['session'],
                                                    'record_producer': str(sglang_copy_mount.SOURCE)}
    return {'sides': sides}


def validate_supply_bindings(path, config, pack, *, sides=tuple(RELEASES)):
    """Check the final merged configuration against staged supply observer sessions."""
    enabled = []
    selected = set(config['update']['allowed_checks']) & SUPPLY_SOURCE_CONSUMPTION_CHECKS
    for side in sides:
        effective = for_side(config, side)
        for check in sorted(selected):
            executor = pack.checks[check].executor
            settings = for_check(effective, executor, check).get(executor, {})
            if settings.get(SUPPLY_SOURCE_CONSUMPTION_OPTION) is True:
                enabled.append((side, check, settings.get('prepared')))

    if not enabled:
        return []
    sessions = verified_round(path)
    verified = []
    for side, check, prepared in enabled:
        _, receipt, row = sessions[side]
        if 'supconsumption' not in receipt.get('supply', {}):
            raise ValueError(f'SGLANG_ENV_S_SOURCE_CONSUMPTION_SESSION_REQUIRED:{side}:{check}')
        if not isinstance(prepared, str) or canonical_json(load_bounded_json(prepared)) != canonical_json(receipt):
            raise ValueError(f'SGLANG_ENV_S_SOURCE_CONSUMPTION_PREPARED_MISMATCH:{side}:{check}')
        verified.append({'side': side, 'check_id': check, 'prepared_sha256': row['prepared_sha256']})
    return verified
