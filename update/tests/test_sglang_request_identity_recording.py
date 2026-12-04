"""EXAMPLE closed-wire checks, not a live producer or engine experiment."""
from copy import deepcopy
import hashlib
import json

import pytest

from guard.adapters import sglang_request_identity_sensor as sensor
from guard.adapters.sglang_request_identity_preparation import candidate_session, validate_session
from guard.adapters.sglang_request_identity_recording import canonical, parse_recording
from guard.adapters.sglang_serving_sources import source_profile


def events(prepared):
    release = source_profile(prepared['version'])
    settings, key = sensor.session_paths(prepared['slot'])
    start = {'schema': sensor.SCHEDULER_SCHEMA if prepared.get('native_scheduler_flow_enabled') else sensor.FLOW_SCHEMA if prepared.get('native_flow_enabled') else sensor.SCHEMA,
        'profile': prepared['profile'], 'commit': release['source_commit'],
        'session': prepared['session'], 'settings_sha256': prepared['assets'][settings.rsplit('/', 1)[-1]]['sha256'],
        'sensor_sha256': prepared['assets']['guard_request_identity_sensor.py']['sha256'],
        'request_key_sha256': prepared['private_files'][key]['sha256'], 'producer_authenticated': False,
        'context': {'pid': 1234, 'start_ticks': 321, 'uid': 1000, 'boot_sha256': 'b' * 64,
                    'pid_namespace': 100, 'time_namespace': 101, 'time_offsets_sha256': 'c' * 64}}
    result = [('START', start)]
    for module in (sensor.IO_MODULE, sensor.SOURCE_MODULE):
        result.append(('MODULE', {'module': module, 'verified': True,
            'source_sha256': release['sources'][module.replace('.', '/') + '.py']['sha256'], 'code_sha256': 'd' * 64}))
    external, invocation, native = 'e' * 64, 'f' * 64, 'a' * 64
    entry = {'phase': 'APP_ENTER', 'asgi_request_hmac_sha256': external,
             'asgi_invocation_hmac_sha256': invocation, 'more_body': None, 'output_delivery_verified': False}
    result.append(('SG_IDENTITY_ASGI', entry))
    assignment = {'point': sensor.POINT, 'source_module': sensor.SOURCE_MODULE, 'source_verified': True,
        'operation': 1, 'scope_identity_matched': True, 'asgi_request_hmac_sha256': external,
        'asgi_invocation_hmac_sha256': invocation, 'native_owner_hmac_sha256': '9' * 64,
        'worker_connection_verified': False, 'output_delivery_verified': False, 'gpu_resource_release_verified': False,
        'phase': 'CALL', 'requests': [{'native_request_hmac_sha256': native, 'state_present': False}]}
    result.append(('SG_ASSIGNMENT', assignment))
    result.append(('SG_ASSIGNMENT', {**assignment, 'phase': 'RETURN',
                                    'requests': [{'native_request_hmac_sha256': native, 'state_present': True}]}))
    result.append(('SG_IDENTITY_ASGI', {**entry, 'phase': 'APP_RETURN'}))
    result.append(('END', {'reason': 'SEALED'}))
    return result


def wire(values, *, start_ns=100):
    previous, lines = '0' * 64, []
    for seq, (event, payload) in enumerate(values):
        line = canonical({'seq': seq, 'event': event, 'payload': payload,
                          'previous_sha256': previous, 'monotonic_ns': start_ns + seq})
        lines.append(line)
        previous = hashlib.sha256(line).hexdigest()
    return b''.join(lines)


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_public_assets_never_contain_private_key_bytes(version):
    assets, private, receipt = candidate_session(version)
    assert sensor.KEY_FILE not in assets and sensor.KEY_FILE not in receipt['assets']
    assert set(private) == {sensor.KEY_FILE}
    assert validate_session(receipt) == assets
    session, key, digest = sensor.decode_key(private[sensor.KEY_FILE])
    assert session == receipt['session'] and digest == receipt['private_files'][sensor.KEY_FILE]['sha256']
    assert key.hex() not in json.dumps(receipt) and all(key.hex().encode() not in raw for raw in assets.values())
    _, second, other = candidate_session(version)
    assert other['session'] != receipt['session'] and second != private
    assert receipt['bootstrap_integrated'] is False and receipt['whole_check_complete'] is False


@pytest.mark.parametrize('change', ['key-in-assets', 'future', 'registered', 'asset-sha', 'key-bound'])
def test_forged_preparation_is_rejected(change):
    _, _, receipt = candidate_session('0.5.23')
    if change == 'key-in-assets': receipt['assets'][sensor.KEY_FILE] = receipt['private_files'][sensor.KEY_FILE]
    if change == 'future': receipt['version'] = 'future'
    if change == 'registered': receipt['native_producer_registered'] = True
    if change == 'asset-sha': receipt['assets']['guard_request_identity_sensor.py']['sha256'] = '0' * 64
    if change == 'key-bound': receipt['private_files'][sensor.KEY_FILE]['bytes'] = True
    with pytest.raises(ValueError, match='SESSION_UNVERIFIED'):
        validate_session(receipt)


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_closed_scope_and_new_state_are_only_metadata_observations(version):
    _, _, prepared = candidate_session(version)
    rows, summary = parse_recording(wire(events(prepared)), prepared)
    assert len(rows) == 8 and summary['observed_assignment_count'] == 1
    assert summary['recording_closed'] is True and summary['gaps'] == []
    assert summary['assignments'][0]['call_seq'] == 4 and summary['assignments'][0]['return_seq'] == 5
    assert all(summary[k] is False for k in ('producer_authenticated', 'physical_process_binding_verified',
        'runtime_qualified', 'automatic_retry_verified', 'output_delivery_verified',
        'gpu_resource_release_verified', 'whole_check_complete'))


@pytest.mark.parametrize('change', ['key', 'source', 'extra-secret', 'scope', 'operation', 'native-id',
                                     'promote-gpu', 'duplicate-id', 'closed-invocation', 'bad-seq', 'bad-hash'])
def test_forged_or_foreign_wire_is_rejected(change):
    _, _, prepared = candidate_session('0.5.23')
    values = events(prepared)
    if change == 'key': values[0][1]['request_key_sha256'] = '0' * 64
    if change == 'source': values[1][1]['source_sha256'] = '0' * 64
    if change == 'extra-secret': values[4][1]['prompt'] = 'EXAMPLE-private-secret'
    if change == 'scope': values[4][1]['asgi_invocation_hmac_sha256'] = '0' * 64
    if change == 'operation': values[5][1]['operation'] = 2
    if change == 'native-id': values[5][1]['requests'][0]['native_request_hmac_sha256'] = '0' * 64
    if change == 'promote-gpu': values[4][1]['gpu_resource_release_verified'] = True
    if change == 'duplicate-id': values[4][1]['requests'] *= 2
    if change == 'closed-invocation': values.insert(4, ('SG_IDENTITY_ASGI', {**values[3][1], 'phase': 'APP_RETURN'}))
    raw = wire(values)
    if change == 'bad-seq': raw = raw.replace(b'"seq":1', b'"seq":0', 1)
    if change == 'bad-hash': raw = raw.replace(b'"monotonic_ns":100', b'"monotonic_ns":99', 1)
    with pytest.raises(ValueError):
        parse_recording(raw, prepared)


@pytest.mark.parametrize('change,gap,count', [
    ('missing-end', 'recording_end_unobserved', 1),
    ('missing-return', 'assignment_end_unobserved', 0),
    ('missing-app-return', 'asgi_end_unobserved', 1),
    ('already-present', 'new_state_transition_unverified', 0),
    ('unknown-state', 'new_state_transition_unverified', 0),
    ('raise', 'assignment_call_raised_or_unbound', 0),
    ('source-unverified', 'assignment_source_or_scope_unverified', 0),
    ('no-header', 'assignment_source_or_scope_unverified', 0),
    ('process-exit', 'sealed_cutoff_unverified', 1),
])
def test_missing_facts_remain_gaps(change, gap, count):
    _, _, prepared = candidate_session('0.5.22')
    values = events(prepared)
    if change == 'missing-end': values.pop()
    if change == 'missing-return': values.pop(5)
    if change == 'missing-app-return': values.pop(6)
    if change == 'already-present': values[4][1]['requests'][0]['state_present'] = True
    if change == 'unknown-state': values[5][1]['requests'][0]['state_present'] = None
    if change == 'raise': values[5][1]['phase'] = 'RAISE'
    if change == 'source-unverified':
        values[4][1]['source_verified'] = values[5][1]['source_verified'] = False
    if change == 'no-header':
        for event, p in values:
            if event in {'SG_ASSIGNMENT', 'SG_IDENTITY_ASGI'}: p['asgi_request_hmac_sha256'] = None
    if change == 'process-exit': values[-1][1]['reason'] = 'PROCESS_EXIT'
    _, summary = parse_recording(wire(values), prepared)
    assert gap in summary['gaps'] and summary['observed_assignment_count'] == count
    assert summary['whole_check_complete'] is False and summary['automatic_retry_verified'] is False


def test_repeated_external_ids_keep_independent_asgi_invocations():
    _, _, prepared = candidate_session('0.5.23')
    first = events(prepared)
    second = deepcopy(first[3:7])
    for event, p in second:
        p['asgi_invocation_hmac_sha256'] = '8' * 64
        if event == 'SG_ASSIGNMENT':
            p['operation'] = 2
            p['requests'][0]['native_request_hmac_sha256'] = '7' * 64
    _, summary = parse_recording(wire(first[:-1] + second + first[-1:]), prepared)
    assert summary['observed_assignment_count'] == 2
    assert len({p['asgi_request_hmac_sha256'] for p in summary['assignments']}) == 1
    assert len({p['asgi_invocation_hmac_sha256'] for p in summary['assignments']}) == 2
    assert summary['automatic_retry_verified'] is False


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_cli_keeps_local_projection_separate_from_product_evidence(tmp_path, capsys, version):
    from tools.sglang_campaign import main
    _, _, receipt = candidate_session(version)
    prepared, recording, output = (tmp_path / name for name in ('prepared.json', 'recording.jsonl', 'report.json'))
    prepared.write_text(json.dumps(receipt), encoding='utf-8')
    recording.write_bytes(wire(events(receipt)))
    main(['request-identity-recording', '--prepared', str(prepared), '--recording', str(recording), '--out', str(output)])
    packet = json.loads(output.read_bytes())
    assert packet['data_origin'] == 'DECLARED' and packet['is_product_evidence_or_report'] is False
    assert packet['summary']['observed_assignment_count'] == 1
    assert packet['runtime_qualified'] is False and packet['gpu_execution'] is False
    assert 'native_producer_unregistered' in packet['gaps']
    assert packet['summary']['whole_check_complete'] is False
    assert json.loads(capsys.readouterr().out)['is_product_evidence_or_report'] is False
    with pytest.raises(SystemExit, match='OUTPUT_EXISTS'):
        main(['request-identity-recording', '--prepared', str(prepared), '--recording', str(recording), '--out', str(output)])
