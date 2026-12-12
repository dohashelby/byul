"""Synthetic closed wires, never engine/image/GPU qualification."""
from copy import deepcopy
import hashlib

import pytest

from guard_sglang.native_c import sglang_log_integrity_sensor as sensor
from guard_sglang.native_c.sglang_log_integrity_preparation import candidate_session
from guard_sglang.native_c.sglang_log_integrity_recording import canonical, parse_recording
from guard_sglang.native_c.sglang_serving_sources import source_profile


def packets(prepared):
    release = source_profile(prepared['version'])
    context = {'pid': 42, 'start_ticks': 3, 'uid': 1000, 'boot_sha256': 'e' * 64,
        'pid_namespace': 4, 'time_namespace': 5, 'time_offsets_sha256': 'f' * 64}
    rows = [('START', {'schema': sensor.SCHEMA, 'profile': sensor.PROFILE,
        'commit': release['source_commit'], 'session': prepared['session'],
        'settings_sha256': prepared['assets']['log-integrity-settings.json']['sha256'],
        'sensor_sha256': prepared['assets']['guard_log_integrity_sensor.py']['sha256'],
        'request_key_sha256': prepared['private_files'][sensor.KEY_FILE]['sha256'],
        'context': context, 'producer_authenticated': False})]
    for module in (sensor.LOG_MODULE, sensor.REQUEST_MODULE):
        rows.append(('MODULE', {'module': module, 'verified': True, 'code_sha256': 'b' * 64,
            'source_sha256': release['sources'][module.replace('.', '/') + '.py']['sha256']}))
    shared = {'operation': 1, 'rid_hmac_sha256': 'c' * 64, 'source_verified': True,
        'stdout_delivery_verified': False}
    handler = {**shared, 'emission': 2, 'process': 42, 'level': 'INFO',
        'native_source_matched': True, 'native_logger_matched': True}
    rows.extend([('SG_LOG_JSON', {**shared, 'phase': 'CALL'}),
        ('SG_LOG_HANDLER', {**handler, 'phase': 'CALL'}),
        ('SG_LOG_HANDLER', {**handler, 'phase': 'RETURN'}),
        ('SG_LOG_JSON', {**shared, 'phase': 'RETURN'}), ('END', {'reason': 'SEALED'})])
    return rows


def wire(rows):
    previous, raw = '0' * 64, b''
    for seq, (event, payload) in enumerate(rows):
        line = canonical({'seq': seq, 'event': event, 'payload': payload,
                          'monotonic_ns': 100 + seq, 'previous_sha256': previous})
        raw += line
        previous = hashlib.sha256(line).hexdigest()
    return raw


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_closed_wire_counts_handler_return_without_delivery_claim(version):
    prepared = candidate_session(version)[2]
    rows, summary = parse_recording(wire(packets(prepared)), prepared)
    assert len(rows) == 8 and summary['gaps'] == [] and summary['recording_closed'] is True
    assert len(summary['returned_json_calls']) == 1
    entry = summary['returned_json_calls'][0]
    assert entry['returned_handler_count'] == 1 and entry['handler_metadata'][0]['process'] == 42
    assert summary['producer_authenticated'] is False and summary['runtime_qualified'] is False
    assert summary['stdout_delivery_verified'] is False and summary['log_boundaries_preserved'] is None
    assert summary['whole_check_complete'] is False


@pytest.mark.parametrize('change', ['wrong-key', 'wrong-sensor', 'wrong-settings', 'wrong-context',
    'extra-payload', 'raw-id', 'delivery-true', 'bool-operation', 'duplicate-operation',
    'duplicate-emission', 'orphan-handler', 'changed-return', 'handler-after-json', 'after-end',
    'noncanonical', 'bad-hash', 'oversize-row', 'unknown-event', 'unsupported-module'])
def test_closed_wire_rejects_invalid_binding_payload_and_event_order(change):
    prepared = candidate_session('0.5.23')[2]
    rows = packets(prepared)
    if change == 'wrong-key': rows[0][1]['request_key_sha256'] = '0' * 64
    elif change == 'wrong-sensor': rows[0][1]['sensor_sha256'] = '0' * 64
    elif change == 'wrong-settings': rows[0][1]['settings_sha256'] = '0' * 64
    elif change == 'wrong-context': rows[0][1]['context']['pid'] = True
    elif change == 'extra-payload': rows[3][1]['message'] = 'EXAMPLE-private-message'
    elif change == 'raw-id': rows[3][1]['rid_hmac_sha256'] = 'EXAMPLE-private-rid'
    elif change == 'delivery-true': rows[4][1]['stdout_delivery_verified'] = True
    elif change == 'bool-operation': rows[3][1]['operation'] = True
    elif change == 'duplicate-operation': rows.insert(4, deepcopy(rows[3]))
    elif change == 'duplicate-emission': rows.insert(5, deepcopy(rows[4]))
    elif change == 'orphan-handler': del rows[3]
    elif change == 'changed-return': rows[5][1]['level'] = 'ERROR'
    elif change == 'handler-after-json': rows[5], rows[6] = rows[6], rows[5]
    elif change == 'after-end': rows.append(deepcopy(rows[3]))
    elif change == 'oversize-row': rows[3][1]['EXAMPLE-extra'] = 'x' * 17000
    elif change == 'unknown-event': rows[4] = ('EXAMPLE_UNKNOWN', {})
    elif change == 'unsupported-module': rows[1][1]['module'] = 'EXAMPLE.unknown'
    raw = wire(rows)
    if change == 'noncanonical': raw = raw.replace(b'"seq":0', b'"seq": 0', 1)
    elif change == 'bad-hash': raw = raw.replace(b'"monotonic_ns":101', b'"monotonic_ns":102', 1)
    with pytest.raises(ValueError):
        parse_recording(raw, prepared)


@pytest.mark.parametrize('change,gap', [('no-end', 'recording_end_unobserved'),
    ('process-exit', 'sealed_cutoff_unverified'), ('no-handler', 'stdout_handler_return_unobserved'),
    ('json-raise', 'json_log_call_raised_or_unbound'), ('handler-raise', 'stdout_handler_raised_or_unbound'),
    ('unfinished', 'log_operation_end_unobserved'), ('source-false', 'log_source_unverified'),
    ('metadata-unconfirmed', 'native_handler_metadata_unconfirmed')])
def test_missing_or_raised_evidence_remains_gap(change, gap):
    prepared = candidate_session('0.5.22')[2]
    rows = packets(prepared)
    if change == 'no-end': rows.pop()
    elif change == 'process-exit': rows[-1][1]['reason'] = 'PROCESS_EXIT'
    elif change == 'no-handler': del rows[4:6]
    elif change == 'json-raise': rows[6][1]['phase'] = 'RAISE'
    elif change == 'handler-raise': rows[5][1]['phase'] = 'RAISE'
    elif change == 'unfinished': rows = rows[:5] + [rows[-1]]
    elif change == 'source-false':
        for event, p in rows:
            if event in {'SG_LOG_JSON', 'SG_LOG_HANDLER'}: p['source_verified'] = False
    elif change == 'metadata-unconfirmed':
        for event, p in rows:
            if event == 'SG_LOG_HANDLER': p['process'] = 43
    summary = parse_recording(wire(rows), prepared)[1]
    assert gap in summary['gaps']
    assert summary['whole_check_complete'] is False and summary['stdout_delivery_verified'] is False


def test_revoked_source_cannot_qualify_later_handler_calls():
    prepared = candidate_session('0.5.23')[2]
    rows = packets(prepared)
    rows.insert(3, ('MODULE', {'module': sensor.LOG_MODULE, 'verified': False}))
    summary = parse_recording(wire(rows), prepared)[1]
    assert summary['returned_json_calls'] == []
    assert {'source_module_unverified', 'log_source_unverified', 'source_modules_incomplete'} <= set(summary['gaps'])
