"""Synthetic EXAMPLE wire records; source hashes are claims, not GPU proof."""
from copy import deepcopy
import hashlib
import json

import pytest

from guard.adapters import sglang_profiler_sensor as sensor
from guard.adapters.sglang_profiler_preparation import candidate_session, validate_session
from guard.adapters.sglang_profiler_recording import canonical, parse_recording
from guard.adapters.sglang_serving_sources import source_profile

MODULE = 'sglang.srt.managers.scheduler_components.profiler_manager'
POINT = 'SchedulerProfilerManager._stop_profile'


def fixture(version):
    assets, prepared = candidate_session(version, 'a' * 32)
    release = source_profile(version)
    context = {'pid': 1234, 'start_ticks': 11, 'uid': 1000, 'pid_namespace': 22, 'time_namespace': 33,
               'boot_sha256': 'b' * 64, 'time_offsets_sha256': 'c' * 64}
    start = {'schema': sensor.SCHEMA, 'profile': sensor.PROFILE, 'commit': release['source_commit'],
             'session': prepared['session'], 'settings_sha256': prepared['assets']['profiler-settings.json']['sha256'],
             'sensor_sha256': prepared['assets']['guard_lifecycle_sensor.py']['sha256'],
             'context': context, 'producer_authenticated': False}
    state = {'profile_in_progress': True, 'torch_profiler_present': True, 'delegated_manager_present': False,
             'result_success': None, 'actual_collection_ended_verified': False, 'gpu_resource_release_verified': False}
    call = {'point': POINT, 'source_module': MODULE, 'source_verified': True, 'operation': 1,
            'parent_operation': None, 'phase': 'CALL', 'state': state}
    returned = {**call, 'phase': 'RETURN', 'state': {**state, 'profile_in_progress': False,
                'torch_profiler_present': False, 'result_success': True}}
    events = [('START', start), ('MODULE', {'module': MODULE, 'verified': True,
        'source_sha256': release['sources'][MODULE.replace('.', '/') + '.py']['sha256'], 'code_sha256': 'd' * 64}),
        ('SG_PROFILER', call), ('SG_PROFILER', returned), ('END', {'reason': 'SEALED'})]
    return assets, prepared, events


def wire(events):
    rows, previous = [], '0' * 64
    for seq, (event, payload) in enumerate(events):
        line = canonical({'seq': seq, 'event': event, 'monotonic_ns': 1000 + seq,
                          'previous_sha256': previous, 'payload': payload})
        rows.append(line)
        previous = hashlib.sha256(line).hexdigest()
    return b''.join(rows)


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_sealed_calls_retain_metadata_and_never_imply_gpu_stop_or_process_trust(version, tmp_path):
    assets, prepared, events = fixture(version)
    assert len(assets) == 9
    validate_session(prepared)
    from tests.test_sglang_profiler_sensor import base
    candidate = base(version)
    settings_path = tmp_path / 'EXAMPLE-settings.json'
    settings_path.write_bytes(assets['profiler-settings.json'])
    settings, digest = candidate.load_settings(settings_path)
    assert settings['output_dir'] == prepared['data_directory']
    assert digest == prepared['assets']['profiler-settings.json']['sha256']
    rows, result = parse_recording(wire(events), prepared)
    assert len(rows) == 5 and result['gaps'] == [] and result['recording_closed'] is True
    call, = result['calls']
    assert call['state_before']['profile_in_progress'] is True and call['state_after']['profile_in_progress'] is False
    assert call['point'] == POINT and call['source_verified'] is True
    assert result['wire_integrity_verified'] is True
    assert all(result[key] is False for key in ('producer_authenticated', 'runtime_qualified',
        'physical_process_binding_verified', 'actual_collection_ended_verified', 'gpu_resource_release_verified'))


@pytest.mark.parametrize('damage', ['source', 'settings', 'observer', 'session', 'unknown-field', 'source-before-module',
    'duplicate-call', 'wrong-return', 'unknown-point', 'private-field', 'gpu-claim', 'bool-operation', 'bad-phase'])
def test_wrong_binding_or_unbounded_payload_is_rejected_even_with_a_valid_hash_chain(damage):
    assets, prepared, events = fixture('0.5.23')
    call, returned = events[2][1], events[3][1]
    if damage == 'source':
        events[1][1]['source_sha256'] = '0' * 64
    elif damage in {'settings', 'observer', 'session'}:
        key = {'settings': 'settings_sha256', 'observer': 'sensor_sha256', 'session': 'session'}[damage]
        events[0][1][key] = '0' * len(events[0][1][key])
    elif damage == 'unknown-field':
        events[1][1]['private'] = 'EXAMPLE-private-source'
    elif damage == 'source-before-module':
        events.pop(1)
    elif damage == 'duplicate-call':
        events.insert(3, ('SG_PROFILER', deepcopy(call)))
    elif damage == 'wrong-return':
        returned['operation'] = 2
    elif damage == 'unknown-point':
        call['point'] = []
    elif damage == 'private-field':
        call['state']['prompt'] = 'EXAMPLE-private-prompt'
    elif damage == 'gpu-claim':
        returned['state']['actual_collection_ended_verified'] = True
    elif damage == 'bool-operation':
        call['operation'] = True
    else:
        returned['phase'] = []
    with pytest.raises(ValueError, match='SGLANG_PROFILER_RECORDING_'):
        parse_recording(wire(events), prepared)


@pytest.mark.parametrize('damage', ['hash', 'sequence', 'clock', 'tail', 'noncanonical'])
def test_corrupted_envelope_cannot_be_repaired_or_admitted(damage):
    assets, prepared, events = fixture('0.5.22')
    raw = wire(events)
    lines = raw.splitlines(keepends=True)
    row = json.loads(lines[2])
    if damage == 'hash':
        row['previous_sha256'] = '0' * 64
    elif damage == 'sequence':
        row['seq'] = 0
    elif damage == 'clock':
        row['monotonic_ns'] = 0
    if damage == 'tail':
        raw = raw[:-1]
    elif damage == 'noncanonical':
        lines[2] = json.dumps(row).encode() + b'\n'
        raw = b''.join(lines)
    else:
        lines[2] = canonical(row)
        raw = b''.join(lines)
    with pytest.raises(ValueError, match='SGLANG_PROFILER_RECORDING_'):
        parse_recording(raw, prepared)


@pytest.mark.parametrize('mode', ['missing-end', 'bound', 'missing-return', 'unverified-source'])
def test_valid_but_incomplete_facts_remain_gaps(mode):
    assets, prepared, events = fixture('0.5.23')
    if mode == 'missing-end':
        events.pop()
    elif mode == 'bound':
        events[-1][1]['reason'] = 'BOUND_REACHED'
    elif mode == 'missing-return':
        events.pop(3)
    else:
        events[1] = ('MODULE', {'module': MODULE, 'verified': False})
        for _, row in events[2:4]:
            row['source_verified'] = False
    _, result = parse_recording(wire(events), prepared)
    assert result['gaps'] and result['actual_collection_ended_verified'] is False


def test_forged_session_receipt_does_not_widen_profile_or_admit_future_source():
    assets, prepared, events = fixture('0.5.23')
    prepared['runtime_qualified'] = True
    with pytest.raises(ValueError, match='SGLANG_PROFILER_SESSION_UNVERIFIED'):
        parse_recording(wire(events), prepared)
    with pytest.raises(ValueError, match='SGLANG_SERVING_RELEASE_UNREVIEWED'):
        candidate_session('future', 'a' * 32)


def test_local_wire_inspection_cli_does_not_turn_a_file_into_product_evidence(tmp_path):
    from tools.sglang_campaign import main
    assets, prepared, events = fixture('0.5.23')
    manifest = tmp_path / 'candidate-assets.json'
    recording = tmp_path / 'EXAMPLE-metadata.jsonl'
    out = tmp_path / 'summary.json'
    manifest.write_text(json.dumps(prepared), encoding='utf-8')
    recording.write_bytes(wire(events))
    main(['profiler-recording', '--prepared', str(manifest), '--recording', str(recording), '--out', str(out)])
    result = json.loads(out.read_bytes())
    assert result['record_count'] == 5 and result['data_origin'] == 'DECLARED'
    assert result['is_product_evidence_or_report'] is result['gpu_execution'] is result['runtime_qualified'] is False
    assert result['gaps'] and result['summary']['physical_process_binding_verified'] is False
    with pytest.raises(SystemExit, match='SGLANG_CAMPAIGN_OUTPUT_EXISTS'):
        main(['profiler-recording', '--prepared', str(manifest), '--recording', str(recording), '--out', str(out)])
