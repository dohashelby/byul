"""Owned source/asset/key/process framing and CLI; no real audit or network."""
import base64
from copy import deepcopy
import json
from unittest.mock import patch

import pytest

from guard.adapters.engine_provider import get_provider
from guard.adapters.sglang_combined_preparation import candidate_session
from guard.adapters.sglang_usage_network_collection import SCHEMA, parse_packet
from guard.adapters.sglang_usage_network_sensor import session_paths
from guard.collectors.owned_profiler import collect
from guard.models import canonical_json, sha256_hex
from guard.runtime.engine_http import KubernetesHTTP, REQUEST_BINDING_PROFILE, KubernetesBindingError
from tests.test_sglang_log_integrity_collection import setup as log_setup
from tests.test_sglang_installed_sources import inventory
from tests.test_sglang_usage_network import fixture, recording


def setup(tmp_path, monkeypatch, version, slot, damage=None):
    assets, private, prepared = candidate_session(version, include_log_integrity=True, include_usage_network=True)
    env, target, _, _, _, fallback, calls = log_setup(tmp_path, version, action='seal', prepared=prepared)
    selected = prepared['usage_network'][slot]
    settings, filename = session_paths(slot)
    _, _, _, _, observer, writer, native = fixture(tmp_path, monkeypatch, version, slot,
        bundle=({name: assets[name] for name in selected['assets']}, {filename: private[filename]}, selected))
    native.fastapi_telemetry_disabled_kwargs()
    observer.audit_callback('socket.connect', (None, ('EXAMPLE-private-destination', 4318)))
    raw, context = recording(selected, writer.events, writer.context), writer.context
    document = {'schema': SCHEMA, 'session': selected['session'], 'settings_sha256': selected['assets'][settings.rsplit('/', 1)[-1]]['sha256'],
        'action': 'seal', 'sealed_marker_verified': True, 'directory_identity': [1, 2, context['uid'], 0o40700, 4096, 1, 1],
        'reader_context': {**context, 'pid': context['pid'] + 100000}, 'started_ns': 10000, 'finished_ns': 20000,
        'files': [{'name': 'pid-' + str(context['pid']) + '-' + str(context['start_ticks']) + '.jsonl',
            'sha256': sha256_hex(raw), 'bytes': len(raw), 'identity': [1, 3, context['uid'], 0o100600, len(raw), 2, 2],
            'wire_b64': base64.b64encode(raw).decode(), 'context_before': context, 'context_after': context,
            'same_executable_before': True, 'same_executable_after': True}], 'producer_authenticated': False}
    strategy = get_provider('sglang').evidence_contract('usage_network_candidate_collection', env, prepared, slot, 'seal')
    calls['usage_sources'], calls['usage_records'] = 0, 0
    def runner(argv, **kwargs):
        assert 'input_bytes' not in kwargs, 'metadata collector sent engine HTTP control'
        script = argv[-1]
        if 'exec' in argv and script == strategy['source_profile']['inventory_script']:
            calls['usage_sources'] += 1
            value = inventory(strategy['source_profile'])
            if damage == 'source-before' or damage == 'source-after' and calls['usage_sources'] == 2:
                next(row for row in value['sources'] if row['path'] == 'sglang/srt/observability/trace.py')['sha256'] = '0' * 64
            return {'returncode': 0, 'stdout_bytes': canonical_json(value), 'stderr_bytes': b'', 'capture': {'complete': True}}
        if 'exec' in argv and script == strategy['reader_source']:
            calls['usage_records'] += 1
            return {'returncode': 0, 'stdout_bytes': canonical_json(document), 'stderr_bytes': b'EXAMPLE-private', 'capture': {'complete': True}}
        result = fallback(argv, **kwargs)
        if 'exec' in argv and script == strategy['asset_profile']['inventory_script']:
            if damage == 'key-before' or damage == 'key-after' and calls['assets'] == 2:
                value = json.loads(result['stdout_bytes'])
                value['assets'][filename]['sha256'] = '0' * 64
                result['stdout_bytes'] = canonical_json(value)
        if damage == 'owner-after' and calls['usage_records'] and 'get' in argv and 'engine-pod' in argv:
            value = json.loads(result['stdout_bytes'])
            value['metadata']['uid'] = 'EXAMPLE-replaced-after-usage-collection'
            result['stdout_bytes'] = canonical_json(value)
        return result
    return env, target, prepared, strategy, document, runner, calls


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
@pytest.mark.parametrize('slot', ['obs04', 'obs05', 'plt07'])
def test_owned_metadata_keeps_syscall_result_payload_and_report_purpose_unverified(tmp_path, monkeypatch, version, slot):
    env, target, _, strategy, _, runner, calls = setup(tmp_path, monkeypatch, version, slot)
    result = collect(KubernetesHTTP(target, env, duration=60, runner=runner, profile=REQUEST_BINDING_PROFILE),
        strategy, target=target, target_sha256=sha256_hex(canonical_json(target)), kind='usage-network')
    assert calls['usage_sources'] == calls['assets'] == 2 and calls['usage_records'] == 1
    assert result['data_origin'] == 'EXAMPLE' and result['runtime_qualified'] is result['gpu_execution'] is False
    projection = result['projection']
    assert projection['slot'] == slot and projection['all_current_process_contexts_verified'] is True
    assert projection['usage_send_sensor_available'] is projection['all_network_traffic_observed'] is False
    assert projection['actual_report_payload_fields_verified'] is projection['whole_check_complete'] is False
    summary = projection['recordings'][0]['summary']
    assert summary['physical_process_binding_verified'] is True and len(summary['network_attempts']) == 1
    assert summary['socket_operation_success_verified'] is False
    assert b'wire_b64' not in canonical_json(result) and b'EXAMPLE-private' not in canonical_json(result)
    assert all(r['asset_count'] == 22 and r['private_file_count'] == 7 for r in result['bootstrap_asset_comparisons'])


@pytest.mark.parametrize('damage', ['source-before', 'source-after', 'key-before', 'key-after', 'owner-after'])
def test_changed_native_source_slot_key_or_owner_discards_projection(tmp_path, monkeypatch, damage):
    env, target, _, strategy, _, runner, calls = setup(tmp_path, monkeypatch, '0.5.23', 'obs04', damage)
    with pytest.raises((ValueError, KubernetesBindingError)):
        collect(KubernetesHTTP(target, env, duration=60, runner=runner, profile=REQUEST_BINDING_PROFILE), strategy,
            target=target, target_sha256=sha256_hex(canonical_json(target)), kind='usage-network')
    assert calls['usage_records'] == (0 if damage.endswith('before') else 1)


@pytest.mark.parametrize('damage', ['slot-session', 'key-as-wire', 'mode', 'wire-sha', 'schema', 'unsealed'])
def test_foreign_or_unsealed_wire_cannot_be_used_for_a_different_check(tmp_path, monkeypatch, damage):
    _, _, prepared, _, document, _, _ = setup(tmp_path, monkeypatch, '0.5.23', 'obs04')
    value = deepcopy(document)
    if damage == 'slot-session': value['session'] = prepared['usage_network']['obs05']['session']
    elif damage == 'key-as-wire': value['files'][0]['name'] = 'usage-network-obs04-key.json'
    elif damage == 'mode': value['files'][0]['identity'][3] = 0o100644
    elif damage == 'wire-sha': value['files'][0]['sha256'] = '0' * 64
    elif damage == 'schema': value['schema'] = 'guard-sglang-profiler-recording-capture/1'
    else: value['sealed_marker_verified'] = False
    with pytest.raises(ValueError): parse_packet(value, prepared, slot='obs04', action='seal')


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
@pytest.mark.parametrize('slot', ['obs04', 'obs05', 'plt07'])
def test_cli_bound_collection_and_unbound_wire_are_not_product_reports(tmp_path, monkeypatch, version, slot):
    from tools.sglang_campaign import main
    env, target, prepared, _, document, runner, _ = setup(tmp_path, monkeypatch, version, slot)
    paths = {name: tmp_path / (name + '.json') for name in ('environment', 'target', 'prepared', 'bound', 'unbound')}
    for name, value in (('environment', env.to_dict()), ('target', target), ('prepared', prepared)):
        paths[name].write_bytes(canonical_json(value))
    with patch('guard.runtime.engine_http.KubernetesHTTP', lambda t, e, **kw: KubernetesHTTP(t, e, runner=runner, **kw)):
        main(['collect-usage-network', '--slot', slot, '--seal', '--environment', str(paths['environment']),
            '--target', str(paths['target']), '--prepared', str(paths['prepared']), '--out', str(paths['bound'])])
    raw = tmp_path / 'original.jsonl'
    raw.write_bytes(base64.b64decode(document['files'][0]['wire_b64']))
    main(['usage-network-recording', '--slot', slot, '--prepared', str(paths['prepared']),
        '--recording', str(raw), '--out', str(paths['unbound'])])
    bound, unbound = (json.loads(paths[name].read_bytes()) for name in ('bound', 'unbound'))
    assert bound['data_origin'] == 'EXAMPLE' and bound['runtime_qualified'] is False
    assert unbound['data_origin'] == 'DECLARED' and unbound['is_product_evidence_or_report'] is False
    assert unbound['summary']['physical_process_binding_verified'] is False
