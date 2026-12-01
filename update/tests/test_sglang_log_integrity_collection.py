"""EXAMPLE Kubernetes/CLI route, current source/asset/process pins kept closed."""
import base64
from copy import deepcopy
import json
from unittest.mock import patch

import pytest

from guard.adapters.engine_provider import get_provider
from guard.adapters.sglang_combined_preparation import candidate_session
from guard.adapters.sglang_log_integrity_collection import SCHEMA, parse_packet
from guard.collectors.owned_profiler import collect
from guard.models import canonical_json, sha256_hex
from guard.runtime.kubernetes_http import KubernetesHTTP, KubernetesBindingError, REQUEST_BINDING_PROFILE
from tests.test_sglang_graph_capture import inputs
from tests.test_sglang_log_integrity_recording import packets, wire


def packet(receipt, action):
    selected = receipt['log_integrity']
    values = packets(selected)
    context, raw = values[0][1]['context'], wire(values)
    return {'schema': SCHEMA, 'session': selected['session'],
        'settings_sha256': selected['assets']['log-integrity-settings.json']['sha256'],
        'action': action, 'sealed_marker_verified': True,
        'directory_identity': [1, 2, context['uid'], 0o40700, 4096, 1, 1],
        'reader_context': {**context, 'pid': 9999, 'start_ticks': 100}, 'started_ns': 10000, 'finished_ns': 20000,
        'files': [{'name': 'pid-' + str(context['pid']) + '-' + str(context['start_ticks']) + '.jsonl',
            'sha256': sha256_hex(raw), 'bytes': len(raw), 'identity': [1, 3, context['uid'], 0o100600, len(raw), 2, 2],
            'wire_b64': base64.b64encode(raw).decode(), 'context_before': deepcopy(context), 'context_after': deepcopy(context),
            'same_executable_before': True, 'same_executable_after': True}], 'producer_authenticated': False}


def setup(tmp_path, version, action='read', damage=None, prepared=None):
    env, target, _, fallback, calls = inputs(tmp_path, version, bootstrap_mode=True)
    receipt = prepared if prepared is not None else candidate_session(version, include_log_integrity=True)[2]
    target['engine']['command'][:] = receipt['launch_command']
    strategy = get_provider('sglang').evidence_contract('log_integrity_candidate_collection', env, receipt, action)
    document = packet(receipt, action)
    calls['records'] = 0

    def runner(argv, **kwargs):
        assert 'input_bytes' not in kwargs, 'observer capture must issue no engine HTTP control'
        script = argv[-1]
        if 'exec' in argv and script == strategy['asset_profile']['inventory_script']:
            calls['assets'] += 1
            inventory = {'schema': 'guard-sglang-combined-asset-inventory/1',
                'assets': {name: {**metadata, 'mount_readonly': True} for name, metadata in
                    {**receipt['assets'], **receipt['private_files']}.items()},
                'mountinfo_sha256': 'a' * 64, 'producer_authenticated': False}
            if damage == 'key-before' or damage == 'key-after' and calls['assets'] == 2:
                inventory['assets']['log-integrity-key.json']['sha256'] = '0' * 64
            return {'returncode': 0, 'stdout_bytes': canonical_json(inventory), 'stderr_bytes': b'EXAMPLE-private', 'capture': {'complete': True}}
        if 'exec' in argv and script == strategy['reader_source']:
            calls['records'] += 1
            return {'returncode': 0, 'stdout_bytes': canonical_json(document), 'stderr_bytes': b'EXAMPLE-private', 'capture': {'complete': True}}
        result = fallback(argv, **kwargs)
        if damage in {'source-before', 'source-after'} and 'exec' in argv and script == strategy['source_profile']['inventory_script']:
            if damage == 'source-before' or calls['source'] == 2:
                data = json.loads(result['stdout_bytes'])
                next(row for row in data['sources'] if row['path'] == 'sglang/srt/utils/log_utils.py')['sha256'] = '0' * 64
                result['stdout_bytes'] = canonical_json(data)
        if damage == 'owner-after' and calls['records'] and 'get' in argv and 'engine-pod' in argv:
            data = json.loads(result['stdout_bytes'])
            data['metadata']['uid'] = 'EXAMPLE-replaced-owner'
            result['stdout_bytes'] = canonical_json(data)
        return result
    return env, target, receipt, strategy, document, runner, calls


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
@pytest.mark.parametrize('action', ['read', 'seal'])
def test_owned_collection_checks_source_and_all_four_keys_before_and_after(tmp_path, version, action):
    env, target, _, strategy, _, runner, calls = setup(tmp_path, version, action)
    transport = KubernetesHTTP(target, env, duration=60, profile=REQUEST_BINDING_PROFILE, runner=runner)
    result = collect(transport, strategy, target=target, target_sha256=sha256_hex(canonical_json(target)), kind='log-integrity')
    assert result['schema'] == 'guard-bound-candidate-log-integrity-collection/1'
    assert calls['source'] == calls['assets'] == 2 and calls['records'] == 1
    assert result['data_origin'] == 'EXAMPLE' and result['runtime_qualified'] is False
    assert all(row['asset_count'] == 17 and row['private_file_count'] == 4 for row in result['bootstrap_asset_comparisons'])
    summary = result['projection']['recordings'][0]['summary']
    assert summary['physical_process_binding_verified'] is True
    assert summary['returned_json_calls'][0]['returned_handler_count'] == 1
    assert summary['stdout_delivery_verified'] is False and summary['whole_check_complete'] is False
    assert b'wire_b64' not in canonical_json(result) and b'EXAMPLE-private' not in canonical_json(result)


@pytest.mark.parametrize('damage', ['key-before', 'key-after', 'source-before', 'source-after', 'owner-after'])
def test_changed_key_source_or_owner_rejects_projection(tmp_path, damage):
    env, target, _, strategy, _, runner, calls = setup(tmp_path, '0.5.23', damage=damage)
    transport = KubernetesHTTP(target, env, duration=60, profile=REQUEST_BINDING_PROFILE, runner=runner)
    with pytest.raises((ValueError, KubernetesBindingError)):
        collect(transport, strategy, target=target, target_sha256=sha256_hex(canonical_json(target)), kind='log-integrity')
    assert calls['records'] == (0 if damage.endswith('before') else 1)


@pytest.mark.parametrize('damage', ['wrong-session', 'wrong-settings', 'wrong-key', 'foreign-file', 'world-readable', 'unsealed', 'wire-hash'])
def test_foreign_or_private_packet_is_rejected(damage):
    _, _, prepared = candidate_session('0.5.23', include_log_integrity=True)
    doc = packet(prepared, 'read')
    if damage == 'wrong-session': doc['session'] = prepared['request_identity']['lif10']['session']
    elif damage == 'wrong-settings': doc['settings_sha256'] = '0' * 64
    elif damage == 'foreign-file': doc['files'][0]['name'] = 'log-integrity-key.json'
    elif damage == 'world-readable': doc['files'][0]['identity'][3] = 0o100644
    elif damage == 'unsealed': doc['sealed_marker_verified'] = False
    elif damage == 'wire-hash': doc['files'][0]['sha256'] = '0' * 64
    else:
        rows = packets(prepared['log_integrity'])
        rows[0][1]['request_key_sha256'] = prepared['private_files']['request-identity-lif10-key.json']['sha256']
        raw = wire(rows)
        doc['files'][0].update(wire_b64=base64.b64encode(raw).decode(), bytes=len(raw), sha256=sha256_hex(raw))
        doc['files'][0]['identity'][4] = len(raw)
    with pytest.raises(ValueError): parse_packet(doc, prepared, action='read')


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_cli_bound_capture_and_unbound_wire_stay_separate(tmp_path, version, capsys):
    from tools.sglang_campaign import main
    env, target, prepared, _, _, runner, calls = setup(tmp_path, version, 'seal')
    paths = {name: tmp_path / (name + '.json') for name in ('environment', 'target', 'prepared')}
    paths['environment'].write_bytes(canonical_json(env.model_dump(mode='json')))
    paths['target'].write_bytes(canonical_json(target))
    paths['prepared'].write_bytes(canonical_json(prepared))
    capture_path, report_path = tmp_path / 'bound.json', tmp_path / 'unbound.json'
    with patch('guard.runtime.kubernetes_http.KubernetesHTTP', lambda t, e, **kw: KubernetesHTTP(t, e, runner=runner, **kw)):
        main(['collect-log-integrity', '--environment', str(paths['environment']), '--target', str(paths['target']),
              '--prepared', str(paths['prepared']), '--seal', '--out', str(capture_path)])
    captured = json.loads(capture_path.read_bytes())
    assert captured['data_origin'] == 'EXAMPLE' and captured['runtime_qualified'] is False
    assert captured['projection']['action'] == 'seal' and calls['records'] == 1
    wire_path = tmp_path / 'wire.jsonl'
    wire_path.write_bytes(wire(packets(prepared['log_integrity'])))
    main(['log-integrity-recording', '--prepared', str(paths['prepared']), '--recording', str(wire_path), '--out', str(report_path)])
    report = json.loads(report_path.read_bytes())
    assert report['data_origin'] == 'DECLARED' and report['is_product_evidence_or_report'] is False
    assert report['prepared_sha256'] == sha256_hex(canonical_json(prepared))
    assert report['summary']['physical_process_binding_verified'] is False
    assert report['summary']['whole_check_complete'] is False
    assert report['summary']['stdout_delivery_verified'] is False
    assert 'EXAMPLE-private' not in capsys.readouterr().out
    original = report_path.read_bytes()
    with pytest.raises(SystemExit, match='SGLANG_CAMPAIGN_OUTPUT_EXISTS'):
        main(['log-integrity-recording', '--prepared', str(paths['prepared']), '--recording', str(wire_path), '--out', str(report_path)])
    assert report_path.read_bytes() == original


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
@pytest.mark.parametrize('kind', ['profiler', 'request', 'graph'])
def test_existing_consumers_require_new_logging_sources_when_v2_is_selected(tmp_path, version, kind):
    env, _, _, _, _ = inputs(tmp_path, version, bootstrap_mode=True)
    _, _, prepared = candidate_session(version, include_log_integrity=True)
    provider = get_provider('sglang')
    if kind == 'profiler':
        selected = provider.evidence_contract('candidate_profiler_control', env, prepared)
        strategy = selected['collection']
    elif kind == 'request':
        strategy = provider.evidence_contract('request_identity_candidate_collection', env, prepared, 'lif10')
    else:
        selected = provider.evidence_contract('normal_graph_capture_report', env, prepared)
        strategy = {'source_profile': selected['source_profile'], 'source_group': selected['source_group'],
                    'reader_source': '', 'reader_source_sha256': ''}
    required = strategy['source_profile']['groups'][strategy['source_group']]
    assert {'sglang/srt/utils/log_utils.py', 'sglang/srt/utils/request_logger.py'} <= set(required)
