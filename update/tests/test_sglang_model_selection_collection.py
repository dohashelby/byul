"""Owned candidate metadata and unchanged selected observer source closure."""
import base64
from copy import deepcopy
import json
from unittest.mock import patch

import pytest

from guard.adapters.engine_provider import get_provider
from guard.adapters.sglang_combined_preparation import candidate_session
from guard.adapters.sglang_model_selection_collection import SCHEMA, parse_packet
from guard.collectors.owned_profiler import collect
from guard.models import canonical_json, sha256_hex
from guard.runtime.engine_http import KubernetesHTTP, REQUEST_BINDING_PROFILE
from guard.runtime.kubernetes_http import KubernetesBindingError
from tests.test_sglang_log_integrity_collection import setup as log_setup
from tests.test_sglang_model_selection import fixture, recording
from tests.test_sglang_installed_sources import inventory


def setup(tmp_path, monkeypatch, version='0.5.23', damage=None, *, native_state=None):
    assets, private, prepared = candidate_session(version, include_log_integrity=True, include_model_selection=True,
        include_usage_network=True, include_initialization=True,
        initialization_delay={'stage': 'model-load', 'tp_rank': 0, 'pp_rank': 0, 'max_hold_ms': 100})
    env, target, _, _, _, fallback, calls = log_setup(tmp_path, version, action='seal', prepared=prepared)
    selected = prepared['model_selection']
    _, _, _, base, helper, observer, writer, modules = fixture(tmp_path, monkeypatch, version,
        bundle=({n: assets[n] for n in selected['assets']}, {'model-selection-key.json': private['model-selection-key.json']}, selected))
    from guard.adapters.sglang_model_selection_sensor import AUTH
    modules[AUTH].decide_request_auth()
    if native_state is not None:
        native_state.update(base=base, helper=helper, writer=writer, modules=modules, private=private)
    raw, context = recording(selected, writer.events, writer.context), writer.context
    (tmp_path / 'original-model-recording.jsonl').write_bytes(raw)
    packet = {'schema': SCHEMA, 'session': selected['session'],
        'settings_sha256': selected['assets']['model-selection-settings.json']['sha256'], 'action': 'seal',
        'sealed_marker_verified': True, 'directory_identity': [1, 2, context['uid'], 0o40700, 4096, 1, 1],
        'reader_context': {**context, 'pid': context['pid'] + 100000}, 'started_ns': 10000, 'finished_ns': 20000,
        'files': [{'name': 'pid-' + str(context['pid']) + '-' + str(context['start_ticks']) + '.jsonl',
            'sha256': sha256_hex(raw), 'bytes': len(raw), 'identity': [1, 3, context['uid'], 0o100600, len(raw), 2, 2],
            'wire_b64': base64.b64encode(raw).decode(), 'context_before': context, 'context_after': context,
            'same_executable_before': True, 'same_executable_after': True}], 'producer_authenticated': False}
    strategy = get_provider('sglang').evidence_contract('model_selection_candidate_collection', env, prepared, 'seal')
    calls.update(model_sources=0, model_records=0)
    def runner(argv, **kwargs):
        assert 'input_bytes' not in kwargs, 'metadata collector sent HTTP control'
        script = argv[-1]
        if 'exec' in argv and script == strategy['source_profile']['inventory_script']:
            calls['model_sources'] += 1
            v = inventory(strategy['source_profile'])
            if damage == 'source-before' or damage == 'source-after' and calls['model_sources'] == 2:
                next(r for r in v['sources'] if r['path'] == 'sglang/srt/utils/auth.py')['sha256'] = '0' * 64
            return {'returncode': 0, 'stdout_bytes': canonical_json(v), 'stderr_bytes': b'', 'capture': {'complete': True}}
        if 'exec' in argv and script == strategy['reader_source']:
            calls['model_records'] += 1
            if native_state is not None:
                current = recording(selected, writer.events, writer.context)
                row = packet['files'][0]
                row.update(wire_b64=base64.b64encode(current).decode(), sha256=sha256_hex(current), bytes=len(current))
                row['identity'][4] = len(current)
                (tmp_path / 'original-model-recording.jsonl').write_bytes(current)
            return {'returncode': 0, 'stdout_bytes': canonical_json(packet), 'stderr_bytes': b'EXAMPLE-private', 'capture': {'complete': True}}
        result = fallback(argv, **kwargs)
        if 'exec' in argv and script == strategy['asset_profile']['inventory_script']:
            if damage == 'key-before' or damage == 'key-after' and calls['assets'] == 2:
                v = json.loads(result['stdout_bytes']);v['assets']['model-selection-key.json']['sha256'] = '0' * 64
                result['stdout_bytes'] = canonical_json(v)
        if damage == 'owner-after' and calls['model_records'] and 'get' in argv and 'engine-pod' in argv:
            v = json.loads(result['stdout_bytes']);v['metadata']['uid'] = 'EXAMPLE-replaced-owner'
            result['stdout_bytes'] = canonical_json(v)
        return result
    return env, target, prepared, strategy, packet, runner, calls


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_owned_model_capture_requires_source_all_nine_keys_and_current_process(tmp_path, monkeypatch, version):
    env, target, prepared, strategy, _, runner, calls = setup(tmp_path, monkeypatch, version)
    result = collect(KubernetesHTTP(target, env, runner=runner, duration=60, profile=REQUEST_BINDING_PROFILE), strategy,
        target=target, target_sha256=sha256_hex(canonical_json(target)), kind='model-selection')
    assert calls['model_sources'] == calls['assets'] == 2 and calls['model_records'] == 1
    assert result['projection']['all_current_process_contexts_verified'] is True
    assert result['data_origin'] == 'EXAMPLE' and result['gpu_execution'] is result['runtime_qualified'] is False
    assert result['projection']['final_model_identity_verified'] is result['projection']['worker_request_lineage_verified'] is False
    assert all(r['asset_count'] == 31 and r['private_file_count'] == 9 for r in result['bootstrap_asset_comparisons'])
    assert b'EXAMPLE-private' not in canonical_json(result) and b'wire_b64' not in canonical_json(result)
    provider = get_provider('sglang')
    strategies = [provider.evidence_contract('profiler_candidate_collection', env, prepared, 'seal'),
        provider.evidence_contract('request_identity_candidate_collection', env, prepared, 'req12', 'seal'),
        provider.evidence_contract('log_integrity_candidate_collection', env, prepared, 'seal'),
        provider.evidence_contract('initialization_candidate_collection', env, prepared, 'stages', 'seal'),
        provider.evidence_contract('usage_network_candidate_collection', env, prepared, 'obs04', 'seal')]
    for s in strategies:
        assert 'sglang/srt/utils/auth.py' in s['source_profile']['groups'][s['source_group']]


@pytest.mark.parametrize('damage', ['source-before', 'source-after', 'key-before', 'key-after', 'owner-after'])
def test_source_key_or_process_replacement_discards_model_projection(tmp_path, monkeypatch, damage):
    env, target, _, strategy, _, runner, calls = setup(tmp_path, monkeypatch, damage=damage)
    with pytest.raises((ValueError, KubernetesBindingError)):
        collect(KubernetesHTTP(target, env, runner=runner, duration=60, profile=REQUEST_BINDING_PROFILE), strategy,
            target=target, target_sha256=sha256_hex(canonical_json(target)), kind='model-selection')
    assert calls['model_records'] == (0 if damage.endswith('before') else 1)


@pytest.mark.parametrize('damage', ['session', 'key-as-wire', 'world-readable', 'wire-sha', 'unsealed'])
def test_unbound_or_private_packet_cannot_become_owned_model_metadata(tmp_path, monkeypatch, damage):
    _, _, prepared, _, packet, _, _ = setup(tmp_path, monkeypatch)
    v = deepcopy(packet)
    if damage == 'session': v['session'] = prepared['request_identity']['req12']['session']
    elif damage == 'key-as-wire': v['files'][0]['name'] = 'model-selection-key.json'
    elif damage == 'world-readable': v['files'][0]['identity'][3] = 0o100644
    elif damage == 'wire-sha': v['files'][0]['sha256'] = '0' * 64
    else: v['sealed_marker_verified'] = False
    with pytest.raises(ValueError): parse_packet(v, prepared, 'seal')


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_candidate_cli_does_not_create_a_product_report_or_gpu_claim(tmp_path, monkeypatch, version):
    from tools.sglang_campaign import main
    env, target, prepared, _, _, runner, _ = setup(tmp_path, monkeypatch, version)
    paths = {k: tmp_path / (k + '.json') for k in ('env', 'target', 'prepared', 'bound', 'unbound')}
    for k, v in (('env', env.to_dict()), ('target', target), ('prepared', prepared)): paths[k].write_bytes(canonical_json(v))
    with patch('guard.runtime.engine_http.KubernetesHTTP', lambda t, e, **kw: KubernetesHTTP(t, e, **{**kw, 'runner': runner})):
        main(['collect-model-selection', '--environment', str(paths['env']), '--target', str(paths['target']),
            '--prepared', str(paths['prepared']), '--seal', '--out', str(paths['bound'])])
    main(['model-selection-recording', '--prepared', str(paths['prepared']), '--recording',
        str(tmp_path / 'original-model-recording.jsonl'), '--out', str(paths['unbound'])])
    bound, unbound = (json.loads(paths[k].read_bytes()) for k in ('bound', 'unbound'))
    assert bound['data_origin'] == 'EXAMPLE' and bound['runtime_qualified'] is False
    assert unbound['data_origin'] == 'DECLARED' and unbound['is_product_evidence_or_report'] is False
