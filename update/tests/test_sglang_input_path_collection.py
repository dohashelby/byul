"""Owned input metadata and single-boot closure; no input challenge or GPU."""
import base64
from copy import deepcopy
import json
from unittest.mock import patch
import types

import pytest

from guard.adapters.engine_provider import get_provider
from guard.adapters.sglang_combined_preparation import candidate_session
from guard.adapters.sglang_input_path_sensor import session_paths, SLOTS, TOKENIZER, SCHEDULER_POINTS
from guard.adapters.sglang_input_path_collection import SCHEMA, parse_packet
from guard.collectors.owned_profiler import collect
from guard.models import canonical_json, sha256_hex
from guard.runtime.engine_http import KubernetesHTTP, REQUEST_BINDING_PROFILE
from guard.runtime.kubernetes_http import KubernetesBindingError
from tests.test_sglang_log_integrity_collection import setup as log_setup
from tests.test_sglang_input_path import fixture, recording
from tests.test_sglang_installed_sources import inventory


def setup(tmp_path, monkeypatch, version='0.5.23', slot='req08', damage=None, *, native_state=None):
    assets, private, prepared = candidate_session(version, include_log_integrity=True, include_model_selection=True,
        include_usage_network=True, include_initialization=True, include_input_path=True,
        initialization_delay={'stage': 'model-load', 'tp_rank': 0, 'pp_rank': 0, 'max_hold_ms': 100})
    env, target, _, _, _, fallback, calls = log_setup(tmp_path, version, action='seal', prepared=prepared)
    selected = prepared['input_path'][slot];settings, filename = session_paths(slot)
    _, _, _, base, helper, observer, writer, modules = fixture(tmp_path, monkeypatch, version, slot,
        bundle=({n: assets[n] for n in selected['assets']}, {filename: private[filename]}, selected))
    modules[TOKENIZER].TokenizerManager().init_tokenizer_and_processor()
    if native_state is not None: native_state.update(base=base, helper=helper, observer=observer, writer=writer, modules=modules, private=private)
    raw, context = recording(selected, writer.events, writer.context), writer.context
    (tmp_path / 'original-input-recording.jsonl').write_bytes(raw)
    packet = {'schema': SCHEMA, 'session': selected['session'],
        'settings_sha256': selected['assets'][settings.rsplit('/', 1)[-1]]['sha256'], 'action': 'seal',
        'sealed_marker_verified': True, 'directory_identity': [1, 2, context['uid'], 0o40700, 4096, 1, 1],
        'reader_context': {**context, 'pid': context['pid'] + 100000}, 'started_ns': 10000, 'finished_ns': 20000,
        'files': [{'name': 'pid-' + str(context['pid']) + '-' + str(context['start_ticks']) + '.jsonl',
            'sha256': sha256_hex(raw), 'bytes': len(raw), 'identity': [1, 3, context['uid'], 0o100600, len(raw), 2, 2],
            'wire_b64': base64.b64encode(raw).decode(), 'context_before': context, 'context_after': context,
            'same_executable_before': True, 'same_executable_after': True}], 'producer_authenticated': False}
    strategy = get_provider('sglang').evidence_contract('input_path_candidate_collection', env, prepared, slot, 'seal')
    calls.update(input_sources=0, input_records=0)
    def runner(argv, **kwargs):
        assert 'input_bytes' not in kwargs, 'metadata capture dispatched HTTP'
        script = argv[-1]
        if 'exec' in argv and script == strategy['source_profile']['inventory_script']:
            calls['input_sources'] += 1;v = inventory(strategy['source_profile'])
            if damage == 'source-before' or damage == 'source-after' and calls['input_sources'] == 2:
                next(r for r in v['sources'] if r['path'] == 'sglang/srt/entrypoints/openai/protocol.py')['sha256'] = '0' * 64
            return {'returncode': 0, 'stdout_bytes': canonical_json(v), 'stderr_bytes': b'', 'capture': {'complete': True}}
        if 'exec' in argv and script == strategy['reader_source']:
            calls['input_records'] += 1
            if native_state is not None:
                transfer = [p for p in writer.events if p[0] == 'SG_INPUT_CALL' and p[1]['point'] in SCHEDULER_POINTS]
                current = recording(selected, [p for p in writer.events if p not in transfer], writer.context)
                row = packet['files'][0];row.update(wire_b64=base64.b64encode(current).decode(), sha256=sha256_hex(current), bytes=len(current))
                row['identity'][4] = len(current)
                (tmp_path / 'original-input-recording.jsonl').write_bytes(current)
                if transfer:
                    child = {**context, 'pid': context['pid'] + 1, 'start_ticks': context['start_ticks'] + 1}
                    worker_wire = recording(selected, [p for p in writer.events if p[0] == 'MODULE'] + transfer,
                                            child, start_ns=1000)
                    packet['files'].append({**row, 'name': f"pid-{child['pid']}-{child['start_ticks']}.jsonl",
                        'identity': [1, 4, child['uid'], 0o100600, len(worker_wire), 2, 2], 'context_before': child,
                        'context_after': child, 'bytes': len(worker_wire), 'wire_b64': base64.b64encode(worker_wire).decode(),
                        'sha256': sha256_hex(worker_wire)})
            return {'returncode': 0, 'stdout_bytes': canonical_json(packet), 'stderr_bytes': b'EXAMPLE-private', 'capture': {'complete': True}}
        result = fallback(argv, **kwargs)
        if 'exec' in argv and script == strategy['asset_profile']['inventory_script']:
            if damage == 'key-before' or damage == 'key-after' and calls['assets'] == 2:
                v = json.loads(result['stdout_bytes']);v['assets'][filename]['sha256'] = '0' * 64
                result['stdout_bytes'] = canonical_json(v)
        if damage == 'owner-after' and calls['input_records'] and 'get' in argv and 'engine-pod' in argv:
            v = json.loads(result['stdout_bytes']);v['metadata']['uid'] = 'EXAMPLE-replaced-owner'
            result['stdout_bytes'] = canonical_json(v)
        return result
    return env, target, prepared, strategy, packet, runner, calls


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
@pytest.mark.parametrize('slot', SLOTS)
def test_owned_candidate_keeps_token_equality_code_and_worker_consumption_unverified(tmp_path, monkeypatch, version, slot):
    env, target, prepared, strategy, _, runner, calls = setup(tmp_path, monkeypatch, version, slot)
    result = collect(KubernetesHTTP(target, env, runner=runner, duration=60, profile=REQUEST_BINDING_PROFILE), strategy,
        target=target, target_sha256=sha256_hex(canonical_json(target)), kind='input-path')
    assert calls['input_sources'] == calls['assets'] == 2 and calls['input_records'] == 1
    assert result['projection']['all_current_process_contexts_verified'] is True
    assert result['data_origin'] == 'EXAMPLE' and result['gpu_execution'] is result['runtime_qualified'] is False
    assert result['projection']['token_values_observed'] is result['projection']['final_code_identity_verified'] is False
    assert all(r['asset_count'] == 37 and r['private_file_count'] == 13 for r in result['bootstrap_asset_comparisons'])
    assert b'EXAMPLE-private' not in canonical_json(result) and b'wire_b64' not in canonical_json(result)
    provider = get_provider('sglang')
    strategies = [provider.evidence_contract('profiler_candidate_collection', env, prepared, 'seal'),
        provider.evidence_contract('request_identity_candidate_collection', env, prepared, 'req12', 'seal'),
        provider.evidence_contract('log_integrity_candidate_collection', env, prepared, 'seal'),
        provider.evidence_contract('initialization_candidate_collection', env, prepared, 'stages', 'seal'),
        provider.evidence_contract('usage_network_candidate_collection', env, prepared, 'obs04', 'seal'),
        provider.evidence_contract('model_selection_candidate_collection', env, prepared, 'seal')]
    for s in strategies:
        assert 'sglang/srt/entrypoints/openai/protocol.py' in s['source_profile']['groups'][s['source_group']]


@pytest.mark.parametrize('damage', ['source-before', 'source-after', 'key-before', 'key-after', 'owner-after'])
def test_changed_source_key_or_owner_discards_input_projection(tmp_path, monkeypatch, damage):
    env, target, _, strategy, _, runner, calls = setup(tmp_path, monkeypatch, damage=damage)
    with pytest.raises((ValueError, KubernetesBindingError)):
        collect(KubernetesHTTP(target, env, runner=runner, duration=60, profile=REQUEST_BINDING_PROFILE), strategy,
            target=target, target_sha256=sha256_hex(canonical_json(target)), kind='input-path')
    assert calls['input_records'] == (0 if damage.endswith('before') else 1)


@pytest.mark.parametrize('damage', ['slot', 'key-as-wire', 'world-readable', 'wire-sha', 'unsealed'])
def test_foreign_or_private_packet_is_rejected(tmp_path, monkeypatch, damage):
    _, _, prepared, _, packet, _, _ = setup(tmp_path, monkeypatch)
    v = deepcopy(packet)
    if damage == 'slot': v['session'] = prepared['input_path']['sup08']['session']
    elif damage == 'key-as-wire': v['files'][0]['name'] = session_paths('req08')[1]
    elif damage == 'world-readable': v['files'][0]['identity'][3] = 0o100644
    elif damage == 'wire-sha': v['files'][0]['sha256'] = '0' * 64
    else: v['sealed_marker_verified'] = False
    with pytest.raises(ValueError): parse_packet(v, prepared, 'req08', 'seal')


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
@pytest.mark.parametrize('slot', SLOTS)
def test_metadata_cli_and_unbound_review_do_not_create_product_or_gpu_evidence(tmp_path, monkeypatch, version, slot):
    from tools.sglang_campaign import main
    env, target, prepared, _, _, runner, _ = setup(tmp_path, monkeypatch, version, slot)
    paths = {k: tmp_path / (k + '.json') for k in ('env', 'target', 'prepared', 'bound', 'unbound')}
    for k, v in (('env', env.to_dict()), ('target', target), ('prepared', prepared)): paths[k].write_bytes(canonical_json(v))
    with patch('guard.runtime.engine_http.KubernetesHTTP', lambda t, e, **kw: KubernetesHTTP(t, e, **{**kw, 'runner': runner})):
        main(['collect-input-path', '--environment', str(paths['env']), '--target', str(paths['target']),
            '--prepared', str(paths['prepared']), '--slot', slot, '--seal', '--out', str(paths['bound'])])
    main(['input-path-recording', '--prepared', str(paths['prepared']), '--slot', slot, '--recording',
        str(tmp_path / 'original-input-recording.jsonl'), '--out', str(paths['unbound'])])
    bound, unbound = (json.loads(paths[k].read_bytes()) for k in ('bound', 'unbound'))
    assert bound['data_origin'] == 'EXAMPLE' and bound['runtime_qualified'] is False
    assert unbound['data_origin'] == 'DECLARED' and unbound['is_product_evidence_or_report'] is False


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
@pytest.mark.parametrize('closed', [(), ('req08',)])
def test_all_sixteen_observers_share_source_once_and_keep_engine_privacy(tmp_path, monkeypatch, version, closed):
    from tests.test_sglang_combined_bootstrap import fixture as combined, loaded, HTTP_SOURCE
    from tests.test_sglang_input_path import IO_SOURCE, TM_SOURCE, PRIVATE
    from tests.test_sglang_initialization_combined import ENGINE
    module, assets, private, receipt, bases, writers, _ = combined(monkeypatch, version, closed=closed,
        include_input_path=True, include_model_selection=True, include_usage_network=True, include_log_integrity=True,
        include_initialization=True, initialization_delay={'stage': 'model-load', 'tp_rank': 0, 'pp_rank': 0, 'max_hold_ms': 100})
    module.install();module.install()
    assert len(bases) == 16 and len(assets) == 37 and len(private) == 13
    loaded(monkeypatch, module, tmp_path, 'sglang.srt.managers.io_struct', IO_SOURCE, bases)
    loaded(monkeypatch, module, tmp_path, TOKENIZER, TM_SOURCE, bases)
    http = loaded(monkeypatch, module, tmp_path, module.HTTP_MODULE, HTTP_SOURCE, bases)
    assert len(http.app.user_middleware) == (9 if not closed else 8)
    assert len({s.Middleware for s in module._INPUT_OBSERVERS.values()}) == 4
    engine = loaded(monkeypatch, module, tmp_path, module.ENGINE_MODULE, ENGINE, bases)
    args = types.SimpleNamespace(api_key=PRIVATE, admin_api_key=PRIVATE, watermark_config=PRIVATE)
    assert engine._server_args_for_logging(args) == {'served_model_name': 'EXAMPLE-model'}
    assert args.api_key == args.admin_api_key == args.watermark_config == PRIVATE
