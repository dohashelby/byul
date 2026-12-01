"""Owned stage/admission collection and CLI, with no live startup controller."""
import base64
from copy import deepcopy
import json
from unittest.mock import patch

import pytest

from guard.adapters.engine_provider import get_provider
from guard.adapters.sglang_combined_preparation import candidate_session
from guard.adapters.sglang_initialization_collection import COMPONENTS, parse_packet
from guard.collectors.owned_profiler import collect
from guard.models import canonical_json, sha256_hex
from guard.runtime.kubernetes_http import KubernetesHTTP, REQUEST_BINDING_PROFILE, KubernetesBindingError
from tests.test_sglang_log_integrity_collection import setup as log_setup
from tests.test_sglang_initialization_recording import packets, wire
from tests.test_sglang_request_identity_recording import events as admission_events


def packet(prepared, component, action='seal'):
    selected = prepared['initialization']
    if component == 'admission': selected = selected['admission']
    values = packets(selected) if component == 'stages' else admission_events(selected)
    context, raw = values[0][1]['context'], wire(values)
    settings, schema, _ = COMPONENTS[component]
    return {'schema': schema, 'session': selected['session'], 'settings_sha256': selected['assets'][settings]['sha256'],
        'action': action, 'sealed_marker_verified': True,
        'directory_identity': [1, 2, context['uid'], 0o40700, 4096, 1, 1],
        'reader_context': {**context, 'pid': 9999, 'start_ticks': 100}, 'started_ns': 10000, 'finished_ns': 20000,
        'files': [{'name': 'pid-' + str(context['pid']) + '-' + str(context['start_ticks']) + '.jsonl',
            'sha256': sha256_hex(raw), 'bytes': len(raw), 'identity': [1, 3, context['uid'], 0o100600, len(raw), 2, 2],
            'wire_b64': base64.b64encode(raw).decode(), 'context_before': deepcopy(context), 'context_after': deepcopy(context),
            'same_executable_before': True, 'same_executable_after': True}], 'producer_authenticated': False}


def setup(tmp_path, version, component, damage=None):
    _, _, prepared = candidate_session(version, include_initialization=True, include_log_integrity=True)
    env, target, _, _, _, fallback, calls = log_setup(tmp_path, version, action='seal', prepared=prepared,
        damage=damage if damage in {'key-before', 'key-after', 'source-before', 'source-after', 'owner-after'} else None)
    strategy = get_provider('sglang').evidence_contract('initialization_candidate_collection', env, prepared, component, 'seal')
    document = packet(prepared, component)
    calls['init_records'] = 0
    def runner(argv, **kwargs):
        assert 'input_bytes' not in kwargs, 'readonly initialization collection issued engine control'
        if 'exec' in argv and argv[-1] == strategy['reader_source']:
            calls['init_records'] += 1
            assert argv[-5:-1] == ['python3', '-I', '-S', '-c']
            return {'returncode': 0, 'stdout_bytes': canonical_json(document), 'stderr_bytes': b'EXAMPLE-private', 'capture': {'complete': True}}
        result = fallback(argv, **kwargs)
        if damage == 'owner-after' and calls['init_records'] and 'get' in argv and 'engine-pod' in argv:
            owner_document = json.loads(result['stdout_bytes'])
            owner_document['metadata']['uid'] = 'EXAMPLE-replaced-after-initialization-capture'
            result['stdout_bytes'] = canonical_json(owner_document)
        return result
    return env, target, prepared, strategy, document, runner, calls


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
@pytest.mark.parametrize('component', ['stages', 'admission'])
def test_owned_source_all_keys_and_process_match_do_not_prove_startup_gate(tmp_path, version, component):
    env, target, prepared, strategy, _, runner, calls = setup(tmp_path, version, component)
    transport = KubernetesHTTP(target, env, duration=60, runner=runner, profile=REQUEST_BINDING_PROFILE)
    result = collect(transport, strategy, target=target, target_sha256=sha256_hex(canonical_json(target)), kind='initialization')
    assert calls['source'] == calls['assets'] == 2 and calls['init_records'] == 1
    assert result['data_origin'] == 'EXAMPLE' and result['runtime_qualified'] is False
    assert all(row['asset_count'] == 20 and row['private_file_count'] == 5 for row in result['bootstrap_asset_comparisons'])
    projection = result['projection']
    assert projection['component'] == component and projection['all_current_process_contexts_verified'] is True
    assert projection['actual_service_admission_verified'] is False and projection['whole_scope_complete'] is False
    summary = projection['recordings'][0]['summary']
    assert summary['physical_process_binding_verified'] is True
    if component == 'stages':
        assert len(summary['calls']) == 6
    else:
        assert summary['observed_assignment_count'] == 1
    assert b'wire_b64' not in canonical_json(result) and b'EXAMPLE-private' not in canonical_json(result)


@pytest.mark.parametrize('damage', ['key-before', 'key-after', 'source-before', 'source-after', 'owner-after'])
def test_changed_bootstrap_source_or_owner_discards_stage_projection(tmp_path, damage):
    env, target, _, strategy, _, runner, calls = setup(tmp_path, '0.5.23', 'stages', damage)
    transport = KubernetesHTTP(target, env, duration=60, runner=runner, profile=REQUEST_BINDING_PROFILE)
    with pytest.raises((ValueError, KubernetesBindingError)):
        collect(transport, strategy, target=target, target_sha256=sha256_hex(canonical_json(target)), kind='initialization')
    assert calls['init_records'] == (0 if damage.endswith('before') else 1)


@pytest.mark.parametrize('component', ['stages', 'admission'])
@pytest.mark.parametrize('damage', ['session', 'schema', 'settings', 'raw-key-file', 'wire-hash', 'world-readable', 'unsealed'])
def test_components_and_private_recording_boundaries_cannot_be_exchanged(component, damage):
    prepared = candidate_session('0.5.23', include_initialization=True)[2]
    document = packet(prepared, component)
    if damage == 'session': document['session'] = prepared['request_identity']['lif10']['session']
    elif damage == 'schema': document['schema'] = COMPONENTS['admission' if component == 'stages' else 'stages'][1]
    elif damage == 'settings': document['settings_sha256'] = '0' * 64
    elif damage == 'raw-key-file': document['files'][0]['name'] = 'request-identity-lif07-key.json'
    elif damage == 'wire-hash': document['files'][0]['sha256'] = '0' * 64
    elif damage == 'world-readable': document['files'][0]['identity'][3] = 0o100644
    else: document['sealed_marker_verified'] = False
    with pytest.raises(ValueError): parse_packet(document, prepared, component=component, action='seal')


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
@pytest.mark.parametrize('component', ['stages', 'admission'])
def test_cli_keeps_bound_metadata_separate_from_unbound_wire(tmp_path, version, component):
    from tools.sglang_campaign import main
    env, target, prepared, _, document, runner, calls = setup(tmp_path, version, component)
    paths = {name: tmp_path / (name + '.json') for name in ('environment', 'target', 'prepared')}
    for name, value in (('environment', env.to_dict()), ('target', target), ('prepared', prepared)):
        paths[name].write_bytes(canonical_json(value))
    bound, unbound, recording = tmp_path / 'bound.json', tmp_path / 'unbound.json', tmp_path / 'recording.jsonl'
    recording.write_bytes(base64.b64decode(document['files'][0]['wire_b64']))
    with patch('guard.runtime.kubernetes_http.KubernetesHTTP', lambda t, e, **kw: KubernetesHTTP(t, e, runner=runner, **kw)):
        main(['collect-initialization', '--component', component, '--seal', '--environment', str(paths['environment']),
            '--target', str(paths['target']), '--prepared', str(paths['prepared']), '--out', str(bound)])
    main(['initialization-recording', '--component', component, '--prepared', str(paths['prepared']),
          '--recording', str(recording), '--out', str(unbound)])
    captured, report = json.loads(bound.read_bytes()), json.loads(unbound.read_bytes())
    assert captured['data_origin'] == 'EXAMPLE' and calls['init_records'] == 1
    assert captured['projection']['actual_service_admission_verified'] is False
    assert report['data_origin'] == 'DECLARED' and report['is_product_evidence_or_report'] is False
    assert report['summary']['physical_process_binding_verified'] is False
    assert report['prepared_sha256'] == sha256_hex(canonical_json(prepared))
