"""Bound collection with real parsers and Kubernetes checks; EXAMPLE transport."""
import base64
from copy import deepcopy
import json

import pytest

from guard.adapters.engine_provider import get_provider
from guard.adapters.sglang_profiler_collection import contract, parse_packet
from guard.collectors.owned_profiler import collect
from guard.models import canonical_json, sha256_hex
from guard.runtime.kubernetes_http import KubernetesHTTP, KubernetesBindingError, REQUEST_BINDING_PROFILE
from tests.test_sglang_graph_capture import inputs
from tests.test_sglang_profiler_recording import fixture, wire


def packet(version='0.5.23', action='read'):
    _, prepared, events = fixture(version)
    raw = wire(events)
    context = events[0][1]['context']
    document = {'schema': 'guard-sglang-profiler-recording-capture/1', 'session': prepared['session'],
        'settings_sha256': prepared['assets']['profiler-settings.json']['sha256'], 'action': action,
        'sealed_marker_verified': True, 'directory_identity': [1, 2, context['uid'], 0o40700, 4096, 1, 1],
        'reader_context': {**context, 'pid': 9999, 'start_ticks': 12345}, 'started_ns': 10000, 'finished_ns': 20000,
        'files': [{'name': 'pid-' + str(context['pid']) + '-' + str(context['start_ticks']) + '.jsonl',
            'sha256': sha256_hex(raw), 'bytes': len(raw), 'identity': [1, 3, context['uid'], 0o100600, len(raw), 2, 2],
            'wire_b64': base64.b64encode(raw).decode(), 'context_before': deepcopy(context), 'context_after': deepcopy(context),
            'same_executable_before': True, 'same_executable_after': True}], 'producer_authenticated': False}
    return prepared, document


@pytest.mark.parametrize('version,action', [(v, a) for v in ('0.5.22', '0.5.23') for a in ('read', 'seal')])
def test_source_assets_and_own_process_agreement_do_not_admit_native_producer(tmp_path, version, action):
    env, target, path, fallback, calls = inputs(tmp_path, version, bootstrap_mode=True)
    prepared, document = packet(version, action)
    strategy = get_provider('sglang').evidence_contract('profiler_candidate_collection', env, prepared, action)
    calls['records'] = 0

    def runner(argv, **kwargs):
        assert 'input_bytes' not in kwargs, 'observer collection must issue no HTTP control'
        if 'exec' in argv and argv[-1] == strategy['reader_source']:
            calls['records'] += 1
            assert argv[-5:-1] == ['python3', '-I', '-S', '-c']
            return {'returncode': 0, 'stdout_bytes': canonical_json(document), 'stderr_bytes': b'EXAMPLE-private-error',
                    'capture': {'complete': True}}
        return fallback(argv, **kwargs)

    transport = KubernetesHTTP(target, env, duration=60, profile=REQUEST_BINDING_PROFILE, runner=runner)
    result = collect(transport, strategy, target=target, target_sha256=sha256_hex(canonical_json(target)))
    assert calls['source'] == calls['assets'] == 2 and calls['records'] == 1
    assert result['data_origin'] == 'EXAMPLE' and result['container_identity_stable'] is True
    assert all(row['source_bytes_match'] for row in result['installed_source_comparisons'])
    projection = result['projection']
    assert projection['all_current_process_contexts_verified'] is True
    assert projection['gaps'] and projection['actual_profiler_stop_requested'] is False
    assert result['runtime_qualified'] is result['gpu_execution'] is False
    retained = canonical_json(result)
    assert b'wire_b64' not in retained and b'EXAMPLE-private-error' not in retained
    call, = projection['recordings'][0]['summary']['calls']
    assert call['state_after']['profile_in_progress'] is False
    assert projection['recordings'][0]['summary']['actual_collection_ended_verified'] is False


@pytest.mark.parametrize('fault', ['source-before', 'source-after', 'asset-before', 'asset-after', 'owner-after'])
def test_source_asset_or_owner_changes_discard_the_collected_projection(tmp_path, fault):
    env, target, path, fallback, calls = inputs(tmp_path, '0.5.23', None if fault == 'owner-after' else fault, bootstrap_mode=True)
    prepared, document = packet()
    strategy = contract(env, prepared)
    calls['armed'] = True
    calls['records'] = 0

    def runner(argv, **kwargs):
        if 'exec' in argv and argv[-1] == strategy['reader_source']:
            calls['records'] += 1
            return {'returncode': 0, 'stdout_bytes': canonical_json(document), 'stderr_bytes': b'', 'capture': {'complete': True}}
        result = fallback(argv, **kwargs)
        if fault == 'owner-after' and calls['records'] and 'get' in argv and 'engine-pod' in argv:
            row = json.loads(result['stdout_bytes'])
            row['metadata']['uid'] = 'EXAMPLE-replacement'
            result['stdout_bytes'] = canonical_json(row)
        return result

    transport = KubernetesHTTP(target, env, duration=60, profile=REQUEST_BINDING_PROFILE, runner=runner)
    with pytest.raises((ValueError, KubernetesBindingError)):
        collect(transport, strategy, target=target, target_sha256=sha256_hex(canonical_json(target)))
    assert calls['records'] == (0 if fault.endswith('before') else 1)


@pytest.mark.parametrize('damage', ['wrong-session', 'settings', 'unknown-field', 'duplicate', 'foreign-file-name',
    'source-content', 'world-readable', 'owner', 'wire-sha', 'bad-base64', 'clock', 'unsealed', 'unbounded'])
def test_packet_cannot_smuggle_unbound_or_private_bytes_even_with_a_valid_wire(damage):
    prepared, document = packet()
    file = document['files'][0]
    if damage == 'wrong-session':
        document['session'] = '0' * 32
    elif damage == 'settings':
        document['settings_sha256'] = '0' * 64
    elif damage == 'unknown-field':
        file['private'] = 'EXAMPLE-private-string'
    elif damage == 'duplicate':
        document['files'].append(deepcopy(file))
    elif damage == 'foreign-file-name':
        file['name'] = 'pid-4444-11.jsonl'
    elif damage == 'source-content':
        _, _, events = fixture('0.5.23')
        events[2][1]['state']['prompt'] = 'EXAMPLE-private-prompt'
        raw = wire(events)
        file.update(wire_b64=base64.b64encode(raw).decode(), sha256=sha256_hex(raw), bytes=len(raw))
        file['identity'][4] = len(raw)
    elif damage == 'world-readable':
        file['identity'][3] = 0o100644
    elif damage == 'owner':
        file['identity'][2] = 0
    elif damage == 'wire-sha':
        file['sha256'] = '0' * 64
    elif damage == 'bad-base64':
        file['wire_b64'] = 'EXAMPLE@not-base64'
    elif damage == 'clock':
        document['started_ns'] = document['finished_ns'] = 1
    elif damage == 'unsealed':
        document['sealed_marker_verified'] = False
    else:
        file['bytes'] = 2 * 1024**2 + 1
    with pytest.raises(ValueError, match='SGLANG_PROFILER_'):
        parse_packet(document, prepared, action='read')


@pytest.mark.parametrize('damage', ['exited', 'pid-reused', 'executable', 'time-namespace'])
def test_unverified_physical_process_remains_a_gap_not_a_verified_native_fact(damage):
    prepared, document = packet()
    row = document['files'][0]
    if damage == 'exited':
        row['context_before'] = row['context_after'] = None
        row['same_executable_before'] = row['same_executable_after'] = False
    elif damage == 'pid-reused':
        row['context_after']['start_ticks'] += 1
    elif damage == 'executable':
        row['same_executable_after'] = False
    else:
        document['reader_context']['time_namespace'] += 1
    result = parse_packet(document, prepared, action='read')
    assert result['all_current_process_contexts_verified'] is False
    assert 'current_process_context_unverified' in result['gaps']
    assert result['runtime_qualified'] is result['whole_scope_complete'] is False


def test_changed_reader_or_target_fails_before_any_container_io(tmp_path):
    env, target, path, runner, calls = inputs(tmp_path, '0.5.23', bootstrap_mode=True)
    prepared, document = packet()
    strategy = contract(env, prepared)
    strategy['reader_source'] += '\n# EXAMPLE changed bytes'
    with pytest.raises(ValueError, match='STRATEGY_UNVERIFIED'):
        collect(None, strategy, target=target, target_sha256=sha256_hex(canonical_json(target)))
    strategy = contract(env, prepared)
    with pytest.raises(ValueError, match='STRATEGY_UNVERIFIED'):
        collect(None, strategy, target=target, target_sha256='0' * 64)


def test_source_root_scope_and_future_release_cannot_be_substituted(tmp_path):
    env, target, path, runner, calls = inputs(tmp_path, '0.5.23', bootstrap_mode=True)
    prepared, document = packet()
    prepared['version'] = 'future'
    with pytest.raises(ValueError, match='SESSION_UNVERIFIED'):
        contract(env, prepared)


def test_candidate_collection_origin_is_capped_at_declared_for_real_transport_metadata(tmp_path):
    env, target, path, fallback, calls = inputs(tmp_path, '0.5.23', bootstrap_mode=True)
    prepared, document = packet()
    strategy = contract(env, prepared)

    def runner(argv, **kwargs):
        if 'exec' in argv and argv[-1] == strategy['reader_source']:
            return {'returncode': 0, 'stdout_bytes': canonical_json(document), 'stderr_bytes': b'', 'capture': {'complete': True}}
        return fallback(argv, **kwargs)

    transport = KubernetesHTTP(target, env, duration=60, profile=REQUEST_BINDING_PROFILE, runner=runner)
    # Exercise the ceiling for the real-process metadata label. This remains an
    # EXAMPLE test and does not claim a real non-injected engine execution.
    transport.process_observation_origin = 'MEASURED'
    result = collect(transport, strategy, target=target, target_sha256=sha256_hex(canonical_json(target)))
    assert result['data_origin'] == 'DECLARED' and result['runtime_qualified'] is False


def test_cli_collects_only_the_owned_candidate_and_preserves_unqualified_status(tmp_path, monkeypatch):
    from guard.runtime import kubernetes_http
    from tools.sglang_campaign import main
    env, target, path, fallback, calls = inputs(tmp_path, '0.5.23', bootstrap_mode=True)
    prepared, document = packet(action='seal')
    strategy = contract(env, prepared, 'seal')
    env_path, prepared_path, out = (tmp_path / name for name in ('env.json', 'prepared.json', 'out.json'))
    env_path.write_bytes(canonical_json(env.to_dict()))
    prepared_path.write_bytes(canonical_json(prepared))

    def runner(argv, **kwargs):
        if 'exec' in argv and argv[-1] == strategy['reader_source']:
            return {'returncode': 0, 'stdout_bytes': canonical_json(document), 'stderr_bytes': b'', 'capture': {'complete': True}}
        return fallback(argv, **kwargs)

    monkeypatch.setattr(kubernetes_http, 'KubernetesHTTP', lambda target, env, **kw: KubernetesHTTP(target, env, runner=runner, **kw))
    args = ['collect-profiler', '--environment', str(env_path), '--target', str(path),
            '--prepared', str(prepared_path), '--seal', '--out', str(out)]
    main(args)
    result = json.loads(out.read_bytes())
    assert result['data_origin'] == 'EXAMPLE' and result['projection']['action'] == 'seal'
    assert result['projection']['actual_profiler_stop_requested'] is False
    assert result['runtime_qualified'] is result['gpu_execution'] is False
    with pytest.raises(SystemExit, match='OUTPUT_EXISTS'):
        main(args)
