"""EXAMPLE owned Kubernetes collection with actual closed packet/wire parsers."""
import base64
from copy import deepcopy
import json

import pytest

from guard.adapters.engine_provider import get_provider
from guard.adapters.sglang_combined_preparation import candidate_session, asset_inventory_profile
from guard.adapters.sglang_request_identity_collection import contract, parse_packet, SCHEMA
from guard.adapters.sglang_request_identity_sensor import session_paths
from guard.collectors.owned_profiler import collect
from guard.models import canonical_json, sha256_hex
from guard.runtime.kubernetes_http import KubernetesHTTP, KubernetesBindingError, REQUEST_BINDING_PROFILE
from tests.test_sglang_graph_capture import inputs
from tests.test_sglang_request_identity_recording import events, wire


def packet(receipt, slot, action):
    identity = receipt['request_identity'][slot]
    values = events(identity)
    context, raw = values[0][1]['context'], wire(values)
    return {'schema': SCHEMA, 'session': identity['session'],
        'settings_sha256': identity['assets'][session_paths(slot)[0].rsplit('/', 1)[-1]]['sha256'],
        'action': action, 'sealed_marker_verified': True,
        'directory_identity': [1, 2, context['uid'], 0o40700, 4096, 1, 1],
        'reader_context': {**context, 'pid': 9999, 'start_ticks': 100}, 'started_ns': 10000, 'finished_ns': 20000,
        'files': [{'name': 'pid-' + str(context['pid']) + '-' + str(context['start_ticks']) + '.jsonl',
            'sha256': sha256_hex(raw), 'bytes': len(raw), 'identity': [1, 3, context['uid'], 0o100600, len(raw), 2, 2],
            'wire_b64': base64.b64encode(raw).decode(), 'context_before': deepcopy(context), 'context_after': deepcopy(context),
            'same_executable_before': True, 'same_executable_after': True}], 'producer_authenticated': False}


def setup(tmp_path, version, slot, action='read', damage=None, prepared=None):
    env, target, _, fallback, calls = inputs(tmp_path, version, bootstrap_mode=True)
    if prepared is None:
        _, _, receipt = candidate_session(version)
    else:
        receipt = prepared
    target['engine']['command'][:] = receipt['launch_command']
    strategy = get_provider('sglang').evidence_contract('request_identity_candidate_collection', env, receipt, slot, action)
    document = packet(receipt, slot, action)
    calls['records'] = 0

    def runner(argv, **kwargs):
        assert 'input_bytes' not in kwargs, 'readonly collection issued engine control'
        script = argv[-1]
        if 'exec' in argv and script == strategy['asset_profile']['inventory_script']:
            calls['assets'] += 1
            inventory = {'schema': 'guard-sglang-combined-asset-inventory/1',
                'assets': {name: {**metadata, 'mount_readonly': True} for name, metadata in
                    {**receipt['assets'], **receipt['private_files']}.items()},
                'mountinfo_sha256': 'a' * 64, 'producer_authenticated': False}
            if damage == 'key-before' or damage == 'key-after' and calls['assets'] == 2:
                inventory['assets']['request-identity-lif10-key.json']['sha256'] = '0' * 64
            return {'returncode': 0, 'stdout_bytes': canonical_json(inventory), 'stderr_bytes': b'EXAMPLE-private', 'capture': {'complete': True}}
        if 'exec' in argv and script == strategy['reader_source']:
            calls['records'] += 1
            assert argv[-5:-1] == ['python3', '-I', '-S', '-c']
            return {'returncode': 0, 'stdout_bytes': canonical_json(document), 'stderr_bytes': b'EXAMPLE-private', 'capture': {'complete': True}}
        if 'exec' in argv and script == strategy['source_profile']['inventory_script']:
            from tests.test_sglang_installed_sources import inventory
            calls['source'] += 1
            data = inventory(strategy['source_profile'])
            if damage == 'source-before' or damage == 'source-after' and calls['source'] == 2:
                next(row for row in data['sources'] if row['path'] == 'sglang/srt/managers/tokenizer_manager.py')['sha256'] = '0' * 64
            return {'returncode': 0, 'stdout_bytes': canonical_json(data), 'stderr_bytes': b'EXAMPLE-private', 'capture': {'complete': True}}
        result = fallback(argv, **kwargs)
        if damage in {'source-before', 'source-after'} and 'exec' in argv and script == strategy['source_profile']['inventory_script']:
            if damage == 'source-before' or calls['source'] == 2:
                data = json.loads(result['stdout_bytes'])
                next(row for row in data['sources'] if row['path'] == 'sglang/srt/managers/tokenizer_manager.py')['sha256'] = '0' * 64
                result['stdout_bytes'] = canonical_json(data)
        if damage == 'owner-after' and calls['records'] and 'get' in argv and 'engine-pod' in argv:
            data = json.loads(result['stdout_bytes'])
            data['metadata']['uid'] = 'EXAMPLE-replaced-owner'
            result['stdout_bytes'] = canonical_json(data)
        return result
    return env, target, receipt, strategy, document, runner, calls


@pytest.mark.parametrize('version,slot,action', [(v, s, a) for v in ('0.5.22', '0.5.23')
    for s in ('lif10', 'lif12', 'req12') for a in ('read', 'seal')])
def test_current_source_keys_assets_and_process_bind_each_selected_session(tmp_path, version, slot, action):
    env, target, receipt, strategy, document, runner, calls = setup(tmp_path, version, slot, action)
    transport = KubernetesHTTP(target, env, duration=60, profile=REQUEST_BINDING_PROFILE, runner=runner)
    result = collect(transport, strategy, target=target, target_sha256=sha256_hex(canonical_json(target)), kind='request-identity')
    assert result['schema'] == 'guard-bound-candidate-request-identity-collection/1'
    assert calls['assets'] == calls['source'] == 2 and calls['records'] == 1
    assert result['data_origin'] == 'EXAMPLE' and result['runtime_qualified'] is result['gpu_execution'] is False
    projection = result['projection']
    assert projection['slot'] == slot and projection['session'] == receipt['request_identity'][slot]['session']
    assert projection['all_current_process_contexts_verified'] and projection['whole_scope_complete'] is False
    assert projection['recordings'][0]['summary']['observed_assignment_count'] == 1
    assert projection['recordings'][0]['summary']['automatic_retry_verified'] is False
    assert 'native_producer_unregistered' in projection['gaps']
    assert b'wire_b64' not in canonical_json(result) and b'EXAMPLE-private' not in canonical_json(result)
    assert all(row['private_file_count'] == 3 for row in result['bootstrap_asset_comparisons'])
    compile(strategy['reader_source'], 'EXAMPLE-reader.py', 'exec')
    compile(strategy['asset_profile']['inventory_script'], 'EXAMPLE-assets.py', 'exec')


@pytest.mark.parametrize('damage', ['key-before', 'key-after', 'source-before', 'source-after', 'owner-after'])
def test_changed_key_source_or_owner_discards_projection(tmp_path, damage):
    env, target, _, strategy, _, runner, calls = setup(tmp_path, '0.5.23', 'req12', damage=damage)
    transport = KubernetesHTTP(target, env, duration=60, profile=REQUEST_BINDING_PROFILE, runner=runner)
    diagnostics = []
    with pytest.raises((ValueError, KubernetesBindingError)):
        collect(transport, strategy, target=target, target_sha256=sha256_hex(canonical_json(target)),
                kind='request-identity', diagnostics=diagnostics)
    assert calls['records'] == (0 if damage.endswith('before') else 1)
    assert diagnostics == ['OWNED_OBSERVER_SOURCE_BEFORE_UNVERIFIED' if damage.endswith('before')
                           else 'OWNED_OBSERVER_SOURCE_AFTER_UNVERIFIED']


@pytest.mark.parametrize(('failure', 'expected'), [
    ('PROFILER_RECORD_NOT_CLOSED', ['OWNED_OBSERVER_READER_UNAVAILABLE', 'PROFILER_RECORD_NOT_CLOSED']),
    ('EXAMPLE-private', ['OWNED_OBSERVER_READER_UNAVAILABLE']),
    (None, ['OWNED_OBSERVER_RECORD_INVALID']),
])
def test_failed_capture_reports_only_closed_diagnostics(tmp_path, failure, expected):
    env, target, _, strategy, document, runner, calls = setup(tmp_path, '0.5.23', 'lif10', 'read')
    if failure is None:
        document['sealed_marker_verified'] = False
    else:
        document.clear()
        document.update(schema=SCHEMA, error='PROFILER_RECORD_CAPTURE_UNVERIFIED', reason=failure)
    transport = KubernetesHTTP(target, env, duration=60, profile=REQUEST_BINDING_PROFILE, runner=runner)
    diagnostics = []
    with pytest.raises(ValueError):
        collect(transport, strategy, target=target, target_sha256=sha256_hex(canonical_json(target)),
                kind='request-identity', diagnostics=diagnostics)
    assert calls['records'] == 1 and diagnostics == expected


def test_reader_distinguishes_absent_recordings_from_an_ordinary_failure(tmp_path, capsys):
    _, _, receipt, strategy, _, _, _ = setup(tmp_path, '0.5.23', 'lif10', 'read')
    session = receipt['request_identity']['lif10']['session']
    directory = tmp_path / 'data' / session
    directory.mkdir(mode=0o700, parents=True)
    marker = directory / 'SEALED'
    marker.touch(mode=0o600)
    settings_name = session_paths('lif10')[0].rsplit('/', 1)[-1]
    settings = tmp_path / settings_name
    settings.write_bytes(canonical_json({'schema': 'guard-native-lifecycle-settings/1', 'session': session,
        'output_dir': '/guard-lifecycle/data/' + session, 'control_path': '/guard-lifecycle/data/' + session + '/SEALED'}))
    source = strategy['reader_source'].replace("ROOT = Path('/guard-lifecycle')", 'ROOT = Path(' + repr(str(tmp_path)) + ')')
    launch = compile(source, 'EXAMPLE-reader.py', 'exec')
    exec(launch, {'__name__': '__main__'})
    assert json.loads(capsys.readouterr().out) == {'schema': SCHEMA, 'error': 'PROFILER_RECORD_CAPTURE_UNVERIFIED',
                                                  'reason': 'PROFILER_RECORD_INVENTORY_UNVERIFIED'}
    settings.write_text('EXAMPLE-private', encoding='utf-8')
    exec(launch, {'__name__': '__main__'})
    assert json.loads(capsys.readouterr().out) == {'schema': SCHEMA, 'error': 'PROFILER_RECORD_CAPTURE_UNVERIFIED'}


@pytest.mark.parametrize('damage', ['other-slot', 'wrong-key-binding', 'foreign-file', 'world-readable', 'unsealed', 'wire-hash'])
def test_foreign_or_private_capture_cannot_pass_closed_framing(damage):
    _, _, receipt = candidate_session('0.5.23')
    doc = packet(receipt, 'lif10', 'read')
    if damage == 'other-slot': doc['session'] = receipt['request_identity']['req12']['session']
    if damage == 'foreign-file': doc['files'][0]['name'] = 'request-identity-lif10-key.json'
    if damage == 'world-readable': doc['files'][0]['identity'][3] = 0o100644
    if damage == 'unsealed': doc['sealed_marker_verified'] = False
    if damage == 'wire-hash': doc['files'][0]['sha256'] = '0' * 64
    if damage == 'wrong-key-binding':
        values = events(receipt['request_identity']['lif10'])
        values[0][1]['request_key_sha256'] = receipt['private_files']['request-identity-req12-key.json']['sha256']
        raw = wire(values)
        doc['files'][0].update(wire_b64=base64.b64encode(raw).decode(), bytes=len(raw), sha256=sha256_hex(raw))
        doc['files'][0]['identity'][4] = len(raw)
    with pytest.raises(ValueError): parse_packet(doc, receipt, slot='lif10', action='read')


def test_combined_scope_is_not_accepted_by_standalone_graph_launch_or_unknown_slot(tmp_path):
    from guard.adapters.sglang_graph_capture import verify_launch
    env, target, receipt, strategy, _, _, _ = setup(tmp_path, '0.5.23', 'req12')
    container = {'command': receipt['launch_command'], 'args': target['comparison_config']['launch']['argv']}
    with pytest.raises(ValueError): verify_launch(target, container, version=env.engine.version)
    with pytest.raises(ValueError, match='SCOPE_INVALID'): contract(env, receipt, '../unknown')
    invalid = deepcopy(receipt)
    invalid['private_files']['unexpected-key.json'] = {'bytes': 1, 'sha256': '0' * 64}
    with pytest.raises(ValueError): asset_inventory_profile(invalid)


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_collection_cli_writes_bound_metadata_without_private_bytes(tmp_path, monkeypatch, capsys, version):
    from tools.sglang_campaign import main
    from guard.runtime import kubernetes_http
    env, target, prepared, _, document, runner, _ = setup(tmp_path, version, 'lif12', 'seal')
    env_path, target_path, prepared_path, output = (tmp_path / name for name in
        ('env.json', 'target-combined.json', 'prepared.json', 'collected.json'))
    env_path.write_bytes(canonical_json(env.model_dump(mode='json')))
    target_path.write_bytes(canonical_json(target))
    prepared_path.write_bytes(canonical_json(prepared))
    (tmp_path / 'original-capture.json').write_bytes(canonical_json(document))
    (tmp_path / 'original-recording.jsonl').write_bytes(base64.b64decode(document['files'][0]['wire_b64'], validate=True))
    original = kubernetes_http.KubernetesHTTP
    monkeypatch.setattr(kubernetes_http, 'KubernetesHTTP', lambda *a, **kw: original(*a, **kw, runner=runner))
    main(['collect-request-identity', '--environment', str(env_path), '--target', str(target_path),
          '--prepared', str(prepared_path), '--slot', 'lif12', '--seal', '--out', str(output)])
    result = json.loads(output.read_bytes())
    assert result['projection']['slot'] == 'lif12' and result['projection']['action'] == 'seal'
    assert result['data_origin'] == 'EXAMPLE' and result['runtime_qualified'] is False
    assert result['projection']['whole_scope_complete'] is False
    assert result['projection']['recordings'][0]['sha256'] == sha256_hex((tmp_path / 'original-recording.jsonl').read_bytes())
    assert json.loads(capsys.readouterr().out)['engine_request_cancel_requested'] is False
    assert b'wire_b64' not in output.read_bytes() and b'EXAMPLE-private' not in output.read_bytes()
