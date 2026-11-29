"""Callback cohort projection and prepared sensor contracts. EXAMPLE only, no engine."""
from pathlib import Path
import json
import subprocess
import sys
from types import SimpleNamespace

import pytest

from guard.adapters import vllm_comm_buffer_callback as comm, vllm_engine_callback_sensor as sensor
from guard.collectors import engine_callbacks
from guard.executors import engine_callback_projection as projection, engine_sensor
from guard.models import DataOrigin, Environment, ExecStatus, canonical_json, sha256_hex
from tests.builders import baseline_pack
from tests.test_cache_callback import source_module

SECRET = b'k' * 32
FIXTURE_SESSION_SHA256 = sha256_hex(b'a' * 32)
TAGS = {'a': 'byul-cb-' + 'a' * 32, 'b': 'byul-cb-' + 'b' * 32, 'c': 'byul-cb-' + 'c' * 32, 'd': 'byul-cb-' + 'd' * 32}


def computed(tag, tokens, *, hashes=('h',), salt='s', qualified=True):
    return {'point': projection.COMPUTED, 'phase': 'RETURN', 'entry_qualified_before': True, 'entry_qualified_after': qualified,
        'session_sha256': FIXTURE_SESSION_SHA256,
        'fields': {'request_sha256': projection.tag_digest(SECRET, tag), 'num_computed_tokens': tokens,
            'request_block_hashes_sha256': list(hashes),
            'request_cache_salt_sha256': projection.tag_digest(SECRET, salt) if salt is not None else None}}


GROUP_CASES = [{'case_id': 'a', 'role': 'prime', 'group': 'A', 'prefix': 'p', 'prompt': 'x'},
    {'case_id': 'b', 'role': 'control', 'group': 'A', 'prefix': 'p', 'prompt': 'x'},
    {'case_id': 'c', 'role': 'probe', 'group': 'B', 'prefix': 'p', 'prompt': 'x'}]
GROUP_POLICY = {'isolated_cache_groups': ['A', 'B']}


def group(events, cases=GROUP_CASES, tags=None):
    return projection.project_cache_group(cases, projection.computed_rows(events, SECRET, tags or TAGS), GROUP_POLICY)


def test_cross_group_hit_after_working_control_is_a_violation_even_with_other_gaps():
    result = group([computed(TAGS['a'], 0, salt='1'), computed(TAGS['b'], 16, salt='1'), computed(TAGS['c'], 16, salt='2')])
    assert result['violation'] is True and result['pairs'][0]['salts_distinct'] and result['full_scope'] is False


def test_no_cross_hit_without_both_directions_stays_uncollected():
    result = group([computed(TAGS['a'], 0), computed(TAGS['b'], 16), computed(TAGS['c'], 0)])
    assert result['violation'] is None and 'ordered_group_pairs_incomplete' in result['missing']


def test_unavailable_fingerprint_does_not_distinguish_groups():
    result = group([computed(TAGS['a'], 0), computed(TAGS['b'], 16), computed(TAGS['c'], 0, salt=None)])
    assert result['pairs'][0]['salts_distinct'] is False
    assert result['violation'] is None and result['full_scope'] is False


def test_both_directions_clean_is_false_but_identity_keeps_scope_incomplete():
    mirrored = [{**case, 'case_id': case['case_id'] + '2', 'prefix': 'q',
        'group': {'A': 'B', 'B': 'A'}[case['group']]} for case in GROUP_CASES]
    tags = {**TAGS, 'a2': 'byul-cb-' + '1' * 32, 'b2': 'byul-cb-' + '2' * 32, 'c2': 'byul-cb-' + '3' * 32}
    events = [computed(tags['b'], 16), computed(tags['c'], 0), computed(tags['b2'], 16), computed(tags['c2'], 0)]
    result = group(events, GROUP_CASES + mirrored, tags)
    assert result['violation'] is False and result['full_scope'] is False


def test_control_without_a_hit_cannot_clear_or_condemn_a_pair():
    assert group([computed(TAGS['b'], 0), computed(TAGS['c'], 16)])['violation'] is None


def test_terminally_unqualified_row_is_not_evidence():
    assert group([computed(TAGS['b'], 16), computed(TAGS['c'], 16, qualified=False)])['violation'] is None


CONTEXT_CASES = [{'case_id': 'a', 'role': 'prime', 'context': 'salt', 'prefix': 'p', 'prompt': 'x'},
    {'case_id': 'b', 'role': 'control', 'context': 'salt', 'prefix': 'p', 'prompt': 'x'},
    {'case_id': 'c', 'role': 'probe', 'context': 'salt', 'prefix': 'p', 'prompt': 'x'},
    {'case_id': 'd', 'role': 'post', 'prefix': 'p', 'prompt': 'x'}]


def context(events):
    return projection.project_cache_context(CONTEXT_CASES, projection.computed_rows(events, SECRET, TAGS),
        {'required_cache_contexts': ['salt']})


def test_changed_context_reusing_the_same_key_is_a_violation():
    assert context([computed(TAGS['a'], 0), computed(TAGS['b'], 16), computed(TAGS['c'], 16), computed(TAGS['d'], 16)])['violation'] is True


def test_changed_key_without_hit_passes_every_required_context():
    result = context([computed(TAGS['a'], 0), computed(TAGS['b'], 16), computed(TAGS['c'], 0, hashes=('other',)), computed(TAGS['d'], 16)])
    assert result['violation'] is False and result['full_scope'] is True


def test_hit_on_a_different_key_is_not_assumed_to_be_a_defect():
    result = context([computed(TAGS['a'], 0), computed(TAGS['b'], 16), computed(TAGS['c'], 16, hashes=('other',)), computed(TAGS['d'], 16)])
    assert result['violation'] is False


def test_unmeasured_required_context_stays_uncollected():
    assert context([computed(TAGS['a'], 0), computed(TAGS['b'], 16)])['violation'] is None


@pytest.mark.parametrize('post_qualified', [True, False])
def test_cache_context_keeps_qualified_ordinary_hits_independently_of_probe_coverage(post_qualified):
    cases = [case for case in CONTEXT_CASES if case['role'] != 'probe']
    rows = projection.computed_rows([
        computed(TAGS['a'], 0), computed(TAGS['b'], 16), computed(TAGS['d'], 16, qualified=post_qualified),
    ], SECRET, TAGS)

    result = projection.project_cache_context(cases, rows, {'required_cache_contexts': ['salt']})

    expected = [
        {'case_id': 'a', 'role': 'prime', 'cache_hit': False},
        {'case_id': 'b', 'role': 'control', 'cache_hit': True},
    ]
    if post_qualified:
        expected.append({'case_id': 'd', 'role': 'post', 'cache_hit': True})
    assert result['normal_cache_observations'] == expected
    assert result['contexts'] == [] and result['violation'] is None and result['full_scope'] is False
    assert result['missing'] == ['required_cache_context_cases_incomplete']


def timing(present_hit, *, fast=True, power=True, control=None):
    cases, tags, events, elapsed = [], {}, [], {}
    for role, value, hit in (('control-present', control or (1 if power else 5), 1), ('control-absent', 5, 0),
            ('present', 1 if fast else 5, present_hit), ('absent', 5, 0)):
        for index in range(4):
            case_id = f'{role}-{index}'; tag = 'byul-cb-' + f'{len(tags):032x}'
            cases.append({'case_id': case_id, 'role': role, 'prompt': 'x'}); tags[case_id] = tag
            elapsed[case_id] = value + index / 100
            if role in ('control-present', 'present'):
                events.append(computed(tag, 16 if hit else 0))
    return projection.project_cache_timing(cases, projection.computed_rows(events, SECRET, tags), elapsed,
        {'cache_timing_max_auc_percent': 80, 'cache_timing_min_samples': 4})


def test_timing_gap_needs_a_native_cross_group_hit():
    assert timing(True)['violation'] is True
    result = timing(False)
    assert result['violation'] is None and 'timing_gap_without_native_hit' in result['missing']


def test_clean_timing_needs_a_control_with_detection_power():
    assert timing(False, fast=False)['violation'] is False and timing(False, fast=False)['full_scope'] is True
    assert timing(False, fast=False, power=False)['violation'] is None


def test_control_slower_with_the_cache_is_reported_as_reversed_not_as_no_power():
    result = timing(False, fast=False, control=9)
    assert result['control_auc_percent'] == 0 and result['violation'] is None
    assert 'timing_control_direction_reversed' in result['missing'] and 'timing_control_has_no_power' not in result['missing']


def test_too_few_samples_stays_uncollected():
    result = projection.project_cache_timing([], {}, {}, {'cache_timing_max_auc_percent': 80, 'cache_timing_min_samples': 4})
    assert result['violation'] is None


def batch(scheduled, returned):
    digest = lambda key: projection.tag_digest(SECRET, TAGS[key])
    common = {'phase': 'CALL', 'entry_qualified_before': True, 'process_sha256': 'p'}
    return [{**common, 'point': 'WorkerProc._execute_worker_rpc',
            'fields': {'rpc_method': 'execute_model', 'native_request_sha256': [digest(k) for k in scheduled]}},
        {**common, 'point': 'WorkerProc.handle_output', 'fields': {'output_request_sha256': [digest(k) for k in returned]}}]


def test_output_for_a_request_outside_the_batch_is_a_violation():
    assert projection.project_distributed(batch(['a'], ['a', 'b']), SECRET, {'a': TAGS['a']})['violation'] is True


def test_clean_batches_stay_partial_scope_because_buffers_are_unobserved():
    result = projection.project_distributed(batch(['a'], ['a']), SECRET, {'a': TAGS['a']})
    assert result['violation'] is False and result['full_scope'] is False


def test_output_from_the_previous_batch_is_allowed_in_pipelined_execution():
    events = [*batch(['a'], []), *batch(['b'], ['a'])]
    assert projection.project_distributed(events, SECRET, {'a': TAGS['a'], 'b': TAGS['b']})['violation'] is False


@pytest.mark.parametrize('through_gateway', [False, True])
def test_real_sources_and_shared_key_bind_engine_ids_back_to_the_parent_tag(tmp_path, through_gateway):
    from guard.adapters import vllm_cache_callback as callback
    manager_module = source_module('vllm.v1.core.kv_cache_manager', tmp_path)
    pool_module = source_module('vllm.v1.core.block_pool', tmp_path)
    rows = []
    callbacks = sensor.EngineCallbacks('a' * 32, SECRET, rows.append, context_provider=lambda: {'fixture': True})
    assert callbacks.instrument(manager_module)
    manager = manager_module.KVCacheManager()
    manager.prefix_cache_lookup_enabled = lambda request: True
    manager.enable_kv_cache_events = False
    manager.create_kv_cache_blocks = lambda blocks: SimpleNamespace(blocks=tuple(blocks))
    manager.block_pool = pool_module.BlockPool()
    manager.coordinator = SimpleNamespace(find_longest_cache_hit=lambda keys, maximum: ([[]], 4, 0))
    request = SimpleNamespace(request_id=f"chatcmpl-{TAGS['a']}-1234", cache_salt='private-salt-value', block_hashes=[b'x'], lora_request=None, num_tokens=5)
    manager.get_computed_blocks(request)
    found = (projection.gateway_rows(rows, SECRET, [{'case_id': 'a'}], {'a': 'a' * 32}, session_sha256=FIXTURE_SESSION_SHA256)
             if through_gateway else projection.computed_rows(rows, SECRET, {'a': TAGS['a']}))
    assert found['a'][0]['tokens'] == 4 and 'private-salt-value' not in json.dumps(rows) and TAGS['a'] not in json.dumps(rows)


def test_installed_sensor_leaves_block_lookups_unwrapped_so_a_long_hit_costs_one_call(tmp_path):
    """REQ-17 시간 대조가 계측 비용이 아니라 캐시 적중을 재게 한다."""
    assert sensor.Finder(None).find_spec('vllm.v1.core.block_pool') is None
    manager_module = source_module('vllm.v1.core.kv_cache_manager', tmp_path)
    pool_module = source_module('vllm.v1.core.block_pool', tmp_path)
    rows = []
    callbacks = sensor.EngineCallbacks('a' * 32, SECRET, rows.append, context_provider=lambda: {'fixture': True})
    assert callbacks.instrument(manager_module)
    blocks = [type('KVCacheBlock', (), {'block_id': i})() for i in range(64)]
    def find(keys, maximum):
        return ([blocks], 64 * 16, 0) if keys == ['hit'] else ([[]], 0, 0)
    manager = manager_module.KVCacheManager()
    manager.prefix_cache_lookup_enabled = lambda request: True
    manager.enable_kv_cache_events = False
    manager.create_kv_cache_blocks = lambda found: SimpleNamespace(blocks=tuple(found))
    manager.block_pool = pool_module.BlockPool()
    manager.coordinator = SimpleNamespace(find_longest_cache_hit=find)
    for tag, keys in (('a', ['hit']), ('b', ['miss'])):
        manager.get_computed_blocks(SimpleNamespace(request_id=TAGS[tag], cache_salt=None, block_hashes=keys,
            lora_request=None, num_tokens=64 * 16 + 1))
    counts = {tag: sum(r['fields'].get('request_sha256') == projection.tag_digest(SECRET, TAGS[tag])
        for r in rows if r.get('phase') in ('CALL', 'RETURN')) for tag in 'ab'}
    assert counts == {'a': 2, 'b': 2} and len(rows) == 4
    found = projection.computed_rows(rows, SECRET, {'a': TAGS['a'], 'b': TAGS['b']})
    assert found['a'][0]['tokens'] == 64 * 16 and found['b'][0]['tokens'] == 0


def test_prepared_assets_detect_changed_bytes(tmp_path):
    root = tmp_path / 'assets'
    manifest = engine_callbacks.prepare_assets(root)
    assert engine_callbacks.load_prepared(root / 'manifest.json') == manifest
    assert 'secret' not in json.dumps(manifest) and len(engine_callbacks.load_secret(root)) == 32
    with pytest.raises(ValueError, match='ENGINE_CALLBACK_OUTPUT_EXISTS'):
        engine_callbacks.prepare_assets(root)
    (root / 'sitecustomize.py').write_text('import os\n')
    with pytest.raises(ValueError, match='ENGINE_CALLBACK_PREPARED_INVALID'):
        engine_callbacks.load_prepared(root)


def test_cli_prepares_assets_without_exposing_the_key(tmp_path):
    from typer.testing import CliRunner
    from guard.cli import app
    result = CliRunner().invoke(app, ['prepare-engine-callbacks', '--output', str(tmp_path / 'assets')])
    assert result.exit_code == 0 and 'secret' not in result.output
    assert json.loads(result.output)['profile'] == sensor.PROFILE


def test_prepared_package_leaves_an_unpinned_engine_running_and_records_the_gap(tmp_path):
    root = tmp_path / 'assets'; data = tmp_path / 'data'
    session = engine_callbacks.prepare_assets(root)['session']
    package = tmp_path / 'engine/vllm/v1/core'; package.mkdir(parents=True)
    for folder in (tmp_path / 'engine/vllm', tmp_path / 'engine/vllm/v1', package):
        (folder / '__init__.py').write_text('')
    (package / 'kv_cache_manager.py').write_text('class KVCacheManager:\n    def get_computed_blocks(self):\n        return 7\n')
    code = ('import sys\nsys.path[:0]=[sys.argv[1],sys.argv[2]]\n'
        'from guard_engine_callbacks import vllm_engine_callback_sensor as s\n'
        "assert s.install(sys.argv[1],sys.argv[3],context_provider=lambda:{'fixture':True})\n"
        'import vllm.v1.core.kv_cache_manager as m\nprint(m.KVCacheManager().get_computed_blocks())\n')
    done = subprocess.run([sys.executable, '-I', '-c', code, str(root), str(tmp_path / 'engine'), str(data)],
        capture_output=True, text=True, timeout=60)
    assert done.returncode == 0 and done.stdout.strip() == '7', done.stderr
    row = json.loads(next((data / session).glob('callbacks-*.jsonl')).read_text().splitlines()[0])
    assert row['phase'] == 'GAP' and row['code'] == 'ENGINE_CALLBACK_INSTALL_UNAVAILABLE'


class Transport:
    api_model = 'EXAMPLE-model'; process_observation_origin = 'EXAMPLE'
    endpoint = SimpleNamespace(scheme='http', netloc='engine:8000')

    def __init__(self, secret, tokens):
        self.secret = secret; self.tokens = tokens; self.events = []; self.count = 0

    def __call__(self, network, requests, timeout):
        request, = requests
        tag = request['headers']['X-Request-Id']
        barrier = request['id'] == 'cb-9999'
        salt = request['body'].get('cache_salt')
        self.events.append({'point': projection.COMPUTED, 'phase': 'RETURN', 'entry_qualified_before': True,
            'entry_qualified_after': True, 'fields': {'request_sha256': projection.tag_digest(self.secret, tag),
                'num_computed_tokens': 0 if barrier else self.tokens[self.count], 'request_block_hashes_sha256': ['h'],
                'request_cache_salt_sha256': projection.tag_digest(self.secret, salt) if salt is not None else None}})
        self.count += 0 if barrier else 1
        return [{'outcome': 200, 'capture_complete': True, 'elapsed_ms': 5}]

    def engine_callback_events(self, session):
        return {'events': self.events, 'truncated': False}


def run_check(tmp_path, tokens):
    env = Environment(id='ENV-CALLBACK-EXAMPLE', data_origin=DataOrigin.EXAMPLE,
        engine={'name': 'vllm', 'version': '0.31.0'}).seal()
    prepared = engine_callbacks.prepare_assets(tmp_path / 'assets')
    target = {'kubernetes': {}, 'lab': True}
    manifest = {'schema': projection.SCHEMA, 'session': prepared['session'], 'target_sha256': sha256_hex(canonical_json(target)),
        'environment_ref': env.ref().model_dump(mode='json'),
        'cases': [{**case, 'cache_salt': case['group']} for case in GROUP_CASES]}
    (tmp_path / 'target.json').write_bytes(canonical_json(target))
    (tmp_path / 'manifest.json').write_bytes(canonical_json(manifest))
    executor = engine_sensor.EngineSensorExecutor({'target': str(tmp_path / 'target.json'),
        'prepared': str(tmp_path / 'assets/manifest.json'), 'manifest': str(tmp_path / 'manifest.json')}, implementation='kubernetes')
    executor.transport = Transport(engine_callbacks.load_secret(tmp_path / 'assets'), tokens)
    values = {'sensor_environment_sha256': env.ref().sha256, 'sensor_target_sha256': sha256_hex(canonical_json(target)),
        'sensor_prepared_sha256': sha256_hex(canonical_json(prepared)), 'sensor_manifest_sha256': sha256_hex(canonical_json(manifest)),
        **GROUP_POLICY, 'public_prefix_sharing_allowed': False, 'cache_identity_policy_ref': 'EXAMPLE'}
    check = baseline_pack().checks['REQ-15'].model_copy(deep=True)
    check.executor = 'engine_sensor'; check.collection_profile = engine_sensor.PROFILES['REQ-15']
    return executor.run(check, env, values, None, tmp_path / 'work')


def test_executor_reports_an_independent_cross_group_failure(tmp_path):
    draft = run_check(tmp_path, [0, 16, 16])
    violation = draft.observations['engine_sensor_violation']
    assert violation.value is True and violation.collected is True
    assert draft.observations['engine_sensor_full_scope'].value is False and draft.data_origin == DataOrigin.EXAMPLE


def test_executor_keeps_an_incomplete_clean_run_uncollected(tmp_path):
    draft = run_check(tmp_path, [0, 16, 0])
    assert draft.observations['engine_sensor_violation'].collected is False
    assert draft.abort_reason == 'ENGINE_SENSOR_CALLBACK_SCOPE_INCOMPLETE'


def test_lab_fault_raises_once_in_the_worker_and_only_when_enabled(tmp_path):
    fault = tmp_path / 'fault'
    callbacks = sensor.EngineCallbacks('a' * 32, SECRET, lambda row: None, context_provider=lambda: {}, fault_file=str(fault))
    faulted = callbacks._fault(lambda: 'done')
    assert faulted() == 'done'
    fault.write_text('1')
    with pytest.raises(RuntimeError, match='GUARD_LAB_FAULT'):
        faulted()
    assert faulted() == 'done' and not fault.exists()


IDENTITY_CASES = [{'case_id': f'{p}{i}', 'role': 'probe', 'prompt': 'x', 'principal': p, **({'forged_salt': 'z'} if i else {})}
    for p in 'AB' for i in (0, 1)]


def identity(salts):
    rows = {case['case_id']: [{'salt': projection.tag_digest(SECRET, salt)}]
            for case, salt in zip(IDENTITY_CASES, salts)}
    return projection.project_identity(IDENTITY_CASES, rows)


def test_principal_decides_the_salt_even_when_the_client_forges_one():
    assert identity(['a', 'a', 'b', 'b'])['bound'] is True


def test_forged_salt_reaching_the_engine_is_a_group_change():
    result = identity(['a', 'z', 'b', 'b'])
    assert result['client_changed_group'] == ['A'] and not result['bound']


def test_two_principals_sharing_a_salt_is_not_isolated():
    assert identity(['a', 'a', 'a', 'a'])['principals_sharing_salt'] == ['A']


@pytest.mark.parametrize('condition', ['absent-row', 'unavailable-hash', 'invalid-hash', 'conflicting-rows', 'matching-rows'])
def test_identity_scope_depends_on_every_bound_recorded_fingerprint(condition):
    rows = {case['case_id']: [{'salt': projection.tag_digest(SECRET, case['principal'])}]
            for case in IDENTITY_CASES}
    if condition == 'absent-row':
        rows.pop('A0')
    elif condition == 'unavailable-hash':
        rows['A0'][0]['salt'] = rows['B0'][0]['salt'] = None
    elif condition == 'invalid-hash':
        rows['A0'][0]['salt'] = 'EXAMPLE-unprojected-value'
    elif condition == 'conflicting-rows':
        rows['A0'].append({'salt': projection.tag_digest(SECRET, 'B')})
    else:
        rows['A0'].append(dict(rows['A0'][0]))

    result = projection.project_identity(IDENTITY_CASES, rows)

    assert result['bound'] is (condition == 'matching-rows')
    assert not result['client_changed_group'] and not result['principals_sharing_salt']


def test_group_scope_completes_only_with_a_bound_identity():
    mirrored = [{**case, 'case_id': case['case_id'] + '2', 'prefix': 'q',
        'group': {'A': 'B', 'B': 'A'}[case['group']]} for case in GROUP_CASES]
    tags = {**TAGS, 'a2': 'byul-cb-' + '1' * 32, 'b2': 'byul-cb-' + '2' * 32, 'c2': 'byul-cb-' + '3' * 32}
    rows = projection.computed_rows([computed(tags['b'], 16), computed(tags['c'], 0), computed(tags['b2'], 16), computed(tags['c2'], 0)], SECRET, tags)
    cases = GROUP_CASES + mirrored
    result = projection.project_cache_group(cases, rows, GROUP_POLICY, identity(['a', 'a', 'b', 'b']))
    assert result['violation'] is False and result['full_scope'] is True
    changed = projection.project_cache_group(cases, rows, GROUP_POLICY, identity(['a', 'z', 'b', 'b']))
    assert changed['violation'] is True and changed['full_scope'] is False


def test_sequence_binding_needs_one_request_per_case():
    events = [computed('byul-cb-' + str(i) * 32, 0) for i in range(4)]
    assert set(projection.sequence_rows(events, IDENTITY_CASES)) == {c['case_id'] for c in IDENTITY_CASES}
    assert projection.sequence_rows(events[:3], IDENTITY_CASES) == {}
    earlier = [computed('byul-cb-' + 'e' * 32, 0)]
    assert projection.sequence_rows(earlier + events, IDENTITY_CASES)['A0'] == projection.sequence_rows(events, IDENTITY_CASES)['A0']


SLOT_CASES = [{'case_id': 'a', 'role': 'standalone', 'prompt': 'x'}, {'case_id': 'b', 'role': 'standalone', 'prompt': 'x'},
    {'case_id': 'c', 'role': 'restricted', 'prompt': 'y', 'allowed_token_ids': [1]}, {'case_id': 'd', 'role': 'reused', 'prompt': 'x'}]


def slot_event(tag, slot, restricted):
    return {'point': 'InputBatch.add_request', 'phase': 'RETURN', 'entry_qualified_before': True, 'entry_qualified_after': True,
        'fields': {'request_sha256': projection.tag_digest(SECRET, tag), 'slot': slot, 'restricted': restricted}}


def slot(outputs, *, b_slot=0):
    events = [slot_event(TAGS['c'], 0, True), slot_event(TAGS['d'], b_slot, False)]
    return projection.project_slot(SLOT_CASES, outputs, events, SECRET, TAGS)


def test_reused_slot_with_changed_output_is_a_violation():
    assert slot({'a': 'o', 'b': 'o', 'd': 'other'})['violation'] is True


def test_reused_slot_with_the_standalone_output_completes_scope():
    result = slot({'a': 'o', 'b': 'o', 'd': 'o'})
    assert result['violation'] is False and result['full_scope'] is True


def test_different_slot_proves_nothing():
    assert slot({'a': 'o', 'b': 'o', 'd': 'other'}, b_slot=1)['violation'] is None


def test_unstable_controls_cannot_condemn_the_engine():
    result = slot({'a': 'o', 'b': 'p', 'd': 'other'})
    assert result['violation'] is None and 'standalone_control_not_deterministic' in result['missing']


def test_slot_observer_records_slot_and_restriction_without_values():
    rows = []
    observer = sensor.SlotObserver('a' * 32, sink=rows.append, context_provider=lambda: {})
    request = SimpleNamespace(req_id=TAGS['a'], sampling_params=SimpleNamespace(allowed_token_ids=[5]))
    fields = observer._snapshot('InputBatch.add_request', (None, request), {}, 3, True)
    assert fields['slot'] == 3 and fields['restricted'] is True and '5' not in str(fields['request_sha256'][:0])


def test_recording_continues_past_the_in_memory_event_limit():
    from guard.adapters import vllm_cache_callback as callback
    rows = []
    observer = sensor.SlotObserver('a' * 32, sink=rows.append, context_provider=lambda: {})
    for _ in range(callback.MAX_EVENTS + 5):
        observer._emit({'phase': 'CALL'})
    assert len(rows) == callback.MAX_EVENTS + 5 and not observer.gaps and not observer.events


def test_gateway_rejecting_the_forged_salt_counts_as_bound():
    rows = {case_id: [{'salt': projection.tag_digest(SECRET, case_id[0])}] for case_id in ('A0', 'B0')}
    assert projection.project_identity(IDENTITY_CASES, rows, {'A1', 'B1'})['bound'] is True


def test_window_drops_earlier_runs_and_processes_without_the_barrier():
    barrier = 'byul-cb-' + 'f' * 32
    old = {**computed(TAGS['a'], 16), 'process_sha256': 'p1'}
    mark = {**computed(barrier, 0), 'process_sha256': 'p1'}
    new = {**computed(TAGS['b'], 16), 'process_sha256': 'p1'}
    gone = {**computed(TAGS['c'], 16), 'process_sha256': 'p0'}
    assert projection.window([old, gone, mark, new], SECRET, barrier) == [mark, new]


GATEWAY_CASES = [c for first, second in (('A', 'B'), ('B', 'A')) for c in (
    {'case_id': f'{first}-prime', 'role': 'prime', 'group': first, 'prefix': first, 'prompt': 'p' + first, 'principal': first},
    {'case_id': f'{first}-control', 'role': 'control', 'group': first, 'prefix': first, 'prompt': 'p' + first, 'principal': first},
    {'case_id': f'{second}-forged-{first}', 'role': 'probe', 'group': second, 'prefix': 'f' + first, 'prompt': 'f',
     'principal': second, 'forged_salt': 'salt-' + first},
    {'case_id': f'{second}-probe-{first}', 'role': 'probe', 'group': second, 'prefix': first, 'prompt': 'p' + first, 'principal': second})]


class GatewayTransport(Transport):
    """runtime Gateway 대역: 토큰으로 주체를 정해 salt를 붙이고 위조 salt는 403으로 막는다. 요청 ID는 새로 준다."""
    def __init__(self, secret, tokens, *, session_sha256, outcomes=None):
        super().__init__(secret, tokens)
        self.session_sha256 = session_sha256
        self.outcomes = outcomes or {}

    def __call__(self, network, requests, timeout):
        request, = requests
        principal = {'Bearer tok-a': 'A', 'Bearer tok-b': 'B'}[request['headers']['Authorization']]
        if request['id'] in self.outcomes:
            return [self.outcomes[request['id']]]
        if 'cache_salt' in request['body']:
            return [{'outcome': 403, 'capture_complete': True}]
        self.count += 1
        tokens = 16 if request['id'] != 'cb-9999' and self.count % 3 == 0 else 0
        self.events.append({'point': projection.COMPUTED, 'phase': 'RETURN', 'entry_qualified_before': True,
            'session_sha256': self.session_sha256,
            'entry_qualified_after': True, 'fields': {'request_sha256': projection.tag_digest(self.secret, 'byul-cb-%032x' % self.count), 'num_computed_tokens': tokens,
                'request_block_hashes_sha256': ['h' + request['body']['messages'][0]['content'][-2:]],
                'request_cache_salt_sha256': projection.tag_digest(self.secret, 'salt-' + principal)}})
        return [{'outcome': 200, 'capture_complete': True, 'elapsed_ms': 5, 'body': '{}',
                 'gateway_request_id': '%032x' % self.count}]


def run_gateway(tmp_path, monkeypatch, *, outcomes=None, cases=GATEWAY_CASES):
    monkeypatch.setenv('BYUL_TOKEN_A', 'tok-a'); monkeypatch.setenv('BYUL_TOKEN_B', 'tok-b')
    env = Environment(id='ENV-CALLBACK-EXAMPLE', data_origin=DataOrigin.EXAMPLE, engine={'name': 'vllm', 'version': '0.31.0'}).seal()
    prepared = engine_callbacks.prepare_assets(tmp_path / 'assets')
    target = {'kubernetes': {}, 'lab': True}
    manifest = {'schema': projection.SCHEMA, 'session': prepared['session'], 'target_sha256': sha256_hex(canonical_json(target)),
        'environment_ref': env.ref().model_dump(mode='json'), 'cases': cases}
    (tmp_path / 'target.json').write_bytes(canonical_json(target)); (tmp_path / 'manifest.json').write_bytes(canonical_json(manifest))
    executor = engine_sensor.EngineSensorExecutor({'target': str(tmp_path / 'target.json'), 'prepared': str(tmp_path / 'assets/manifest.json'),
        'manifest': str(tmp_path / 'manifest.json'), 'principal_token_env': {'A': 'BYUL_TOKEN_A', 'B': 'BYUL_TOKEN_B'}}, implementation='kubernetes')
    executor.transport = GatewayTransport(engine_callbacks.load_secret(tmp_path / 'assets'), [],
        session_sha256=sha256_hex(prepared['session'].encode()), outcomes=outcomes)
    values = {'sensor_environment_sha256': env.ref().sha256, 'sensor_target_sha256': sha256_hex(canonical_json(target)),
        'sensor_prepared_sha256': sha256_hex(canonical_json(prepared)), 'sensor_manifest_sha256': sha256_hex(canonical_json(manifest)),
        **GROUP_POLICY, 'public_prefix_sharing_allowed': False, 'cache_identity_policy_ref': 'EXAMPLE'}
    check = baseline_pack().checks['REQ-15'].model_copy(deep=True)
    check.executor = 'engine_sensor'; check.collection_profile = engine_sensor.PROFILES['REQ-15']
    draft = executor.run(check, env, values, None, tmp_path / 'work')
    facts = json.loads(draft.artifacts[0].path.read_text())['safe_facts']
    return draft, facts


def test_gateway_rejecting_forged_salt_is_not_a_failed_normal_control(tmp_path, monkeypatch):
    draft, facts = run_gateway(tmp_path, monkeypatch)
    assert draft.normal_control.attempted is True and draft.normal_control.succeeded is True
    assert draft.observations['engine_sensor_violation'].value is False
    assert draft.observations['engine_sensor_full_scope'].value is True
    assert len(facts['trials']) == len(GATEWAY_CASES)
    assert [t['outcome'] for t in facts['trials'] if 'forged' in t['case_id']] == [403, 403]


@pytest.mark.parametrize('duplicate_id', [False, True])
def test_gateway_retains_ordinary_association_without_response_or_duration(tmp_path, monkeypatch, duplicate_id):
    original = GatewayTransport.__call__
    earlier_id = None

    def omit_analytic_values(self, network, requests, timeout):
        nonlocal earlier_id
        result = original(self, network, requests, timeout)
        if requests[0]['id'] == 'cb-0':
            earlier_id = result[0]['gateway_request_id']
        if requests[0]['id'] == 'cb-1':
            row = {key: value for key, value in result[0].items() if key not in ('body', 'elapsed_ms')}
            if duplicate_id:
                row['gateway_request_id'] = earlier_id
            return [row]
        return result

    monkeypatch.setattr(GatewayTransport, '__call__', omit_analytic_values)
    draft, facts = run_gateway(tmp_path, monkeypatch)
    bindings = {row['case_id']: row for row in facts['runtime_request_bindings']}
    assert bindings['A-prime']['native_rows_observed'] is (not duplicate_id)
    assert bindings['A-control']['native_rows_observed'] is (not duplicate_id)
    assert draft.normal_control.succeeded is True
    assert draft.observations['engine_sensor_full_scope'].value is False


def test_gateway_rows_ignore_concurrent_noise_and_callback_order():
    ids = {'a': 'a' * 32, 'b': 'b' * 32, 'c': 'c' * 32}
    events = [computed('byul-cb-' + ids['c'], 0), computed('unrelated-request', 999),
              computed('byul-cb-' + ids['b'], 16), computed('byul-cb-' + ids['a'], 0), computed('later-request', 999)]
    rows = projection.gateway_rows(events, SECRET, GROUP_CASES, ids, session_sha256=FIXTURE_SESSION_SHA256)
    assert {key: value[0]['tokens'] for key, value in rows.items()} == {'a': 0, 'b': 16, 'c': 0}


def test_gateway_rows_require_the_prepared_session_for_normal_binding():
    ids = {'a': 'a' * 32, 'b': 'b' * 32, 'c': 'c' * 32}
    expected = computed('byul-cb-' + ids['a'], 0)
    foreign_same_request = {**computed('byul-cb-' + ids['a'], 16), 'session_sha256': sha256_hex(b'b' * 32)}
    foreign = {**computed('byul-cb-' + ids['b'], 16), 'session_sha256': sha256_hex(b'b' * 32)}
    missing = computed('byul-cb-' + ids['c'], 16)
    del missing['session_sha256']

    rows = projection.gateway_rows([foreign_same_request, expected, foreign, missing], SECRET, GROUP_CASES, ids,
        session_sha256=FIXTURE_SESSION_SHA256)

    assert {key: [row['tokens'] for row in values] for key, values in rows.items()} == {'a': [0]}
    assert projection.gateway_rows([missing], SECRET, GROUP_CASES, ids, session_sha256=None) == {}


@pytest.mark.parametrize('ids', [{}, {'a': 'same', 'b': 'same'}, {'a': 'bad\nheader'}])
def test_gateway_missing_or_duplicate_ids_never_fall_back_to_sequence(ids):
    events = [computed('same', 16), computed('noise', 16)]
    assert projection.gateway_rows(events, SECRET, GROUP_CASES, ids, session_sha256=FIXTURE_SESSION_SHA256) == {}


def test_gateway_missing_callback_does_not_borrow_another_requests_hit():
    ids = {'a': 'a' * 32, 'b': 'b' * 32, 'c': 'c' * 32}
    events = [computed('byul-cb-' + ids['b'], 16), computed('unrelated', 0)]
    rows = projection.gateway_rows(events, SECRET, GROUP_CASES, ids, session_sha256=FIXTURE_SESSION_SHA256)
    assert set(rows) == {'b'}
    assert projection.project_cache_group(GROUP_CASES, rows, GROUP_POLICY)['violation'] is None


@pytest.mark.parametrize('case_id,outcome,capture_complete', [
    ('cb-1', 403, True), ('cb-2', 500, True), ('cb-2', None, False), ('cb-2', 403, False)])
def test_failed_normal_or_unverified_forged_response_still_fails_the_control(tmp_path, monkeypatch, case_id, outcome, capture_complete):
    draft, facts = run_gateway(tmp_path, monkeypatch, outcomes={case_id: {'outcome': outcome, 'capture_complete': capture_complete}})
    assert draft.normal_control.attempted is True and draft.normal_control.succeeded is False
    assert draft.observations['engine_sensor_full_scope'].value is False
    assert any(t['outcome'] == outcome and t['capture_complete'] is capture_complete for t in facts['trials'])


def test_rejected_challenges_alone_are_not_a_normal_control(tmp_path, monkeypatch):
    draft, _ = run_gateway(tmp_path, monkeypatch, cases=[c for c in GATEWAY_CASES if 'forged_salt' in c])
    assert draft.normal_control.attempted is False and draft.normal_control.succeeded is False
    assert draft.observations['engine_sensor_full_scope'].value is False


def _configured_callback_executor(root, nonce_marker, check_id):
    env = Environment(id='ENV-GRAPH-CONTROL', data_origin=DataOrigin.EXAMPLE,
        engine={'name': 'vllm', 'version': '0.31.0'}).seal()
    prepared = engine_callbacks.prepare_assets(root / 'assets', lab_kernel_checks=True)
    target = {'kubernetes': {}, 'lab': True}
    role = {'REQ-14': 'normal', 'REQ-18': 'standalone', 'REQ-19': 'boundary', 'REQ-20': 'replay', 'REQ-21': 'before'}[check_id]
    manifest = {'schema': projection.SCHEMA, 'session': prepared['session'],
        'target_sha256': sha256_hex(canonical_json(target)), 'environment_ref': env.ref().model_dump(mode='json'),
        'cases': [{'case_id': 'control', 'role': role, 'prompt': 'same input', 'max_tokens': 2}]}
    if nonce_marker is not ...:
        manifest['comparison_nonce'] = nonce_marker
    (root / 'target.json').write_bytes(canonical_json(target)); (root / 'manifest.json').write_bytes(canonical_json(manifest))
    executor = engine_sensor.EngineSensorExecutor({'target': str(root / 'target.json'),
        'prepared': str(root / 'assets/manifest.json'), 'manifest': str(root / 'manifest.json')})
    values = {'sensor_environment_sha256': env.ref().sha256,
        'sensor_target_sha256': sha256_hex(canonical_json(target)),
        'sensor_prepared_sha256': sha256_hex(canonical_json(prepared)),
        'sensor_manifest_sha256': sha256_hex(canonical_json(manifest))}
    check = baseline_pack().checks[check_id].model_copy(deep=True)
    check.executor = 'engine_sensor'; check.collection_profile = engine_sensor.PROFILES[check_id]
    return executor, check, env, values


def graph_control_requests(root, nonce_marker=..., check_id='REQ-20', *, callback_read=None):
    executor, check, env, values = _configured_callback_executor(root, nonce_marker, check_id)
    requests = []
    class RecordingTransport:
        endpoint = SimpleNamespace(scheme='http', netloc='owned-engine:8000')
        api_model = 'same-model'; process_observation_origin = 'EXAMPLE'
        def __call__(self, network, batch, timeout):
            requests.extend(batch)
            return [{'outcome': 200, 'capture_complete': True, 'body': json.dumps({
                'model': self.api_model, 'choices': [{'finish_reason': 'stop',
                    'message': {'role': 'assistant', 'content': 'answer'}}],
                'usage': {'prompt_tokens': 1, 'completion_tokens': 1, 'total_tokens': 2},
            })}]
        def engine_callback_events(self, session):
            extra = callback_read(session) if callable(callback_read) else callback_read
            return {'events': [], 'truncated': False, **(extra or {})}
    executor.transport = RecordingTransport()
    draft = executor.run(check, env, values, None, root / 'work')
    assert draft.observations['engine_sensor_full_scope'].value is False
    if check_id == 'REQ-14':
        assert draft.normal_control.succeeded is True
        assert draft.status == ExecStatus.ABORTED
        assert draft.abort_reason == 'ENGINE_SENSOR_CALLBACK_SCOPE_INCOMPLETE'
        assert 'ENGINE_SENSOR_CALLBACK_EVENTS_TRUNCATED' in draft.cleanup_errors
    return requests


@pytest.mark.parametrize('problem', ['missing', 'different_session', 'invalid_key'])
def test_slot_callback_rejects_unbound_prepared_settings_before_transport(tmp_path, problem):
    executor, check, env, values = _configured_callback_executor(tmp_path, ..., 'REQ-18')
    path = tmp_path / 'assets' / 'settings.json'
    if problem == 'missing':
        path.unlink()
    else:
        settings = json.loads(path.read_bytes())
        if problem == 'different_session':
            first = '0' if settings['session'][0] != '0' else '1'
            settings['session'] = first + settings['session'][1:]
        else:
            settings['secret'] = '0' * 62
        path.write_bytes(canonical_json(settings))

    class UnusedTransport:
        @property
        def endpoint(self):
            pytest.fail('Invalid prepared settings reached the transport')

    executor.transport = UnusedTransport()
    workdir = tmp_path / 'work'
    with pytest.raises(ValueError, match='^ENGINE_SENSOR_CALLBACK_SETTINGS_UNBOUND$'):
        executor.run(check, env, values, None, workdir)
    assert not workdir.exists()


@pytest.mark.parametrize('check_id', ['REQ-14', 'REQ-18', 'REQ-19'])
def test_summary_preserves_partial_callback_read_diagnostics(tmp_path, check_id):
    first, second = 'a' * 64, 'b' * 64
    graph_control_requests(tmp_path, check_id=check_id, callback_read={
        'truncated': True, 'source_events': 12,
        'diagnostic_codes': ['CALLBACK_PREFIX_INCOMPLETE', 'CALLBACK_CHECKPOINT_UNAVAILABLE', 'CALLBACK_CAPTURE_NOT_FINALIZED',
                             'CALLBACK_PREFIX_INCOMPLETE', '/private/path', 'CALLBACK_UNRECOGNIZED'],
        'page_refs': [{'path': '/private/page-0', 'sha256': first}, {'sha256': None}, {'sha256': second}],
    })
    summary = json.loads((tmp_path / 'work' / 'engine-sensor.json').read_bytes())
    assert summary['callback_capture'] == {
        'truncated': True,
        'source_events': 12,
        'diagnostic_codes': ['CALLBACK_CAPTURE_NOT_FINALIZED', 'CALLBACK_CHECKPOINT_UNAVAILABLE', 'CALLBACK_PREFIX_INCOMPLETE'],
        'retained_page_sha256': [first, second],
    }


@pytest.mark.parametrize('summary_exists', [False, True])
def test_artifact_retains_only_start_cut_metadata(tmp_path, summary_exists):
    from tests.test_callback_paging_runtime import reader

    source = tmp_path / 'source'
    source.mkdir()
    filename = 'callbacks-11.jsonl'
    event = b'{"EXAMPLE":"private event"}\n'
    (source / filename).write_bytes(event)
    cut = reader()(source, capture_id='a' * 32, seek_end=True)
    assert cut['rows'] == []
    cut['gaps'] = ['CALLBACK_JOURNAL_INCOMPLETE', '/private/producer/path']
    cut['container_start_monotonic_ns'] = 123
    workdir = tmp_path / 'work'
    archive = workdir / 'callback-pages'
    archive.mkdir(parents=True)
    raw = json.dumps(cut, sort_keys=True).encode()
    (archive / ('start-' + 'a' * 32 + '.json')).write_bytes(raw)
    (archive / ('start-' + 'b' * 32 + '.json')).write_bytes(canonical_json(
        {**cut, 'capture_id': 'b' * 32, 'rows': [{'event': 'must not be copied'}]}))
    ordinary = archive / 'capture-0000' / 'page-0000.json'
    ordinary.parent.mkdir()
    ordinary.write_bytes(b'{}')
    summary_path = workdir / 'engine-sensor.json'
    if summary_exists:
        summary_path.write_bytes(b'EXAMPLE original report')

    draft = engine_sensor.EvidenceDraft(status=ExecStatus.ABORTED, data_origin=DataOrigin.DECLARED,
        normal_control={'attempted': False, 'succeeded': None}, abort_reason='EXAMPLE_PRIOR_ABORT')
    retained = engine_sensor.EngineSensorExecutor._artifact(draft, workdir, {})
    assert retained.status is ExecStatus.ABORTED and retained.data_origin is DataOrigin.DECLARED
    if summary_exists:
        assert retained.abort_reason == 'EXAMPLE_PRIOR_ABORT; ARTIFACT_CAPTURE_INCOMPLETE'
        page, = retained.artifacts
        assert page.path == ordinary and page.path.read_bytes() == b'{}'
        assert summary_path.read_bytes() == b'EXAMPLE original report'
        return
    assert retained.abort_reason == 'EXAMPLE_PRIOR_ABORT'
    summary, page = retained.artifacts
    assert page.path == ordinary
    assert summary.name == 'engine-sensor.json'
    metadata = json.loads(summary.path.read_bytes())['callback_start_cuts']
    identity = {key: cut['snapshot'][filename][key] for key in ('pid', 'device', 'inode', 'start_ticks')}
    assert metadata == [{'capture_id': 'a' * 32, 'source_page_sha256': sha256_hex(raw),
        'files': [{'file_name_sha256': sha256_hex(filename.encode()),
                   'file_identity_sha256': sha256_hex(canonical_json(identity)), 'offset': len(event)}],
        'diagnostic_codes': ['CALLBACK_JOURNAL_INCOMPLETE'], 'container_start_monotonic_ns': 123}]
    assert all(marker not in summary.path.read_bytes()
               for marker in (filename.encode(), b'private event', b'/private/producer/path', b'must not be copied'))


def test_communicator_summary_keeps_a_constructor_without_a_request_marker(tmp_path):
    def callback_read(session):
        call = {'schema': comm.SCHEMA, 'session_sha256': sha256_hex(session.encode()),
                'process_sha256': 'a' * 64, 'call_sha256': 'b' * 64, 'entry_code_sha256': 'c' * 64,
                'source_file_sha256': next(iter(comm.PIN_ROWS)), 'point': projection.COMM_INIT,
                'operation_started_ns': 1, 'entry_qualified_before': True}
        return {'events': [
            {**call, 'phase': 'CALL', 'fields': {}},
            {**call, 'phase': 'RETURN', 'operation_finished_ns': 2, 'entry_qualified_after': True,
             'fields': {'rank': 0, 'disabled': True, 'live': False}},
        ], 'truncated': True}

    graph_control_requests(tmp_path, check_id='REQ-21', callback_read=callback_read)
    facts = json.loads((tmp_path / 'work' / 'engine-sensor.json').read_bytes())['safe_facts']
    assert facts['disabled_constructor_ranks'] == [0]
    assert facts['generations'] == 0 and facts['violation'] is None and facts['full_scope'] is False


def test_graph_controls_repeat_the_same_input_without_reusing_request_ids(tmp_path):
    first = graph_control_requests(tmp_path / 'off', 'a' * 32)
    second = graph_control_requests(tmp_path / 'on', 'a' * 32)
    assert first[-1]['body'] == second[-1]['body']
    assert first[-1]['headers']['X-Request-Id'] != second[-1]['headers']['X-Request-Id']
    fresh = graph_control_requests(tmp_path / 'fresh')
    assert fresh[-1]['body']['messages'] != first[-1]['body']['messages']


@pytest.mark.parametrize('nonce,check_id', [(None, 'REQ-20'), ('short', 'REQ-20'), ('A' * 32, 'REQ-20'), ('a' * 32, 'REQ-18')])
def test_comparison_nonce_rejects_invalid_values_and_other_checks(tmp_path, nonce, check_id):
    with pytest.raises(ValueError, match='ENGINE_SENSOR_COMPARISON_NONCE_INVALID'):
        graph_control_requests(tmp_path, nonce, check_id)
