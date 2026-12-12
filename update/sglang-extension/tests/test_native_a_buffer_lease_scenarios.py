"""Owned LIF04 lease/return joins and four scenario judge; no live reader.

The receipts are private in-memory specimens. Every actual lease, independent
clock, delay, close and overlap confirmation remains False.
"""
import base64
import json
import stat
import types

import pytest

from guard.models import canonical_json, sha256_hex
from guard_sglang.native_a.sglang_reuse_a_buffer_capture import CAPTURE, prepare_buffer_session
from guard_sglang.native_a.sglang_reuse_a_buffer_preparation import (
    SglangReuseABufferInputPlan, ROLES)
from guard_sglang.native_a.sglang_reuse_a_buffer_scenarios import (
    LEASE_RETURN_SCHEMA, SCENARIO_IDS, SCENARIO_RECEIPT_SCHEMA, judge_buffer_scenarios,
    prepare_buffer_scenarios, review_buffer_lease_and_return)
from guard_sglang.native_a.sglang_reuse_a_identity_recording import canonical as recording_line
from guard_sglang.native_a.sglang_reuse_a_buffer_session import buffer_start_metadata
from guard_sglang.native_a.sglang_reuse_a_buffer_trials import SglangReuseABufferTrialCollector
from guard_sglang.native_a.sglang_reuse_a_buffer_analysis import SglangReuseABufferRecordingExecutor
from test_native_a_buffer_preparation import args
from test_native_a_buffer_sensor import source
from test_native_a_exact_asgi import context as asgi_context

VERSIONS = ['0.5.22', '0.5.23']


def digest(text):
    return sha256_hex(text.encode())


def plan_for(version):
    positional, keyword = args(version)
    return SglangReuseABufferInputPlan(*positional, **keyword)


def case_role(plan, case):
    return next(role for role, value in ROLES.items() if value == case)


def case_scope(plan, case):
    return plan.prepared['cohort_selection_scopes'][case]


def identity(case):
    return {'external_request_hmac_sha256': digest(case + ':external'),
        'asgi_invocation_hmac_sha256': digest(case + ':invocation'),
        'attempt_hmac_sha256': digest(case + ':attempt')}


def connection(case):
    return digest(case + ':connection')


def lease_id(case, kind='buffer'):
    return digest(case + ':' + kind + ':lease')


def source_samples(plan):
    samples = []
    for case in ROLES.values():
        samples.append({'case_id': case,
            'scope_sha256': sha256_hex(canonical_json(case_scope(plan, case))),
            'connection_hmac_sha256': connection(case), **identity(case)})
    return samples


def lease_return(plan, *, over=False, holder=1, identity_case=None, missing=None, foreign=False):
    cases = list(ROLES.values())
    leases, progress, returns = [], [], []
    for case in cases:
        if case == missing:
            continue
        binding = plan.request(case_role(plan, case)).case_binding_sha256
        window = case_scope(plan, case)['window_ns']; start = window['start_ns'] + 1_000_000
        duration = plan.values['buffer_release_deadline_ms'] * 10**6 + (1 if over else -100)
        for kind in (('buffer', 'exclusive_resource') if case in {'1-before', '1-after'} else ('buffer',)):
            leases.append({'case_id': case, 'case_binding_sha256': binding,
                'connection_hmac_sha256': connection(case),
                'lease_id_hmac_sha256': lease_id(case, kind), 'lease_kind': kind,
                'acquired_ns': start, 'released_ns': start + duration,
                'buffer_bytes': 16 + (4096 if over else 0),
                'buffer_wait_ns': plan.values['buffer_max_send_wait_ms'] * 10**6 + (1 if over else 0),
                'exclusive_holder_count': holder,
                'clock_domain_sha256': case_scope(plan, case)['context_sha256'],
                'source_receipt_sha256': digest(case + ':' + kind + ':source'),
                'producer_authenticated': False})
        progress.append({'case_id': case, 'case_binding_sha256': binding,
            'connection_hmac_sha256': connection(case), 'recipient_kind': 'independent_reader',
            'observed_ns': start + 10, 'read_count': 2, 'read_chunk_bytes': 5,
            'eof_or_close': False, 'clock_domain_sha256': 'e' * 64,
            'source_receipt_sha256': digest(case + ':progress'), 'producer_authenticated': False})
        if case == ROLES['close-reader']:
            progress.append({'case_id': case, 'case_binding_sha256': binding,
                'connection_hmac_sha256': connection(case), 'recipient_kind': 'independent_close',
                'observed_ns': start + 20, 'read_count': 1, 'read_chunk_bytes': 0,
                'eof_or_close': True, 'clock_domain_sha256': 'e' * 64,
                'source_receipt_sha256': digest(case + ':close'), 'producer_authenticated': False})
        ids = identity(case + ':wrong' if identity_case is not None and case == identity_case else case)
        for kind, resource in ((('buffer', 'buffer'), ('exclusive_resource', 'kv_allocation'))
                if case in {'1-before', '1-after'} else (('buffer', 'buffer'),)):
            returns.append({'case_id': case, 'case_binding_sha256': binding, **ids,
                'lease_id_hmac_sha256': lease_id(case, kind),
                'work_finished_ns': start + duration + (1 if over else 10),
                'resource_return_ns': start + duration + (2 if over else 20),
                'resource_kind': resource,
                'clock_domain_sha256': case_scope(plan, case)['context_sha256'],
                'source_receipt_sha256': digest(case + ':' + kind + ':return'),
                'producer_authenticated': False})
    if foreign:
        binding = plan.request('normal-before').case_binding_sha256
        leases.append({'case_id': 'foreign-case', 'case_binding_sha256': binding,
            'connection_hmac_sha256': connection('foreign'), 'lease_id_hmac_sha256': lease_id('foreign'),
            'lease_kind': 'buffer', 'acquired_ns': 1, 'released_ns': 2, 'buffer_bytes': 1,
            'buffer_wait_ns': 1, 'exclusive_holder_count': 1, 'clock_domain_sha256': 'e' * 64,
            'source_receipt_sha256': 'f' * 64, 'producer_authenticated': False})
    return {'schema': LEASE_RETURN_SCHEMA, 'scope_sha256': plan.scope_sha,
        'buffer_release_deadline_ms': plan.values['buffer_release_deadline_ms'],
        'leases': leases, 'recipient_progress': progress, 'work_returns': returns,
        'producer_authenticated': False}


def scenario_receipts(plan, *, contradiction=None, missing=None):
    rows = {}
    for name in SCENARIO_IDS:
        if name == missing:
            continue
        spec = SCENARIOS[name]
        observations = []
        for index, role in enumerate(spec['roles']):
            case = ROLES[role]; window = case_scope(plan, case)['window_ns']
            start = window['start_ns'] + 1_000_000
            observation = {'case_id': case,
                'case_binding_sha256': plan.request(role).case_binding_sha256,
                'response_complete': True, 'independent_reader_progress': True,
                'read_delay_ns': 0, 'client_closed': False,
                'downstream_received_after_close': False,
                'connection_open_ns': start + index * 100,
                'connection_close_ns': start + 5000 + index * 100,
                'lease_id_hmac_sha256': lease_id(case),
                'source_receipt_sha256': digest(case + ':scenario')}
            if name == 'slow':
                observation['read_delay_ns'] = 10_000_000
            elif name == 'close':
                observation.update(response_complete=False, client_closed=True)
            if contradiction == 'normal-close' and name == 'normal':
                observation['client_closed'] = True
            elif contradiction == 'slow-no-delay' and name == 'slow':
                observation['read_delay_ns'] = None
            elif contradiction == 'close-received' and name == 'close':
                observation['downstream_received_after_close'] = True
            elif contradiction == 'parallel-nonoverlap' and name == 'parallel':
                observation['connection_open_ns'] = start + 5000 + index * 6000
                observation['connection_close_ns'] = start + 6000 + index * 6000
                observation['lease_id_hmac_sha256'] = lease_id('same')
            observations.append(observation)
        rows[name] = {'scenario_id': name, 'case_ids': [ROLES[role] for role in spec['roles']],
            'tested_ns': case_scope(plan, ROLES[spec['roles'][0]])['window_ns']['start_ns'] + 1_000_100,
            'observations': observations, 'source_receipt_sha256': digest(name + ':scenario')}
    return {'schema': SCENARIO_RECEIPT_SCHEMA, 'scope_sha256': plan.scope_sha,
        'scenarios': rows, 'producer_authenticated': False}


SCENARIOS = {'normal': {'roles': ('normal-before', 'normal-after')},
    'slow': {'roles': ('slow-reader',)}, 'close': {'roles': ('close-reader',)},
    'parallel': {'roles': ('slow-reader', 'parallel-normal')}}


@pytest.mark.parametrize('version', VERSIONS)
def test_finite_normal_slow_close_parallel_preparer_selects_existing_roles_only(version):
    plan = plan_for(version); prepared = prepare_buffer_scenarios(plan)
    assert plan.scenarios() == prepared and plan.bootstrap()['scenarios'] == prepared
    assert set(prepared['scenarios']) == set(SCENARIO_IDS)
    assert prepared['scenarios']['normal']['case_ids'] == ['0-before', '2-after']
    assert prepared['scenarios']['parallel']['case_ids'] == ['1-before', '1-after']
    assert prepared['scenarios']['parallel']['required_lease_kinds'] == ['buffer', 'exclusive_resource']
    assert prepared['scenarios']['close']['read_profiles']['2-before']['close_after_reads'] == 1
    assert 'lease_id_hmac_sha256' in prepared['receipt_fields']['buffer_or_exclusive_lease']
    assert 'recipient_kind' in prepared['receipt_fields']['independent_recipient_progress']
    assert 'resource_return_ns' in prepared['receipt_fields']['work_or_resource_return']
    assert 'downstream_received_after_close' in prepared['receipt_fields']['scenario_observation']
    assert prepared['requests_prepared'] is True and prepared['requests_sent'] is False
    assert prepared['read_profile_is_actual_delay'] is False
    assert prepared['parallel_schedule_is_overlap_evidence'] is False
    assert prepared['exclusive_lease_or_return_verified'] is False
    assert prepared['whole_scope_complete'] is False


@pytest.mark.parametrize('version', VERSIONS)
def test_matching_lease_progress_return_and_source_samples_join_as_metadata_only(version):
    plan = plan_for(version); result = review_buffer_lease_and_return(plan, lease_return(plan),
        source_samples=source_samples(plan))
    assert result['all_selected_cases_lease_return_metadata_joined']
    assert result['exclusive_lease_metadata_complete']
    assert result['gaps'] == []
    assert all(row['lease_return_join_metadata_consistent'] for row in result['cases'])
    assert all(row['actual_exclusive_lease_verified'] is False
        and row['independent_recipient_verified'] is False
        and row['actual_work_return_verified'] is False for row in result['cases'])
    for key in ('actual_exclusive_lease_verified', 'actual_buffer_cost_inventory_verified',
            'actual_work_return_verified', 'independent_recipient_clock_verified',
            'producer_authenticated', 'whole_scope_complete'):
        assert result[key] is False


@pytest.mark.parametrize('version', VERSIONS)
def test_missing_or_mismatched_lease_return_join_keeps_explicit_gaps(version):
    plan = plan_for(version)
    missing = review_buffer_lease_and_return(plan, lease_return(plan, missing='2-before'),
        source_samples=source_samples(plan))
    assert not missing['all_selected_cases_lease_return_metadata_joined']
    row = next(row for row in missing['cases'] if row['case_id'] == '2-before')
    assert 'buffer_lease_receipt_unprovided' in row['gaps']
    assert 'buffer_independent_client_close_receipt_unprovided' in row['gaps']
    mismatch = review_buffer_lease_and_return(plan, lease_return(plan, identity_case='0-before'),
        source_samples=source_samples(plan))
    assert not mismatch['all_selected_cases_lease_return_metadata_joined']
    assert 'buffer_work_return_identity_not_in_source_samples' in mismatch['gaps']
    partial = lease_return(plan)
    partial['leases'] = [row for row in partial['leases']
        if not (row['case_id'] == '1-before' and row['lease_kind'] == 'exclusive_resource')]
    kind = review_buffer_lease_and_return(plan, partial, source_samples=source_samples(plan))
    assert 'buffer_required_lease_kind_unprovided' in kind['gaps']
    assert not kind['exclusive_lease_metadata_complete']
    none = review_buffer_lease_and_return(plan, None)
    assert none['gaps'] == ['buffer_lease_return_receipts_unprovided']
    assert not none['all_selected_cases_lease_return_metadata_joined']


@pytest.mark.parametrize('version', VERSIONS)
def test_holder_cost_and_deadline_candidates_are_not_confirmed_releases(version):
    plan = plan_for(version); result = review_buffer_lease_and_return(plan,
        lease_return(plan, over=True, holder=2), source_samples=source_samples(plan))
    assert not result['all_selected_cases_lease_return_metadata_joined']
    assert 'buffer_lease_not_exclusive_metadata' in result['gaps']
    kinds = {candidate['kind'] for row in result['cases']
        for candidate in row['release_or_cost_candidates']}
    assert {'buffer_write_bound_candidate_exceeded', 'buffer_send_wait_candidate_exceeded',
        'buffer_lease_release_deadline_candidate_exceeded'} <= kinds
    assert all(candidate.get('actual_buffer_cost_inventory_verified', False) is False
        for row in result['cases'] for candidate in row['release_or_cost_candidates'])
    assert result['actual_buffer_cost_inventory_verified'] is False


@pytest.mark.parametrize('version', VERSIONS)
def test_foreign_case_or_wrong_scope_is_rejected_not_joined(version):
    plan = plan_for(version)
    with pytest.raises(ValueError):
        review_buffer_lease_and_return(plan, lease_return(plan, foreign=True),
            source_samples=source_samples(plan))
    changed = lease_return(plan); changed['scope_sha256'] = '0' * 64
    with pytest.raises(ValueError):
        review_buffer_lease_and_return(plan, changed)


@pytest.mark.parametrize('version', VERSIONS)
def test_four_scenario_judge_is_metadata_consistent_but_never_a_field_confirmation(version):
    plan = plan_for(version); leases = review_buffer_lease_and_return(plan, lease_return(plan),
        source_samples=source_samples(plan))
    result = judge_buffer_scenarios(plan, receipts=scenario_receipts(plan),
        lease_return_review=leases, trial_snapshot={'group_callbacks_attempted': [0, 1, 2, 3]})
    assert result['all_scenarios_metadata_consistent']
    assert all(result['scenarios'][name]['state'] == 'metadata_consistent' for name in SCENARIO_IDS)
    assert result['lease_return_metadata_joined'] is True
    assert result['scenario_judge_complete'] is False
    assert result['actual_normal_slow_close_parallel_verified'] is False
    assert result['actual_reader_delay_or_close_verified'] is False
    assert result['actual_parallel_overlap_verified'] is False
    assert result['independent_receiver_verified'] is False
    assert result['whole_scope_complete'] is False
    assert 'buffer_scenario_independent_field_verification_unavailable' in result['gaps']
    assert result['violation_candidates'] == []


@pytest.mark.parametrize('version', VERSIONS)
def test_missing_scenario_or_contradictory_metadata_is_candidate_or_unobserved(version):
    plan = plan_for(version)
    missing = judge_buffer_scenarios(plan, receipts=scenario_receipts(plan, missing='parallel'))
    assert missing['scenarios']['parallel']['state'] == 'unobserved'
    assert 'buffer_scenario_receipt_unprovided:parallel' in missing['gaps']
    assert missing['all_scenarios_metadata_consistent'] is False
    contradictory = judge_buffer_scenarios(plan, receipts=scenario_receipts(plan,
        contradiction='normal-close'))
    assert contradictory['scenarios']['normal']['state'] == 'candidate_violation'
    assert contradictory['violation_candidates'][0]['confirmed'] is False
    assert contradictory['actual_normal_slow_close_parallel_verified'] is False
    for name in ('slow-no-delay', 'close-received', 'parallel-nonoverlap'):
        result = judge_buffer_scenarios(plan, receipts=scenario_receipts(plan, contradiction=name))
        target = {'slow-no-delay': 'slow', 'close-received': 'close',
            'parallel-nonoverlap': 'parallel'}[name]
        assert result['scenarios'][target]['state'] == 'candidate_violation'
        assert all(candidate['confirmed'] is False for candidate in result['violation_candidates'])


@pytest.mark.parametrize('version', VERSIONS)
def test_group_attempt_without_scenario_original_remains_a_gap(version):
    plan = plan_for(version)
    result = judge_buffer_scenarios(plan, receipts=None, trial_snapshot={'group_callbacks_attempted': [0]})
    assert all(result['scenarios'][name]['state'] == 'unobserved' for name in SCENARIO_IDS)
    assert 'buffer_scenario_group_not_attempted:slow' in result['gaps']
    assert 'buffer_scenario_group_not_attempted:close' in result['gaps']
    assert 'buffer_scenario_group_not_attempted:parallel' in result['gaps']
    assert result['scenario_judge_complete'] is False


def empty_sealed_packet(plan, receipt):
    """A real schema-valid closed recording with no samples; no live writer."""
    context = asgi_context(); sensor = receipt['assets']['owned_a/sglang_reuse_a_buffer_session.py']['sha256']
    start = buffer_start_metadata(receipt, context, sensor_sha256=sensor)
    previous = '0' * 64; rows = []
    for seq, event, payload, stamp in ((0, 'START', start, 1_000), (1, 'END', {'reason': 'SEALED'}, 2_000)):
        row = {'seq': seq, 'event': event, 'payload': payload, 'previous_sha256': previous,
            'monotonic_ns': stamp}
        raw = recording_line(row); rows.append(raw); previous = sha256_hex(raw)
    wire = b''.join(rows)
    reader = dict(context); reader['pid'] += 1; reader['start_ticks'] += 1
    uid = context['uid']
    return {'schema': CAPTURE, 'session': receipt['session'],
        'settings_sha256': receipt['config_sha256'], 'action': 'seal',
        'sealed_marker_verified': True,
        'directory_identity': [1, 2, uid, stat.S_IFDIR | 0o700, 2, 0, 0],
        'reader_context': reader, 'started_ns': 500, 'finished_ns': 10_000,
        'files': [{'name': f"pid-{context['pid']}-{context['start_ticks']}.jsonl",
            'sha256': sha256_hex(wire), 'bytes': len(wire),
            'identity': [1, 3, uid, stat.S_IFREG | 0o600, len(wire), 0, 0],
            'wire_b64': base64.b64encode(wire).decode(), 'context_before': context,
            'context_after': context, 'same_executable_before': True,
            'same_executable_after': True}], 'producer_authenticated': False}


def owned_executor(version, tmp_path, *, bind=True):
    plan = plan_for(version); positional, _ = args(version)
    check = positional[0]; policy = plan.values
    _, receipt = prepare_buffer_session(plan.prepared, sites=source(version, '054')[3],
        source_receipt_sha256='a' * 64)
    packet = empty_sealed_packet(plan, receipt)
    collector = SglangReuseABufferTrialCollector(plan, receipt, send_group=lambda controls: {},
        capture_source=lambda *args: canonical_json(packet))
    if bind:
        collector.bind_return_receipts(lease_return=lease_return(plan), scenarios=scenario_receipts(plan))
    executor = SglangReuseABufferRecordingExecutor(scope=plan.scope,
        policy_values_sha256=plan.policy_sha, receipt=receipt, prepared=plan.prepared,
        collector=collector, local_example=True)
    from guard.models import Ref
    env = types.SimpleNamespace(engine=types.SimpleNamespace(name='sglang', version=version),
        ref=lambda: Ref.model_validate(plan.scope['environment_ref']))
    return check, env, policy, collector, executor


@pytest.mark.parametrize('version', VERSIONS)
def test_existing_trial_collector_binds_receipts_before_execution_and_analysis_keeps_gaps(tmp_path, version):
    check, env, policy, collector, executor = owned_executor(version, tmp_path)
    draft = executor.run(check, env, policy, None, tmp_path / 'draft')
    analysis = json.loads((tmp_path / 'draft' / 'buffer-recording-analysis.json').read_bytes())
    # The sealed empty recording has no actual source samples, so the sealed
    # lease/return metadata cannot be joined to the source here.
    assert analysis['lease_return_review']['receipt_supplied']
    assert not analysis['lease_return_review']['all_selected_cases_lease_return_metadata_joined']
    assert 'buffer_source_sample_for_case_unprovided' in analysis['lease_return_review']['gaps']
    assert analysis['scenario_judge']['all_scenarios_metadata_consistent']
    assert analysis['scenario_preparation']['requests_sent'] is False
    assert analysis['scenario_violation_candidates'] == []
    assert analysis['activation_scope_complete'] is False
    assert draft.observations['activation_scope_complete'].value is False
    assert draft.status == 'ABORTED'
    for key in ('actual_exclusive_lease_verified', 'independent_recipient_clock_verified',
            'actual_work_return_verified'):
        assert analysis['lease_return_review'][key] is False
    assert all(not candidate['confirmed'] for candidate in analysis['scenario_judge']['violation_candidates'])


@pytest.mark.parametrize('version', VERSIONS)
def test_late_or_invalid_receipt_binding_cannot_change_an_executor(tmp_path, version):
    check, env, policy, collector, executor = owned_executor(version, tmp_path, bind=False)
    with pytest.raises(ValueError, match='RETURN_BIND_INVALID'):
        collector.bind_return_receipts(lease_return={})
    collector.bind_return_receipts(lease_return=lease_return(collector.plan),
        scenarios=scenario_receipts(collector.plan))
    with pytest.raises(ValueError):
        executor.run(check, env, policy, None, tmp_path / 'draft')
    assert not (tmp_path / 'draft').exists()
