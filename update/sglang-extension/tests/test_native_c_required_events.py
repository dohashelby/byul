"""Typed C required-event originals stay record-level claims, never occurrence."""
from copy import deepcopy

import pytest

from guard_sglang.native_c.required_events import (ORIGINAL_SCHEMA, REQUIRED_INPUTS, project_required_events,
    required_event_set)

VALUES = {'observation_required_events': ['ACCESS_ALLOWED', 'ACCESS_DENIED'],
          'observation_required_fields': ['actor_sha256', 'target_sha256', 'policy_sha256'],
          'observation_max_delay_ms': 2000}
ENV, TARGET, POLICY = '1' * 64, '2' * 64, '3' * 64


def setting(**overrides):
    return required_event_set({**VALUES, **overrides})


def original(event='ACCESS_ALLOWED', *, record_id='a' * 32, delay=10, publisher=True, actor=True,
             clock=True, fields=None, **overrides):
    key = {row['event']: row['event_key'] for row in setting()['events']}[event]
    body = {'schema': ORIGINAL_SCHEMA, 'event': event, 'event_key': key, 'record_id': record_id,
        'occurred_at_ms': 1000, 'recorded_at_ms': 1000 + delay, 'environment_sha256': ENV,
        'target_sha256': TARGET, 'policy_sha256': POLICY,
        'publisher': {'process_sha256': 'b' * 64, 'source_sha256': 'c' * 64,
                      'authority_sha256': 'd' * 64, 'verified': publisher},
        'actor': {'principal_sha256': 'e' * 64, 'issuance_sha256': 'f' * 64, 'verified': actor},
        'receiver_clock': {'boot_sha256': '4' * 64, 'epoch_ns': [1009, 1011],
                           'monotonic_ns': [100, 102], 'capability_sha256': '5' * 64, 'verified': clock},
        'fields': fields or {'actor_sha256': 'e' * 64, 'target_sha256': TARGET, 'policy_sha256': POLICY},
        'collection': {'collector_sha256': '6' * 64, 'delay_ms': delay}}
    body.update(overrides)
    return body


def project(originals=(), **kwargs):
    return project_required_events(setting(), originals, environment_sha256=ENV,
        target_sha256=TARGET, policy_sha256=POLICY, **kwargs)


@pytest.mark.parametrize('change', [
    {}, {'observation_required_events': []}, {'observation_required_events': ['access_allowed']},
    {'observation_required_events': ['ACCESS_ALLOWED', 'ACCESS_ALLOWED']},
    {'observation_required_fields': []}, {'observation_required_fields': ['Actor']},
    {'observation_required_fields': ['actor_sha256', 'actor_sha256']},
    {'observation_max_delay_ms': True}, {'observation_max_delay_ms': -1},
    {'observation_max_delay_ms': 600001}, {'observation_required_events': ['ACCESS_ALLOWED'], 'extra': True},
])
def test_untyped_or_ambiguous_required_event_policy_is_rejected(change):
    with pytest.raises(ValueError, match='POLICY_INVALID'):
        required_event_set(change if change else {'observation_required_events': []})


def test_typed_set_is_deterministic_and_binds_each_event_to_the_policy():
    first, second = setting(), setting()
    assert first == second
    assert [row['event'] for row in first['events']] == VALUES['observation_required_events']
    assert len({row['event_key'] for row in first['events']}) == 2
    assert first['set_sha256'] != setting(observation_max_delay_ms=2001)['set_sha256']


def test_missing_original_set_names_the_exact_field_inputs_without_promotion():
    result = project()
    assert [row['state'] for row in result['events']] == ['MISSING', 'MISSING']
    assert {row['reason'] for row in result['missing']} == {'required_event_original_unavailable'}
    assert {row['required_input'] for row in result['missing']} == {REQUIRED_INPUTS[0]}
    assert not result['all_required_events_matched'] and not result['all_required_events_present']
    assert not result['producer_authenticated'] and not result['independent_trigger_verified']
    assert result['publisher_actor_clock_join']['required_inputs'] == list(REQUIRED_INPUTS)
    assert not result['publisher_actor_clock_join']['existing_auth_witness_joined']


def test_one_verified_original_is_only_a_record_level_match():
    result = project([original()])
    assert {row['event']: row['state'] for row in result['events']} == {
        'ACCESS_ALLOWED': 'MATCH', 'ACCESS_DENIED': 'MISSING'}
    assert [row['event'] for row in result['matches']] == ['ACCESS_ALLOWED']
    assert [row['record_id'] for row in result['records']] == ['a' * 32]
    assert result['publisher_actor_clock_join']['publisher']['verified'] is True
    assert result['publisher_actor_clock_join']['receiver_clock']['verified'] is True
    assert not result['publisher_actor_clock_join']['producer_authenticated']
    assert not result['publisher_actor_clock_join']['authority_authenticated']
    assert not result['all_required_events_matched']


@pytest.mark.parametrize('changes,reason', [
    ({'publisher': False}, 'publisher_not_verified'),
    ({'actor': False}, 'actor_not_verified'),
    ({'clock': False}, 'receiver_clock_not_verified'),
    ({'fields': {'actor_sha256': 'e' * 64}}, 'required_fields_absent'),
])
def test_unverified_capability_or_field_is_not_a_match(changes, reason):
    result = project([original(**changes)])
    assert result['events'][0]['state'] == 'UNVERIFIED'
    assert reason in {row['reason'] for row in result['missing']}
    assert not result['matches']


def test_duplicate_originals_are_conflict_candidates_not_a_match():
    result = project([original(), original(record_id='b' * 32)])
    assert result['events'][0]['state'] == 'CONFLICT'
    assert result['conflicts'][0]['reason'] == 'multiple_original_records'
    assert not result['matches']


def test_late_collection_is_reported_separately_from_a_match():
    result = project([original(delay=2001)])
    assert result['events'][0]['state'] == 'LATE'
    assert result['collection'] == [{'event': 'ACCESS_ALLOWED', 'record_id': 'a' * 32,
                                     'delay_ms': 2001, 'within_deadline': False}]
    assert not result['matches'] and {row['event'] for row in result['missing']} == {'ACCESS_DENIED'}


@pytest.mark.parametrize('change,error', [
    ({'event_key': '0' * 64}, 'SCOPE_CHANGED'),
    ({'target_sha256': '9' * 64}, 'SCOPE_CHANGED'),
    ({'environment_sha256': '9' * 64}, 'SCOPE_CHANGED'),
    ({'schema': 'guard-sglang-required-event-original/2'}, 'SCOPE_CHANGED'),
    ({'recorded_at_ms': 1011}, 'COLLECTION_INVALID'),
    ({'collection': {'collector_sha256': '6' * 64, 'delay_ms': 9}}, 'COLLECTION_INVALID'),
    ({'publisher': {'process_sha256': 'b' * 64}}, 'ORIGINAL_INVALID'),
    ({'receiver_clock': {'boot_sha256': '4' * 64, 'epoch_ns': [2, 1],
                         'monotonic_ns': [100, 102], 'capability_sha256': '5' * 64, 'verified': True}},
     'ORIGINAL_INVALID'),
    ({'fields': {'actor_sha256': 'not-a-hash'}}, 'FIELDS_INVALID'),
])
def test_original_scope_field_and_clock_shape_are_closed(change, error):
    with pytest.raises(ValueError, match=error):
        project([original(**change)])


def test_reused_record_id_is_rejected_before_projection():
    with pytest.raises(ValueError, match='RECORD_ID_REUSED'):
        project([original(), deepcopy(original(event='ACCESS_DENIED'))])
