"""Bounded clock input cases, without changing system time or sending HTTP."""
from copy import deepcopy
from datetime import timedelta

import pytest

from guard.models import canonical_json, sha256_hex
from tests.test_sglang_reuse_c_stored_lifetime import fixture, response
from tools import sglang_reuse_c_stored_lifetime as lifetime


def construct(env, scope):
    return lifetime.OwnedNormalResponseFixture(env=env, scope=scope, api_model=env.model.id,
                                             native_observation=True)


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
@pytest.mark.parametrize('relation', ['BEFORE_START', 'AFTER_END'])
def test_constructor_diagnoses_both_window_sides_without_inferred_clock_direction(monkeypatch, version, relation):
    _, env, scope, _ = fixture(version)
    start, end = lifetime.stamp(scope['validity_start']), lifetime.stamp(scope['validity_end'])
    now = start-timedelta(microseconds=1) if relation == 'BEFORE_START' else end+timedelta(microseconds=1)
    monkeypatch.setattr(lifetime, 'utcnow', lambda: now)
    with pytest.raises(ValueError, match='^C_OWNER_FIXTURE_WINDOW_EXPIRED$') as caught:
        construct(env, scope)
    error = caught.value
    assert type(error) is ValueError
    d = error.fixture_diagnostic
    assert d['stage'] == 'constructor' and d['fixture_state'] == 'NEW'
    assert d['now_utc'] == now.isoformat() and d['window_relation'] == relation
    assert d['validity_start'] == start.isoformat() and d['validity_end'] == end.isoformat()
    assert d['scope_sha256'] == sha256_hex(canonical_json(scope))
    assert not d['request_plan_issued'] and d['new_fixture_candidate_before_any_plan']
    assert d['last_recorded_event_at'] is None and d['observed_before_last_recorded_event'] is None
    assert d['independent_clock_verified'] is False and d['wall_clock_direction_verified'] is False
    assert d['clock_reference_error_seconds'] is None and not d['whole_scope_complete']
    assert (d['seconds_from_start'] < 0) is (relation == 'BEFORE_START')
    assert (d['seconds_until_end'] < 0) is (relation == 'AFTER_END')
    assert scope['owner_principal_sha256'].encode() not in canonical_json(d)


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_preflight_checks_exact_600_second_window_without_issuing_or_renewing_plan(monkeypatch, version):
    _, env, scope, binding = fixture(version)
    start = lifetime.stamp(scope['validity_start'])
    scope['validity_end'] = (start+timedelta(seconds=600)).isoformat()
    monkeypatch.setattr(lifetime, 'utcnow', lambda: start)
    obj = construct(env, scope)
    before = deepcopy(scope)
    for now in (start, start+timedelta(seconds=600)):
        monkeypatch.setattr(lifetime, 'utcnow', lambda: now)
        ready = obj.preflight_create()
        assert ready['ready_for_create_plan'] and ready['clock']['window_relation'] == 'WITHIN_WINDOW'
        assert ready['clock']['stage'] == 'preflight_create' and not ready['request_plan_issued']
    assert scope == before
    plan = obj.create_request()
    assert plan['scope_sha256'] == sha256_hex(canonical_json(before))
    raw = response(plan, env.model.id)
    obj.accept_create(raw, status=200, **binding)
    get = obj.get_request()
    assert get['path'] == '/v1/responses/'+plan['body']['request_id']
    proof = obj.accept_get(raw, status=200, **binding)
    assert len(proof['history']) == 4 and not proof['whole_scope_complete']


def test_constructor_rejects_longer_policy_window_unchanged():
    _, env, scope, _ = fixture()
    scope['validity_end'] = (lifetime.stamp(scope['validity_start'])+timedelta(seconds=600, microseconds=1)).isoformat()
    with pytest.raises(ValueError, match='^C_OWNER_FIXTURE_SCOPE_INVALID$'):
        construct(env, scope)


def test_only_unused_expired_fixture_is_candidate_for_an_explicit_new_trial(monkeypatch):
    obj, env, scope, _ = fixture()
    after = lifetime.stamp(scope['validity_end'])+timedelta(seconds=1)
    monkeypatch.setattr(lifetime, 'utcnow', lambda: after)
    with pytest.raises(ValueError, match='WINDOW_EXPIRED') as caught:
        obj.preflight_create()
    d = caught.value.fixture_diagnostic
    assert d['stage'] == 'preflight_create' and d['new_fixture_candidate_before_any_plan']
    # No reset/rebase API: the old instance remains invalid even if wall time is
    # subsequently within its declared window. Main must verify no transport
    # attempt, preserve this failure, and explicitly approve a fresh trial scope.
    monkeypatch.setattr(lifetime, 'utcnow', lambda: lifetime.stamp(scope['validity_start']))
    with pytest.raises(ValueError, match='ORDER_INVALID') as old:
        obj.create_request()
    assert old.value.fixture_diagnostic['fixture_state'] == 'INVALIDATED'
    assert not old.value.fixture_diagnostic['new_fixture_candidate_before_any_plan']
    fresh = deepcopy(scope)
    fresh['validity_start'] = after.isoformat()
    fresh['validity_end'] = (after+timedelta(seconds=600)).isoformat()
    monkeypatch.setattr(lifetime, 'utcnow', lambda: after)
    new = construct(env, fresh)
    assert new.preflight_create()['ready_for_create_plan']
    assert new.create_request()['scope_sha256'] != sha256_hex(canonical_json(scope))


@pytest.mark.parametrize('stage', ['create_request', 'accept_create', 'get_request', 'accept_get'])
def test_failure_stage_retains_plan_boundary_without_retry(monkeypatch, stage):
    obj, env, scope, binding = fixture()
    end = lifetime.stamp(scope['validity_end'])
    plan = raw = None
    if stage != 'create_request':
        plan = obj.create_request(); raw = response(plan, env.model.id)
    if stage in ('get_request', 'accept_get'):
        obj.accept_create(raw, status=200, **binding)
    if stage == 'accept_get':
        obj.get_request()
    monkeypatch.setattr(lifetime, 'utcnow', lambda: end+timedelta(seconds=1))
    call = {'create_request': obj.create_request, 'get_request': obj.get_request,
            'accept_create': lambda: obj.accept_create(raw, status=200, **binding),
            'accept_get': lambda: obj.accept_get(raw, status=200, **binding)}[stage]
    with pytest.raises(ValueError, match='^C_OWNER_FIXTURE_WINDOW_EXPIRED$') as caught:
        call()
    d = caught.value.fixture_diagnostic
    assert d['stage'] == stage and d['window_relation'] == 'AFTER_END'
    assert d['request_plan_issued'] is (stage != 'create_request')
    assert d['new_fixture_candidate_before_any_plan'] is (stage == 'create_request')
    if stage != 'create_request':
        assert d['last_recorded_event_at'] is not None
        assert not d['new_fixture_candidate_before_any_plan']


def test_prior_event_order_is_distinct_from_verified_clock_movement(monkeypatch):
    obj, env, scope, binding = fixture()
    start = lifetime.stamp(scope['validity_start'])
    monkeypatch.setattr(lifetime, 'utcnow', lambda: start+timedelta(seconds=10))
    plan = obj.create_request()
    monkeypatch.setattr(lifetime, 'utcnow', lambda: start+timedelta(seconds=9))
    with pytest.raises(ValueError, match='^C_OWNER_FIXTURE_CLOCK_REVERSED$') as caught:
        obj.accept_create(response(plan, env.model.id), status=200, **binding)
    d = caught.value.fixture_diagnostic
    assert d['window_relation'] == 'WITHIN_WINDOW' and d['observed_before_last_recorded_event']
    assert not d['wall_clock_direction_verified'] and not d['independent_clock_verified']
    assert d['request_plan_issued'] and not d['new_fixture_candidate_before_any_plan']


def test_preflight_cannot_renew_a_fixture_after_request_plan(monkeypatch):
    obj, env, scope, _ = fixture()
    obj.create_request()
    with pytest.raises(ValueError, match='^C_OWNER_FIXTURE_ORDER_INVALID$') as caught:
        obj.preflight_create()
    assert caught.value.fixture_diagnostic['request_plan_issued']
    assert not caught.value.fixture_diagnostic['new_fixture_candidate_before_any_plan']
