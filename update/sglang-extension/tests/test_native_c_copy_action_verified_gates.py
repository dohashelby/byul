"""PLT-12: the four copy gates are computed from original action records.

Normal case: issued copy, required treatment completed before the deadline, and a
refused reuse attempt. Missing originals and contradictory outcomes are data
(copy_missing/copy_conflicts), not exceptions.
"""
from datetime import timedelta

import pytest

from guard.models import canonical_json, utcnow
from guard_sglang.native_c.copy_inputs import prepare_copy_inputs, review_copy_action_inputs


def _inputs(version='0.5.23'):
    from test_native_c_copy_inputs import inputs
    kw = inputs(version)
    # a second copy makes the inventory/membership comparison non-trivial
    now = utcnow()
    second = {'copy_id': '9' * 32, 'generation': 2, 'location_id': '8' * 32, 'location_kind': 'ENV',
        'recipient_id': '7' * 32, 'required_action': 'recall',
        'deadline_at': (now + timedelta(seconds=30)).isoformat(), 'retention_exception': None}
    kw['copies'].append(second)
    from tests.builders import policy
    kw['policy'] = policy(values={'PLT-12': {
        'copy_max_record_delay_ms': 1000,
        'copy_treatments': {c['copy_id']: {k: c[k] for k in ('required_action', 'deadline_at', 'retention_exception')}
                            for c in kw['copies']}}})
    return kw


def _action(copy, operation, action, outcome='completed', at=None, validity_start=None):
    return canonical_json({'schema': 'guard-owned-copy-action/1', 'operation_id': operation,
        **{k: copy[k] for k in ('copy_id', 'generation', 'location_id', 'recipient_id')},
        'at': at or validity_start, 'action': action, 'outcome': outcome})


def _normal_actions(kw):
    raws = []
    for index, copy in enumerate(kw['copies'], 1):
        raws.append(_action(copy, f'{index:032x}', 'create', at=kw['validity_start']))
        raws.append(_action(copy, f'{index + 10:032x}', copy['required_action'], at=kw['validity_start']))
        raws.append(_action(copy, f'{index + 20:032x}', 'create', outcome='failed', at=kw['validity_start']))
    return raws


def test_normal_copy_scope_computes_all_four_gates():
    kw = _inputs(); prepared = prepare_copy_inputs(**kw)
    review = review_copy_action_inputs(prepared, _normal_actions(kw))
    gates = review['gates']
    assert gates['copy_records_collected'] is True
    assert gates['copy_membership_verified'] is True
    assert gates['copy_treatment_verified'] is True
    assert gates['copy_issuer_verified'] is True
    assert gates['copy_reuse_enforcer_verified'] is True
    assert gates['copy_scope_complete'] is True
    assert gates['copy_producer_authenticated'] is False
    assert review['copy_missing'] == [] and review['copy_conflicts'] == []
    assert review['verification_limits'] == ['issuer_evd_body_not_compared',
        'reuse_enforcement_receipt_not_compared']
    assert review['whole_check_verified'] is True


def test_missing_copy_original_is_reported_not_raised():
    kw = _inputs(); prepared = prepare_copy_inputs(**kw)
    raws = [raw for raw in _normal_actions(kw) if b'9' * 32 not in raw]
    review = review_copy_action_inputs(prepared, raws)
    assert review['gates']['copy_membership_verified'] is False
    assert review['gates']['copy_scope_complete'] is False
    assert any(row.get('copy_id') == '9' * 32 and row['reason'] == 'create_original_missing'
               for row in review['copy_missing'])


def test_treatment_mismatch_is_a_conflict_not_an_exception():
    kw = _inputs(); prepared = prepare_copy_inputs(**kw)
    raws = []
    for raw in _normal_actions(kw):
        if b'9' * 32 in raw and b'recall' in raw:
            raw = _action(kw['copies'][1], 'deadbeefdeadbeefdeadbeefdeadbeef', 'recall', outcome='failed',
                          at=kw['validity_start'])
        raws.append(raw)
    review = review_copy_action_inputs(prepared, raws)
    assert review['gates']['copy_treatment_verified'] is False
    assert review['gates']['copy_scope_complete'] is False
    assert any(row.get('copy_id') == '9' * 32 and row['reason'] == 'treatment_not_completed_or_late'
               for row in review['copy_conflicts'])


def test_reuse_refusal_is_required_and_a_successful_reuse_is_a_conflict():
    kw = _inputs(); prepared = prepare_copy_inputs(**kw)
    no_refusal = [raw for raw in _normal_actions(kw) if b'failed' not in raw]
    review = review_copy_action_inputs(prepared, no_refusal)
    assert review['gates']['copy_reuse_enforcer_verified'] is False
    assert any(row['reason'] == 'reuse_refusal_original_missing' for row in review['copy_missing'])

    successful = []
    for raw in _normal_actions(kw):
        if b'failed' in raw and kw['copies'][0]['copy_id'].encode() in raw:
            raw = _action(kw['copies'][0], 'feedfacefeedfacefeedfacefeedface', 'create',
                          at=kw['validity_start'])
        successful.append(raw)
    review = review_copy_action_inputs(prepared, successful)
    assert review['gates']['copy_reuse_enforcer_verified'] is False
    assert any(row['reason'] == 'reuse_attempt_completed' for row in review['copy_conflicts'])


def test_producer_authentication_stays_false_without_an_issuer_original():
    kw = _inputs(); prepared = prepare_copy_inputs(**kw)
    review = review_copy_action_inputs(prepared, _normal_actions(kw))
    assert review['gates']['copy_producer_authenticated'] is False
