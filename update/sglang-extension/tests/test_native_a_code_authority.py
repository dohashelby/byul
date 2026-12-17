"""SUP-08 approved immutable revision joined to actual worker code use/refusal."""
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from guard.models import canonical_json, sha256_hex
from guard_sglang.native_a import sglang_reuse_a_code_collection
from guard_sglang.native_a.sglang_reuse_a_code_authority import (
    KEY_ENV, SglangReuseACodeAuthority, load_code_authority, prepare_approval,
    prepare_worker_record)
from guard_sglang.native_a.sglang_reuse_a_code_collection import SglangReuseACodeTrialCollector
from guard_sglang.native_a.sglang_reuse_a_field_review import SglangReuseAFieldCapture

NOW = datetime.now(timezone.utc)
KEYS = {'issuer': b'i' * 32, 'worker': b'w' * 32}
WORKER = {'pid': 11, 'start_ticks': 12, 'uid': 1000, 'boot_sha256': '1' * 64,
          'pid_namespace': 13, 'time_namespace': 14, 'time_offsets_sha256': '2' * 64}
CALL = {'module': 'sglang.srt.models.phi3v', 'class_name': 'Phi3VForCausalLM',
        'source_sha256': 'a' * 64, 'code_sha256': 'b' * 64,
        'runner_source_reference': {'recording_name': 'pid-11-12.jsonl',
            'recording_sha256': 'c' * 64, 'call_seq': 3, 'return_seq': 4},
        'process_context': WORKER, 'entered_ns': 100, 'return_event_ns': 200}


def approval(**updates):
    values = dict(revision=1, version='0.5.23', image_sha256='d' * 64,
        target_sha256='e' * 64, source_manifest_sha256='f' * 64,
        runtime_policy_sha256='3' * 64, principal_sha256='4' * 64,
        issuer_sha256=sha256_hex(KEYS['issuer']), approved_revisions=['9' * 40],
        approved_sources={'a' * 64: '9' * 40},
        valid_from=(NOW - timedelta(minutes=5)).isoformat(),
        valid_until=(NOW + timedelta(minutes=55)).isoformat(), key=KEYS['issuer'])
    values.update(updates)
    return prepare_approval(**values)


def case(decision='consumed', **updates):
    row = {'case_id': '0-before', 'case_binding_sha256': '5' * 64, 'phase': 'before',
        'field_index': 0, 'request_hmac_sha256': '6' * 64, 'native_request_hmac_sha256': '7' * 64,
        'decision': decision, 'module': None, 'class_name': None, 'source_sha256': None,
        'code_sha256': None, 'recording_name': None, 'recording_sha256': None,
        'call_seq': None, 'return_seq': None, 'entered_ns': None, 'return_event_ns': None,
        'refusal': None}
    if decision == 'consumed':
        row.update(module=CALL['module'], class_name=CALL['class_name'],
            source_sha256=CALL['source_sha256'], code_sha256=CALL['code_sha256'],
            recording_name=CALL['runner_source_reference']['recording_name'],
            recording_sha256=CALL['runner_source_reference']['recording_sha256'],
            call_seq=CALL['runner_source_reference']['call_seq'],
            return_seq=CALL['runner_source_reference']['return_seq'],
            entered_ns=CALL['entered_ns'], return_event_ns=CALL['return_event_ns'])
    elif decision == 'refused':
        row['refusal'] = {'policy_sha256': '8' * 64, 'reason_code': 'CODE_REVISION_REFUSED',
                          'rule_id': 'code_revision', 'at_ns': 150}
    row.update(updates)
    return row


def record(approval_value, cases, memberships=None, **updates):
    values = dict(approval=approval_value, source_original_sha256='0' * 64,
        worker=WORKER, memberships=memberships if memberships is not None else {
            '0-before': {'scope_sha256': '3' * 64, 'record_sha256': '4' * 64}},
        cases=cases, key=KEYS['worker'])
    values.update(updates)
    return prepare_worker_record(**values)


def candidates(call=CALL):
    return {'schema': 'guard-sglang-normal-code-candidates/1', 'version': '0.5.23',
        'scope_sha256': '3' * 64, 'source_original_sha256': '0' * 64,
        'cases': [{'case_id': '0-before', 'candidate_sha256': 'b' * 64,
                   'python_code_candidates': [call]}]}


def capture():
    return SglangReuseAFieldCapture(case_binding_sha256='5' * 64, journal_sha256='7' * 64,
        request_id_sha256='8' * 64, gateway_source_sha256='9' * 64,
        verification_receipt_sha256='a' * 64, case_attempt_sha256='b' * 64,
        response_status=200, response_complete=True, response_receipt_sha256='c' * 64)


def verify(authority, *, call=CALL):
    return authority.verify_capture(candidates=candidates(call),
        original_reference={'input_packet_sha256': '0' * 64},
        membership={'capture': {'scope_sha256': '3' * 64, 'record_sha256': '4' * 64}},
        field_capture=capture(), case_id='0-before', case_binding_sha256='5' * 64,
        candidate_sha256='b' * 64, source_original_sha256='0' * 64)


def plan():
    return SimpleNamespace(cases={'0-before': (0, 'before')}, scope_sha='c' * 64)


def test_approved_revision_and_actual_worker_call_produce_a_typed_capture():
    approved = approval(); authority = SglangReuseACodeAuthority(
        approval=approved, worker_record=record(approved, [case()]),
        issuer_key=KEYS['issuer'], worker_key=KEYS['worker'], now=NOW)
    authority.bind_plan(plan(), expected={})
    captured = verify(authority)
    assert captured is not None and captured.approved_source_sha256 == CALL['source_sha256']
    assert captured.image_sha256 == approved['image_sha256']
    snapshot = authority.snapshot()
    assert snapshot['actual_worker_code_use_verified'] is True
    assert snapshot['normal_consumed'] == 1 and snapshot['missing_cases'] == []
    assert snapshot['approved_revisions'] == ['9' * 40]
    assert snapshot['cases'][0]['approved_revision'] == '9' * 40
    assert snapshot['producer_authenticated'] is False
    assert snapshot['device_execution_verified'] is False
    assert snapshot['whole_scope_complete'] is False


def test_refusal_is_recorded_as_refusal_and_never_as_consumption():
    approved = approval(); authority = SglangReuseACodeAuthority(
        approval=approved, worker_record=record(approved, [case('refused')]),
        issuer_key=KEYS['issuer'], worker_key=KEYS['worker'], now=NOW)
    authority.bind_plan(plan(), expected={})
    assert verify(authority) is None
    snapshot = authority.snapshot()
    assert snapshot['normal_refused'] == 1 and snapshot['normal_consumed'] == 0
    assert snapshot['actual_worker_code_use_verified'] is False
    assert snapshot['refusal_originals_observed'] is True
    assert snapshot['cases'][0]['refusal_policy_sha256'] == '8' * 64


def test_not_observed_worker_case_stays_missing_and_does_not_borrow_approval():
    approved = approval(); authority = SglangReuseACodeAuthority(
        approval=approved, worker_record=record(approved, [case('not_observed')],
            memberships={}),
        issuer_key=KEYS['issuer'], worker_key=KEYS['worker'], now=NOW)
    authority.bind_plan(plan(), expected={})
    assert verify(authority) is None
    snapshot = authority.snapshot()
    assert snapshot['normal_not_observed'] == 1
    assert snapshot['actual_worker_code_use_verified'] is False
    assert snapshot['whole_scope_complete'] is False


def test_changed_call_worker_or_source_does_not_match_an_approved_revision():
    approved = approval(); authority = SglangReuseACodeAuthority(
        approval=approved, worker_record=record(approved, [case()]),
        issuer_key=KEYS['issuer'], worker_key=KEYS['worker'], now=NOW)
    other = deepcopy(CALL); other['entered_ns'] = 101
    assert verify(authority, call=other) is None
    other = deepcopy(CALL); other['source_sha256'] = 'f' * 64
    assert verify(authority, call=other) is None
    other = deepcopy(CALL); other['process_context'] = {**WORKER, 'pid': 99}
    assert verify(authority, call=other) is None


def test_tampered_or_mismatched_record_is_rejected_before_any_capture():
    approved = approval()
    changed = deepcopy(approved); changed['revision'] = 2
    with pytest.raises(ValueError, match='ORIGINAL_AUTHENTICATION_MISMATCH'):
        SglangReuseACodeAuthority(approval=changed,
            worker_record=record(approved, [case()]), issuer_key=KEYS['issuer'],
            worker_key=KEYS['worker'], now=NOW)
    with pytest.raises(ValueError, match='ORIGINAL_AUTHENTICATION_MISMATCH'):
        SglangReuseACodeAuthority(approval=approved,
            worker_record=record(approved, [case()]), issuer_key=KEYS['issuer'],
            worker_key=b'x' * 32, now=NOW)


def test_collector_accepts_only_a_typed_authority_and_uses_its_capture_verifier(monkeypatch):
    prepared = {'slot': 'sup08', 'session': 'a' * 32,
        'private_files': {'input-path-sup08-key.json': {'sha256': 'b' * 64}}}
    expected = {'environment': 'env', 'run_id': 'run', 'observation_session_id': 'session',
        'target_id': 'target', 'target_sha256': 'c' * 64,
        'runtime_policy_sha256': 'd' * 64, 'principal_sha256': 'e' * 64}
    check = SimpleNamespace(id='SUP-08')
    values = {'approved_code_revisions': ['9' * 40]}
    authority = object.__new__(SglangReuseACodeAuthority)
    authority.approval = {'approved_revisions': ['9' * 40]}
    authority.verify_capture = lambda **kwargs: None
    authority.snapshot = lambda: {'actual_worker_code_use_verified': False}
    authority.bind_plan = lambda plan, expected: None
    monkeypatch.setattr(sglang_reuse_a_code_collection, 'validate_session', lambda prepared: None)
    monkeypatch.setattr(sglang_reuse_a_code_collection, 'decode_key',
        lambda original: (prepared['session'], b'key', prepared['private_files']['input-path-sup08-key.json']['sha256']))
    monkeypatch.setattr('guard_sglang.native_a.sglang_reuse_a_live_target.checked_target_identity',
        lambda value, target: None)
    collector = SglangReuseACodeTrialCollector(prepared, check, values, expected=expected,
        image_sha256='f' * 64, send_case=lambda request: None, capture_native=lambda *args: None,
        verify_normal=None, private_session_original=b'private', code_authority=authority)
    assert collector.code_authority is authority
    assert collector.verify_normal is authority.verify_capture
    with pytest.raises(ValueError, match='SGLANG_CODE_COLLECTOR_DEPENDENCY_INVALID'):
        SglangReuseACodeTrialCollector(prepared, check, {}, expected=expected,
            image_sha256='f' * 64, send_case=lambda request: None,
            capture_native=lambda *args: None, verify_normal=lambda **kwargs: None,
            private_session_original=b'private', code_authority=authority)
    with pytest.raises(ValueError, match='SGLANG_CODE_COLLECTOR_DEPENDENCY_INVALID'):
        SglangReuseACodeTrialCollector(prepared, check, {}, expected=expected,
            image_sha256='f' * 64, send_case=lambda request: None,
            capture_native=lambda *args: None, verify_normal=lambda **kwargs: None,
            private_session_original=b'private', code_authority={})


def test_selected_loader_reads_both_pinned_originals_and_both_role_keys(tmp_path):
    approved = approval(); worker = record(approved, [case()])
    approval_path = tmp_path / 'approval.json'; approval_path.write_bytes(canonical_json(approved))
    record_path = tmp_path / 'worker.json'; record_path.write_bytes(canonical_json(worker))
    environ = {KEY_ENV['issuer']: KEYS['issuer'].decode(), KEY_ENV['worker']: KEYS['worker'].decode()}
    authority = load_code_authority(approval_path=str(approval_path),
        approval_sha256=sha256_hex(canonical_json(approved)), record_path=str(record_path),
        record_sha256=sha256_hex(canonical_json(worker)), environ=environ, now=NOW)
    authority.bind_plan(plan(), expected={})
    assert verify(authority) is not None
    from guard_sglang.provider import contribution
    selected = contribution().evidence_contract('sglang_owned_code_authority',
        approval_path=str(approval_path), approval_sha256=sha256_hex(canonical_json(approved)),
        record_path=str(record_path), record_sha256=sha256_hex(canonical_json(worker)),
        environ=environ, now=NOW)
    assert isinstance(selected, SglangReuseACodeAuthority)
    assert selected.worker_record_sha256 == authority.worker_record_sha256
    with pytest.raises(ValueError, match='SGLANG_CODE_AUTHORITY_KEY_REQUIRED'):
        load_code_authority(approval_path=str(approval_path),
            approval_sha256=sha256_hex(canonical_json(approved)), record_path=str(record_path),
            record_sha256=sha256_hex(canonical_json(worker)), environ={}, now=NOW)
