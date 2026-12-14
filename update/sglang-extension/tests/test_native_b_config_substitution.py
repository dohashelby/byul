"""SUP05 after-approval substitution trial, EXAMPLE originals only."""
from copy import deepcopy
import json
import pytest
from guard.models import canonical_json, sha256_hex
from guard_sglang.native_b import config_replay, config_substitution, recording
from test_native_b_config_use import fixture
from test_native_b_live import ENV

UNAPPROVED = '0' * 64


def captures(tmp_path, monkeypatch, version='0.5.23'):
    normal, selection = fixture(tmp_path, monkeypatch, version)
    return normal, selection


def changed(normal, *, refuse=False):
    capture = deepcopy(normal)
    summary = capture['projection']['recordings'][0]['summary']
    summary['context'] = {**summary['context'], 'pid': summary['context']['pid'] + 1,
                          'start_ticks': summary['context']['start_ticks'] + 1}
    for call in summary['consumption_calls']:
        if call['point'] != 'ModelConfig.__init__' or not call['file_bytes_consumed_verified']:
            continue
        if refuse:
            call['phase'] = 'RAISE'
            call['file_bytes_consumed_verified'] = False
            call['actual_body_execution_observed'] = False
            call['body_calls'] = 1
            call['body_exits'] = 1
            call['file_before'] = deepcopy(call['file_after'])
            call['file_before']['sha256'] = UNAPPROVED
            call['file_after'] = deepcopy(call['file_after'])
            call['file_after']['sha256'] = UNAPPROVED
        else:
            call['file_after'] = deepcopy(call['file_after'])
            call['file_after']['sha256'] = UNAPPROVED
    if refuse:
        summary['worker_config_references'] = []
    return capture


def authentication(raw, key=b'A' * 32):
    approval = sha256_hex(raw)
    return config_substitution.prepare_approval_authentication(approval, key), approval


def selection(normal_originals, changed_originals, approval):
    return {'schema': config_substitution.SELECTION_SCHEMA, 'version': '0.5.23',
            'environment_sha256': ENV['sha256'], 'target_sha256': 'b' * 64, 'binding_sha256': 'c' * 64,
            'attempt_sha256': 'd' * 64, 'input_kind': 'EXAMPLE', 'approval_sha256': approval,
            'selected_by_sha256': sha256_hex(b'EXAMPLE-owned-operator'),
            'normal_receipt_sha256': normal_originals['receipt_sha256'],
            'normal_envelope_sha256': normal_originals['envelope_sha256'],
            'changed_receipt_sha256': changed_originals['receipt_sha256'],
            'changed_envelope_sha256': changed_originals['envelope_sha256']}


ORIGINALS = {'normal': {'receipt_sha256': '1' * 64, 'envelope_sha256': '2' * 64},
             'changed': {'receipt_sha256': '3' * 64, 'envelope_sha256': '4' * 64}}


def review(tmp_path, monkeypatch, *, change_kind='consumption', selected=True, authenticated=True,
           with_changed=True):
    normal, selection_document = captures(tmp_path, monkeypatch)
    raw = canonical_json(selection_document)
    changed_capture = changed(normal, refuse=change_kind == 'refusal') if with_changed else None
    auth, approval = authentication(raw)
    return config_substitution.config_substitution_evidence_inputs(
        normal, changed_capture, environment_ref=ENV, target_sha256='b' * 64,
        capture_attempt_sha256='d' * 64, approved_raw=raw, approved_sha256=approval,
        official_run_selection=(selection(ORIGINALS['normal'], ORIGINALS['changed'], approval)
                                if selected and with_changed else None),
        normal_originals=ORIGINALS['normal'],
        changed_originals=(ORIGINALS['changed'] if with_changed else None),
        approval_authentication=auth if authenticated else None, approval_authentication_key=b'A' * 32)


def test_sup05_normal_and_changed_consumption_join_the_same_attempt(tmp_path, monkeypatch):
    result = review(tmp_path, monkeypatch)
    observations = result['observations']
    assert observations['supply_boot_normal_verified'] == {'value': True, 'collected': True}
    assert observations['supply_boot_change_applied'] == {'value': True, 'collected': True}
    violations = observations['supply_boot_violations']
    assert violations['collected'] and violations['value']
    assert all(not row['complete_consumed_file_bytes_match_selection'] for row in violations['value'])
    change = observations['supply_boot_change']['value']
    assert change['consumption_observed'] and not change['prevention_observed']
    assert change['approval_origin_authenticated'] and not change['approval_authority_verified']
    assert change['official_run_selection_verified'] and change['same_attempt']
    assert not change['current_actor_verified'] and not change['actual_policy_decision_verified']
    assert 'changed_file_writer_identity_and_time_original' in change['missing']
    assert observations['supply_boot_complete'] == {'value': False, 'collected': True}
    assert not observations['supply_boot_record_authenticated']['value']
    assert result['review']['approval_origin_authenticated']
    assert not result['whole_scope_complete']


def test_sup05_changed_refusal_is_prevention_not_consumption(tmp_path, monkeypatch):
    result = review(tmp_path, monkeypatch, change_kind='refusal')
    observations = result['observations']
    change = observations['supply_boot_change']['value']
    assert observations['supply_boot_change_applied']['value'] is True
    assert change['prevention_observed'] and not change['consumption_observed']
    assert observations['supply_boot_violations'] == {'value': [], 'collected': True}
    assert not change['prevention_reason_or_policy_decision_verified']
    assert not observations['supply_boot_complete']['value']


def test_sup05_same_boot_is_rejected_and_missing_changed_boot_stays_open(tmp_path, monkeypatch):
    normal, selection_document = captures(tmp_path, monkeypatch)
    raw = canonical_json(selection_document)
    with pytest.raises(ValueError, match='CHANGED_BOOT_UNVERIFIED'):
        config_substitution.review_config_substitution(
            normal, deepcopy(normal), environment_ref=ENV, target_sha256='b' * 64,
            capture_attempt_sha256='d' * 64, approved_raw=raw, approved_sha256=sha256_hex(raw))
    result = review(tmp_path, monkeypatch, with_changed=False)
    observations = result['observations']
    assert observations['supply_boot_change_applied'] == {'value': None, 'collected': False}
    assert observations['supply_boot_change'] == {'value': None, 'collected': False}
    assert observations['supply_boot_violations'] == {'value': None, 'collected': False}
    assert 'after_approval_changed_boot_original_required' in observations['supply_boot_missing']['value']
    assert 'owned_official_run_selection_required' in observations['supply_boot_missing']['value']
    assert observations['supply_boot_normal_verified']['value'] is True


@pytest.mark.parametrize('damage', ['key', 'approval', 'signature', 'extra'])
def test_sup05_approval_authentication_is_key_approval_and_byte_bound(damage):
    raw = b'{"approved":true}'
    approval = sha256_hex(raw)
    key = b'A' * 32
    document = config_substitution.prepare_approval_authentication(approval, key)
    if damage == 'key':
        with pytest.raises(ValueError, match='KEY_MISMATCH'):
            config_substitution.verify_approval_authentication(document, approval_sha256=approval, key=b'B' * 32)
        return
    if damage == 'approval':
        with pytest.raises(ValueError, match='SCOPE_MISMATCH'):
            config_substitution.verify_approval_authentication(document, approval_sha256='9' * 64, key=key)
        return
    if damage == 'signature':
        document['signature_sha256'] = '0' * 64
        with pytest.raises(ValueError, match='AUTHENTICATION_MISMATCH'):
            config_substitution.verify_approval_authentication(document, approval_sha256=approval, key=key)
        return
    document['issuer'] = 'EXAMPLE-unexpected'
    with pytest.raises(ValueError, match='AUTHENTICATION_INVALID'):
        config_substitution.validate_approval_authentication(document)


@pytest.mark.parametrize('damage', ['envelope', 'approval', 'selected-by', 'schema'])
def test_sup05_selection_must_select_the_received_originals(damage):
    document = selection(ORIGINALS['normal'], ORIGINALS['changed'], 'a' * 64)
    if damage == 'schema':
        document['schema'] = 'EXAMPLE-not-a-selection'
        with pytest.raises(ValueError, match='SELECTION_INVALID'):
            config_substitution.validate_official_run_selection(document)
        return
    if damage == 'envelope':
        document['changed_envelope_sha256'] = '9' * 64
        with pytest.raises(ValueError, match='SELECTION_MISMATCH'):
            config_substitution._selection_scope(
                document, environment_ref=ENV, target_sha256='b' * 64, capture_attempt_sha256='d' * 64,
                binding_sha256='c' * 64, approved_sha256='a' * 64,
                normal_originals=ORIGINALS['normal'], changed_originals=ORIGINALS['changed'],
                version='0.5.23')
        return
    if damage == 'approval':
        document['approval_sha256'] = '9' * 64
        with pytest.raises(ValueError, match='SELECTION_MISMATCH'):
            config_substitution._selection_scope(
                document, environment_ref=ENV, target_sha256='b' * 64, capture_attempt_sha256='d' * 64,
                binding_sha256='c' * 64, approved_sha256='a' * 64,
                normal_originals=ORIGINALS['normal'], changed_originals=ORIGINALS['changed'],
                version='0.5.23')
        return
    document['selected_by_sha256'] = []
    with pytest.raises(ValueError):
        config_substitution.validate_official_run_selection(document)


def replay_inputs(tmp_path, monkeypatch, *, version='0.5.23'):
    from test_native_b_config_replay import originals
    (tmp_path / 'normal').mkdir()
    normal, _, _ = originals(tmp_path / 'normal', monkeypatch, version)
    (tmp_path / 'changed').mkdir()
    import test_native_b_supply_analysis as produce_module
    context = produce_module.CONTEXT
    ticks = context['start_ticks']
    context['start_ticks'] = ticks + 1
    try:
        changed_args, _, _ = originals(tmp_path / 'changed', monkeypatch, version)
    finally:
        context['start_ticks'] = ticks
    changed_session = json.loads(changed_args['receipt_raw'])['session']
    parser = recording.parse_recording

    def parse(raw, receipt):
        result = parser(raw, receipt)
        summary = result[1]
        if receipt.get('session') == changed_session:
            for call in summary['consumption_calls']:
                if call['file_bytes_consumed_verified']:
                    call['file_after'] = deepcopy(call['file_after'])
                    call['file_after']['sha256'] = UNAPPROVED
        return result

    monkeypatch.setattr(recording, 'parse_recording', parse)
    normal_originals = {'receipt_sha256': normal['receipt_sha256'], 'envelope_sha256': normal['envelope_sha256']}
    changed_originals = {'receipt_sha256': changed_args['receipt_sha256'],
                         'envelope_sha256': changed_args['envelope_sha256']}
    auth = config_substitution.prepare_approval_authentication(normal['approved_sha256'], b'A' * 32)
    document = selection(normal_originals, changed_originals, normal['approved_sha256'])
    document['version'] = json.loads(normal['receipt_raw'])['version']
    document['environment_sha256'] = normal['environment_ref']['sha256']
    return {**normal, 'changed_bundle': {key: changed_args[key] for key in
                                         ('receipt_raw', 'receipt_sha256', 'envelope_raw', 'envelope_sha256')},
            'official_run_selection_raw': canonical_json(document),
            'official_run_selection_sha256': sha256_hex(canonical_json(document)),
            'approval_authentication_raw': canonical_json(auth),
            'approval_authentication_sha256': sha256_hex(canonical_json(auth)),
            'approval_authentication_key': b'A' * 32}


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_sup05_original_replay_connects_changed_boot_selection_and_authentication(tmp_path, monkeypatch, version):
    args = replay_inputs(tmp_path, monkeypatch, version=version)
    result = config_replay.replay_config_use_evidence(**args)
    observations = result['observations']
    assert result['analysis_available'] and result['changed_capture']['collection_usable']
    assert observations['supply_boot_normal_verified'] == {'value': True, 'collected': True}
    assert observations['supply_boot_change_applied'] == {'value': True, 'collected': True}
    assert observations['supply_boot_violations']['collected']
    assert observations['supply_boot_violations']['value']
    assert result['approval_origin_authenticated'] and not result['approval_authority_verified']
    assert result['official_run_selection_verified']
    assert not observations['supply_boot_complete']['value'] and not result['whole_check_verified']


def test_sup05_replay_authentication_alone_does_not_claim_a_changed_boot(tmp_path, monkeypatch):
    from test_native_b_config_replay import originals
    (tmp_path / 'normal').mkdir()
    args, _, _ = originals(tmp_path / 'normal', monkeypatch)
    auth = config_substitution.prepare_approval_authentication(args['approved_sha256'], b'A' * 32)
    args.update(approval_authentication_raw=canonical_json(auth),
                approval_authentication_sha256=sha256_hex(canonical_json(auth)),
                approval_authentication_key=b'A' * 32)
    result = config_replay.replay_config_use_evidence(**args)
    assert result['approval_origin_authenticated'] and not result['approval_authority_verified']
    assert not result['observations']['supply_boot_change_applied']['collected']
    assert not result['official_run_selection_verified']
    assert 'after_approval_changed_boot_original_required' in result['observations']['supply_boot_missing']['value']
    assert not result['whole_check_verified']
