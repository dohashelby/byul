"""PLT-12 authority originals: absence, not-observed and refusal stay distinct."""
from copy import deepcopy
from datetime import datetime, timedelta, timezone
import os
from pathlib import Path

import pytest

from guard.core.judge import judge_plan
from guard.core.report import build_report
from guard.core.select import select
from guard.models import Evidence, canonical_json, load_pack, sha256_hex
from guard.store import Store
from guard.store.packs import put_pack
from guard_sglang.native_c.copy_action_authority import (
    prepare_approval, prepare_clock, prepare_enforcer, prepare_publisher,
    review_copy_action_authority)
from guard_sglang.native_c import copy_action_files
from guard_sglang.native_c.copy_action_files import (
    AUTHORITY_KEYS, AUTHORITY_ROLES, prepare_copy_action_file_inputs,
    selected_copy_action_file_factory)
from guard_sglang.native_c.copy_action_originals import (
    AUTHORITY_ARTIFACT, collect_copy_action_inputs, review_copy_action_report)
from guard_sglang.native_c.copy_inputs import prepare_copy_inputs
from test_native_c_copy_inputs import inputs
from tests.builders import ROOT, T0, policy

NOW = datetime.now(timezone.utc)
KEYS = {role: bytes([index]) * 32 for index, role in
        enumerate(('issuer', 'publisher', 'enforcer', 'clock'), 1)}


def fixture(version='0.5.23'):
    kw = inputs(version); env = kw['env']
    pack = load_pack(ROOT / 'packs/PACK-BASELINE'); check = pack.checks['PLT-12']
    pol = policy(pack.ref(), scope={'include': ['PLT-12']}, values=kw['policy'].values)
    kw['policy'] = pol; prepared = prepare_copy_inputs(**kw); plan = select(pack, [env], pol)
    copy = kw['copies'][0]
    actions = [('1', 'create', 'completed'), ('2', copy['required_action'], 'completed'),
               ('3', 'create', 'failed')]
    raws = [canonical_json({'schema': 'guard-owned-copy-action/1', 'operation_id': operation * 32,
        **{k: copy[k] for k in ('copy_id', 'generation', 'location_id', 'recipient_id')},
        'at': kw['validity_start'], 'action': action, 'outcome': outcome})
        for operation, action, outcome in actions]
    operations = [{'operation_id': operation * 32, 'action_sha256': sha256_hex(raw),
        'copy_id': copy['copy_id'], 'generation': copy['generation'],
        'location_id': copy['location_id'], 'recipient_id': copy['recipient_id'],
        'action': action, 'dispatched_at': kw['validity_start']}
        for (operation, action, outcome), raw in zip(actions, raws)]
    approval = prepare_approval(revision=1, version=version,
        environment_sha256=prepared['environment_ref']['sha256'],
        target_sha256=prepared['target_sha256'], inventory_sha256=prepared['inventory_sha256'],
        issuer_id='a' * 32, publisher_ids=['b' * 32], enforcer_ids=['c' * 32],
        clock_source_ids=['d' * 32], valid_from=(NOW - timedelta(minutes=5)).isoformat(),
        valid_until=(NOW + timedelta(minutes=55)).isoformat(), key=KEYS['issuer'])
    publisher = prepare_publisher(approval=approval, publisher_id='b' * 32,
        operations=operations, key=KEYS['publisher'])
    start_ns = int((NOW - timedelta(minutes=2)).timestamp() * 1_000_000_000)
    clock = prepare_clock(source_id='d' * 32, boot_sha256='e' * 64,
        samples=[{'wall_ns': start_ns, 'monotonic_ns': 100},
                 {'wall_ns': start_ns + 600 * 1_000_000_000, 'monotonic_ns': 600 * 1_000_000_000 + 100}],
        key=KEYS['clock'])
    observations = []
    for (operation, action, outcome), raw in zip(actions, raws):
        state = 'retained' if action == 'restrict' else 'absent' if action == copy['required_action'] else 'present'
        refused = outcome == 'failed'
        observations.append({'operation_id': operation * 32, 'action_sha256': sha256_hex(raw),
            'copy_id': copy['copy_id'], 'generation': copy['generation'],
            'location_id': copy['location_id'], 'recipient_id': copy['recipient_id'],
            'action': action, 'outcome': 'refused' if refused else outcome,
            'post_state': state,
            'refusal_policy_sha256': 'f' * 64 if refused else None,
            'refusal_reason_code': 'REUSE_DENIED' if refused else None,
            'observed_at_ns': 120, 'evidence_sha256': '9' * 64})
    enforcer = prepare_enforcer(approval=approval, publisher_manifest=publisher,
        clock_original=clock, enforcer_id='c' * 32, observations=observations, key=KEYS['enforcer'])
    return {'kw': kw, 'env': env, 'pack': pack, 'check': check, 'policy': pol,
            'prepared': prepared, 'plan': plan, 'copy': copy, 'raw': raws,
            'approval': approval, 'publisher': publisher, 'clock': clock,
            'enforcer': enforcer,
            'authority': {'approval': approval, 'publisher_manifest': publisher,
                          'enforcement_record': enforcer, 'clock_original': clock,
                          'keys': KEYS}}


def review(f, **updates):
    values = {**f['authority'], 'prepared': f['prepared'], 'raw_actions': f['raw'],
              'now': NOW}
    values.update(updates)
    return review_copy_action_authority(**values)


def test_provider_exposes_the_authority_preparation_and_review_contracts():
    from importlib import import_module
    from guard_sglang.provider import _OBSERVATION_CONTRACTS
    for name in ('sglang_owned_copy_action_approval', 'sglang_owned_copy_action_publisher',
                 'sglang_owned_copy_action_enforcer', 'sglang_owned_copy_action_clock',
                 'sglang_owned_copy_action_authority_review'):
        module, function = _OBSERVATION_CONTRACTS[name]
        assert callable(getattr(import_module(module, package='guard_sglang'), function))


def test_valid_authority_joins_gates_and_keeps_absence_and_refusal_facts():
    f = fixture(); joined = review(f)
    assert all(joined['gates'].values())
    assert joined['actual_issuer_verified'] and joined['producer_authenticated']
    assert joined['independent_clock_verified']
    assert joined['actual_treatment_or_reuse_enforcement_verified']
    assert joined['copy_missing'] == [] and joined['copy_conflicts'] == []
    states = [row['state'] for row in joined['absence_facts']]
    assert 'absent' in states and 'present' in states
    assert [row['state'] for row in joined['refusal_facts']] == ['completed', 'completed', 'refused']
    assert joined['refusal_facts'][-1]['policy_sha256'] == 'f' * 64
    assert joined['whole_check_verified'] is False


def test_not_observed_absence_is_not_absence_and_blocks_scope():
    f = fixture()
    enforcer = deepcopy(f['enforcer'])
    enforcer['observations'][1]['post_state'] = 'not_observed'
    enforcer = prepare_enforcer(approval=f['approval'], publisher_manifest=f['publisher'],
        clock_original=f['clock'], enforcer_id='c' * 32, observations=enforcer['observations'],
        key=KEYS['enforcer'])
    joined = review(f, enforcement_record=enforcer)
    reasons = [row['reason'] for row in joined['copy_missing']]
    assert 'copy_absence_not_observed' in reasons
    assert joined['gates']['copy_treatment_verified'] is False
    assert joined['gates']['copy_scope_complete'] is False
    assert joined['absence_facts'][1]['state'] == 'not_observed'


def test_action_failure_without_an_enforcer_refusal_is_not_a_refusal():
    f = fixture()
    enforcer = deepcopy(f['enforcer'])
    enforcer['observations'][2].update(outcome='failed', post_state='present',
        refusal_policy_sha256=None, refusal_reason_code=None)
    enforcer = prepare_enforcer(approval=f['approval'], publisher_manifest=f['publisher'],
        clock_original=f['clock'], enforcer_id='c' * 32, observations=enforcer['observations'],
        key=KEYS['enforcer'])
    joined = review(f, enforcement_record=enforcer)
    assert any(row['reason'] == 'copy_reuse_refusal_not_observed' for row in joined['copy_missing'])
    assert joined['gates']['copy_reuse_enforcer_verified'] is False
    assert joined['refusal_facts'][-1]['state'] == 'failed'


def test_enforcer_completed_reuse_is_a_conflict_even_when_the_action_claims_failure():
    f = fixture()
    enforcer = deepcopy(f['enforcer'])
    enforcer['observations'][2].update(outcome='completed', post_state='present',
        refusal_policy_sha256=None, refusal_reason_code=None)
    enforcer = prepare_enforcer(approval=f['approval'], publisher_manifest=f['publisher'],
        clock_original=f['clock'], enforcer_id='c' * 32, observations=enforcer['observations'],
        key=KEYS['enforcer'])
    joined = review(f, enforcement_record=enforcer)
    assert any(row['reason'] == 'copy_reuse_attempt_completed' for row in joined['copy_conflicts'])
    assert joined['gates']['copy_reuse_enforcer_verified'] is False
    assert joined['gates']['copy_scope_complete'] is False


def test_tampered_approval_or_shared_role_keys_are_rejected():
    f = fixture(); changed = deepcopy(f['approval']); changed['revision'] = 2
    with pytest.raises(ValueError, match='C_COPY_AUTHORITY_'):
        review(f, approval=changed)
    with pytest.raises(ValueError, match='C_COPY_AUTHORITY_KEY_ROLES_NOT_DISTINCT'):
        review(f, keys={role: KEYS['issuer'] for role in KEYS})


def test_replay_without_keys_rechecks_bindings_but_marks_signature_unreverified():
    f = fixture(); joined = review(f)
    replayed = review(f, keys=None, expected=joined)
    assert replayed['signature_reverified'] is False
    assert replayed['signed_at_run'] is True
    assert replayed['gates'] == joined['gates']
    assert replayed['copy_missing'] == joined['copy_missing']


def test_selected_factory_reads_only_explicit_authority_refs_and_runtime_keys(tmp_path, monkeypatch):
    f = fixture()
    refs = {role: {'path': str(tmp_path / role), 'sha256': '1' * 64} for role in AUTHORITY_ROLES}
    config = {'profile': copy_action_files.PROFILE,
        'policy': {'path': str(tmp_path / 'policy.json'), 'sha256': '2' * 64},
        'selected_plan': {'path': str(tmp_path / 'plan.json'), 'sha256': '3' * 64},
        'prepared': {'path': str(tmp_path / 'prepared.json'), 'sha256': '4' * 64},
        'actions': [], 'owner_uid': 0, 'attempt_id': 'EXAMPLE-authority-wiring',
        'target_sha256': f['kw']['target_sha256'], 'authority': refs}
    environ = {AUTHORITY_KEYS[role]: value.decode() for role, value in f['authority']['keys'].items()}
    executor = selected_copy_action_file_factory({'required_event_record': config,
        '_runtime_environ': environ})
    assert executor.authority_available

    def read(ref, owner_uid, limit=65536):
        role = Path(ref['path']).name
        raw = canonical_json(f['authority'][role])
        return raw, {'read_state': 'READ_OK_VALID_ACTION', 'path_sha256': '5' * 64,
            'original_sha256': sha256_hex(raw), 'original_bytes': len(raw),
            'file_identity': None, 'owner_uid': owner_uid, 'file_mode': 0o600,
            'process': None, 'clock': None}

    monkeypatch.setattr(copy_action_files, '_read', read)
    authority, packet = executor._authority_inputs()
    assert set(authority) == {*AUTHORITY_ROLES, 'keys'}
    assert [row['role'] for row in packet['rows']] == list(AUTHORITY_ROLES)
    assert all(row['read_state'] == 'READ_OK_VALID_AUTHORITY' for row in packet['rows'])

    without_keys = selected_copy_action_file_factory({'required_event_record': config})
    monkeypatch.setattr(copy_action_files, '_read', read)
    with pytest.raises(ValueError, match='C_COPY_ACTION_AUTHORITY_KEY_REQUIRED'):
        without_keys._authority_inputs()

    def missing(ref, owner_uid, limit=65536):
        row = {'read_state': 'SOURCE_NOT_PUBLISHED', 'path_sha256': '5' * 64,
            'original_sha256': None, 'original_bytes': None, 'file_identity': None,
            'owner_uid': owner_uid, 'file_mode': None, 'process': None, 'clock': None}
        return None, row

    monkeypatch.setattr(copy_action_files, '_read', missing)
    authority, packet = executor._authority_inputs()
    assert authority is None
    assert all(row['read_state'] == 'SOURCE_NOT_PUBLISHED' for row in packet['rows'])


@pytest.mark.skipif(os.name != 'posix', reason='selected reader needs POSIX owner/mode and /proc clocks')
def test_selected_file_reader_consumes_authority_originals_on_posix(tmp_path):
    f = fixture(); attempt = 'EXAMPLE-copy-authority-files'
    originals = tmp_path / 'originals'; originals.mkdir(mode=0o700)
    refs = {}
    for role in AUTHORITY_ROLES:
        raw = canonical_json(f['authority'][role])
        path = originals / (role + '.json'); path.write_bytes(raw); path.chmod(0o600)
        refs[role] = {'path': str(path), 'sha256': sha256_hex(raw)}
    actions = []
    for raw in f['raw']:
        operation = __import__('json').loads(raw)['operation_id']
        path = originals / ('copy-action-' + operation + '.json')
        path.write_bytes(raw); path.chmod(0o600)
        actions.append({'path': str(path), 'sha256': sha256_hex(raw)})
    ready = prepare_copy_action_file_inputs(check=f['check'], env=f['env'], policy=f['policy'],
        plan=f['plan'], attempt_id=attempt, target_sha256=f['kw']['target_sha256'],
        prepared=f['prepared'], actions=actions, owner_uid=os.geteuid(),
        workdir=tmp_path / 'inputs', authority=refs)
    environ = {AUTHORITY_KEYS[role]: value.decode() for role, value in f['authority']['keys'].items()}
    executor = selected_copy_action_file_factory({'required_event_record': ready['config'],
        '_runtime_environ': environ})
    draft = executor.run(f['check'], f['env'], f['policy'].values['PLT-12'], None, tmp_path / 'capture')
    receipt = next(item.path for item in draft.artifacts if item.name == copy_action_files.ARTIFACT)
    packet = __import__('json').loads(receipt.read_bytes())
    assert packet['authority']['original_sha256']
    assert packet['actual_issuer_verified'] is True
    assert packet['action_writer_authenticated'] is True
    assert packet['independent_clock_calibrated'] is True
    assert packet['actual_treatment_verified'] is True
    store = Store(tmp_path / 'store'); put_pack(store, f['pack'].path)
    for obj in (f['env'], f['policy'], f['plan']): store.put(obj)
    artifacts = []
    for item in draft.artifacts:
        blob = store.put_artifact(item.path.read_bytes())
        artifacts.append({'name': item.name, 'path': blob.path, 'sha256': blob.sha256,
                          'bytes': blob.bytes, 'collected_at': T0, 'collector': item.collector})
    evidence = Evidence(id='EVD-EXAMPLE-copy-authority-files', created_at=T0, data_origin='EXAMPLE',
        plan=f['plan'].ref(), check_id=f['check'].id, side='single', environment=f['env'].ref(),
        execution={'status': draft.status, 'attempt_id': attempt}, normal_control=draft.normal_control,
        challenges=draft.challenges, observations=draft.observations, artifacts=artifacts).seal()
    store.put(evidence); result, = judge_plan(store, f['pack'], f['plan'], as_of=T0, attempt_id=attempt)
    report = build_report(store, f['pack'], f['plan'], as_of=T0, attempt_id=attempt); store.put(report)
    reviewed = review_copy_action_file_report(store, report.ref(), evidence.ref())
    assert reviewed['original_security_verdict'] == result.verdicts.security.value != 'PASS'
    assert reviewed['all_selected_authority_files_read'] is True
    assert reviewed['authority_signature_reverified_offline'] is False
    assert reviewed['independent_clock_verified'] is True
    assert reviewed['whole_check_verified'] is False


def test_selected_action_originals_and_report_include_the_authority_join(tmp_path):
    f = fixture(); attempt = 'EXAMPLE-copy-authority'
    draft = collect_copy_action_inputs(check=f['check'], env=f['env'], policy=f['policy'],
        plan=f['plan'], attempt_id=attempt, target_sha256=f['kw']['target_sha256'],
        prepared=f['prepared'], raw_actions=f['raw'], workdir=tmp_path / 'capture',
        authority=f['authority'])
    assert [artifact.name for artifact in draft.artifacts] == [
        'sglang-copy-action-input-originals.json', AUTHORITY_ARTIFACT]
    gates = {key: value.value for key, value in draft.observations.items() if key.startswith('copy_')}
    assert gates['copy_issuer_verified'] is True and gates['copy_scope_complete'] is True
    store = Store(tmp_path / 'store'); put_pack(store, f['pack'].path)
    for obj in (f['env'], f['policy'], f['plan']): store.put(obj)
    artifacts = []
    for item in draft.artifacts:
        blob = store.put_artifact(item.path.read_bytes())
        artifacts.append({'name': item.name, 'path': blob.path, 'sha256': blob.sha256,
                          'bytes': blob.bytes, 'collected_at': T0, 'collector': item.collector})
    evidence = Evidence(id='EVD-EXAMPLE-copy-authority', created_at=T0, data_origin='EXAMPLE',
        plan=f['plan'].ref(), check_id=f['check'].id, side='single', environment=f['env'].ref(),
        execution={'status': draft.status, 'attempt_id': attempt}, normal_control=draft.normal_control,
        challenges=draft.challenges, observations=draft.observations, artifacts=artifacts).seal()
    store.put(evidence); result, = judge_plan(store, f['pack'], f['plan'], as_of=T0, attempt_id=attempt)
    report = build_report(store, f['pack'], f['plan'], as_of=T0, attempt_id=attempt); store.put(report)
    reviewed = review_copy_action_report(store, report.ref(), evidence.ref())
    assert reviewed['original_security_verdict'] == result.verdicts.security.value != 'PASS'
    assert reviewed['actual_issuer_verified'] and reviewed['producer_authenticated']
    assert reviewed['actual_treatment_or_reuse_enforcement_verified']
    assert reviewed['independent_clock_verified']
    assert reviewed['authority_signature_reverified_offline'] is False
    assert reviewed['whole_check_verified'] is False
    assert reviewed['action_input_review']['authority_review']['gates']['copy_scope_complete'] is True
