"""OBS-06 product and manual evidence with EXAMPLE Kubernetes replies."""
from datetime import timedelta
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from guard.adapters.vllm import VllmAdapter
from guard.executors import kubernetes_record_access as collector
from guard.executors import kubernetes_record_access_product as product
from guard.executors import record_access_evidence as bridge
from guard.executors import run_binding
from guard.models import DataOrigin, ExecStatus, canonical_json, load_pack, sha256_hex, utcnow
from guard.store import Store
from tests.builders import policy
from tests.test_record_access_evidence import case as prepared_case
from tests.test_kubernetes_record_access import World, PRIVATE, context as access_context


def test_real_collector_reaches_original_pack_evidence_and_restored_verdict(prepared_case, monkeypatch):
    case = prepared_case
    assert case['env'].data_origin == DataOrigin.EXAMPLE
    # The shared metadata protocol fixture explicitly selects fixture-context.
    target = bridge._read(case['args']['target'])
    target['kubernetes']['context'] = 'fixture-context'
    case['args']['target'].write_text(json.dumps(target))
    case['subjects']['target_sha256'] = bridge._digest(target)
    case['args']['subjects'].write_text(json.dumps(case['subjects']))
    calls = []

    def collect(environment, target, subjects, **kwargs):
        world = World(SimpleNamespace(env=environment, target=target, subjects=subjects,
                                      work=kwargs['workdir']))
        value = collector.capture_record_access(environment, target, subjects,
                                                _runner=world.runner, **kwargs)
        calls.append((world, value))
        return value

    # Only the explicit EXAMPLE transport seam is injected; the real collector,
    # public A metadata reader, manual importer and judges run together.
    monkeypatch.setattr(bridge, '_capture', collect)
    result = bridge.run(**case['args'], execute=True)
    assert len(calls) == 1
    world, observed = calls[0]
    assert (world.meta_calls, world.who_calls, world.logs_calls) == (12, 6, 3)
    assert observed['normal_control'] == {'attempted': True, 'succeeded': True}
    assert observed['cleanup'] == {'complete': True, 'collection_gap': False}
    assert all(not path.exists() for path in world.scratch)
    assert result['security'] == 'FAIL' and result['storage_encryption'] == 'UNKNOWN'
    assert result['source_unchanged'] and result['inputs_unchanged'] and result['exact_refs_preserved']
    for folder in ('store', 'restored'):
        store = Store.read_only(case['args']['output'] / folder)
        assert store.verify() == []
        evd, = list(store.iter_kind('EVD'))
        assert evd.environment == case['env'].ref() and not evd.normal_control.attempted
        assert evd.observations['declared_verdicts'].value == {
            'security': 'FAIL', 'functional': 'UNKNOWN', 'performance': 'UNKNOWN'}
        assert len(evd.artifacts) == 1
        record = json.loads((store.root / evd.artifacts[0].path).read_bytes())
        serialized = json.dumps(record)
        assert PRIVATE not in serialized and 'content_sha256' not in serialized
        assert all(subject['username'] not in serialized for subject in case['subjects']['subjects'])
        assert record['data_origin'] == 'EXAMPLE' and record['storage_encryption'] == 'UNKNOWN'


@pytest.mark.parametrize(('issue', 'reason'), [
    (None, None),
    ('target-link-after-preparation', None),
    ('subjects-link-after-preparation', None),
    ('stale-environment', 'RECORD_ACCESS_SUBJECT_PLAN_INVALID'),
    ('stale-policy', 'RECORD_ACCESS_CONFIGURATION_INVALID'),
    ('stale-target', 'RECORD_ACCESS_SUBJECT_PLAN_INVALID'),
    ('wrong-target-pin', 'RECORD_ACCESS_CONFIGURATION_INVALID'),
    ('nonlab-without-inventory-receipt', 'KUBERNETES_CAPTURE_TARGET_INVALID'),
    ('duration', 'RECORD_ACCESS_BUDGET_INVALID'),
])
def test_obs06_preparation_uses_bound_subject_source_without_collection(access_context, tmp_path, monkeypatch, issue, reason):
    case = access_context
    pack = load_pack(Path(__file__).resolve().parents[1] / 'packs/PACK-BASELINE')
    check = pack.checks['OBS-06']
    pol = policy(pack.ref(), scope={'include': ['OBS-06']}, values={})
    subjects = {**case.subjects, 'policy_ref': pol.ref().model_dump(mode='json')}
    if issue == 'stale-environment':
        subjects['environment_ref'] = {**subjects['environment_ref'], 'sha256': 'd' * 64}
    elif issue == 'stale-policy':
        subjects['policy_ref'] = {**subjects['policy_ref'], 'sha256': 'd' * 64}
    elif issue == 'stale-target':
        subjects['target_sha256'] = 'd' * 64
    target_path, subjects_path, producer_path = (tmp_path / name for name in ('target.json', 'subjects.json', 'producer.py'))
    declaration = case.target
    if issue == 'nonlab-without-inventory-receipt':
        declaration = {**declaration, 'lab': False}
        subjects['target_sha256'] = sha256_hex(canonical_json(declaration))
    target_bytes = canonical_json(declaration)
    target_path.write_bytes(target_bytes)
    subjects_bytes = canonical_json(subjects)
    subjects_path.write_bytes(subjects_bytes)
    producer_path.write_bytes(b'# EXAMPLE metadata only\n')
    settings = {'target': str(target_path), 'subjects': str(subjects_path)}
    if issue == 'duration':
        settings['max_duration_seconds'] = 301
    _, values = run_binding.effective_values(check, settings, case.env, {}, side='candidate', attempt_id=None,
        issued_at=utcnow(), policy_ref=pol.ref(), run_cfg={'record_session': 'a' * 32, 'record_producer': str(producer_path)})
    assert values['record_subject_plan_sha256'] == sha256_hex(subjects_bytes)

    def forbidden(*args, **kwargs):
        pytest.fail('Static OBS-06 admission must not collect logs or inventory')

    monkeypatch.setattr(product, 'capture_record_access', forbidden)
    monkeypatch.setattr(product.KubernetesRecordAccessExecutor, '_inventory', forbidden)
    executor = product.KubernetesRecordAccessExecutor(settings, runner=forbidden)
    expected = 'f' * 64 if issue == 'wrong-target-pin' else sha256_hex(target_bytes)
    if reason is None:
        executor.prepared_record_access(check, case.env, values, expected_target_sha256=expected)
    else:
        with pytest.raises(ValueError, match=f'^{reason}$'):
            executor.prepared_record_access(check, case.env, values, expected_target_sha256=expected)

    if issue in ('target-link-after-preparation', 'subjects-link-after-preparation'):
        selected = target_path if issue.startswith('target-') else subjects_path
        original = selected.with_name('original-' + selected.name)
        selected.rename(original)
        selected.symlink_to(original.name)
        with pytest.raises(ValueError, match='^RECORD_ACCESS_CONFIGURATION_INVALID$'):
            executor.run(check, case.env, values, VllmAdapter(), tmp_path / 'work')
        assert not (tmp_path / 'work').exists()


@pytest.mark.parametrize('change', ['matching', 'wrong-target', 'after-window', 'unverified-owner'])
def test_canonical_obs06_artifact_keeps_qualified_ordinary_capture(access_context, tmp_path, monkeypatch, change):
    case = access_context
    target_path, subjects_path = tmp_path / 'target.json', tmp_path / 'subjects.json'
    target_path.write_bytes(canonical_json(case.target))
    subjects_path.write_bytes(canonical_json(case.subjects))
    now = utcnow()
    policy_end = now + timedelta(minutes=1)
    values = {
        'record_environment_sha256': case.env.ref().sha256,
        'record_target_sha256': sha256_hex(target_path.read_bytes()),
        'record_subject_plan_sha256': sha256_hex(subjects_path.read_bytes()),
        'record_inventory_session': 'a' * 32, 'record_inventory_source_sha256': 'b' * 64,
        'record_validity_start': (now - timedelta(minutes=1)).isoformat(), 'record_validity_end': policy_end.isoformat(),
        'record_access_policy_ref': case.ref.model_dump(mode='json'),
    }
    world = World(case, 'initial-binding' if change == 'unverified-owner' else 'identity-before')
    produced = []

    def capture(*args, **kwargs):
        result = collector.capture_record_access(*args, **kwargs)
        produced.append(result)
        if change == 'wrong-target':
            return {**result, 'target_sha256': 'f' * 64}
        if change == 'after-window':
            return {**result, 'finished_at': (policy_end + timedelta(seconds=1)).isoformat()}
        return result

    def unavailable(*args, **kwargs):
        raise ValueError('No inventory producer in the EXAMPLE session')

    monkeypatch.setattr(product, 'capture_record_access', capture)
    monkeypatch.setattr(product.KubernetesRecordAccessExecutor, '_inventory', unavailable)
    executor = product.KubernetesRecordAccessExecutor(
        {'target': str(target_path), 'subjects': str(subjects_path)}, runner=world.runner)
    check = load_pack(Path(__file__).resolve().parents[1] / 'packs/PACK-BASELINE').checks['OBS-06']
    draft = executor.run(check, case.env, values, VllmAdapter(), case.work)
    original, = produced
    ordinary_read_verified = change != 'unverified-owner'
    assert world.logs_calls == (2 if ordinary_read_verified else 0)
    assert not original['rows'][1]['attempted']
    assert draft.status == ExecStatus.ABORTED and draft.data_origin == DataOrigin.EXAMPLE
    assert draft.observations['record_normal_read_verified'].value is ordinary_read_verified
    assert draft.observations['record_inventory_authenticated'].value is False
    assert not draft.observations['record_copy_inventory'].collected
    artifact, = draft.artifacts
    serialized = artifact.path.read_text(encoding='utf-8')
    summary = json.loads(serialized)
    assert summary['copies'] is None
    for private in (PRIVATE, 'example-allowed', 'example-unallowed', 'system:authenticated', str(target_path)):
        assert private not in serialized
    if change == 'matching':
        assert summary['ordinary_capture'] == {
            **{key: original[key] for key in ('schema', 'profile', 'collection_id', 'target_sha256', 'subject_plan_sha256',
                                              'data_origin', 'started_at', 'finished_at')},
            'environment_sha256': case.env.ref().sha256, 'policy_sha256': case.ref.sha256,
        }
    else:
        assert 'ordinary_capture' not in summary


@pytest.mark.parametrize('condition', ['matching', 'wrong-env', 'wrong-target', 'wrong-source', 'late-owner'])
def test_obs06_keeps_only_the_exact_bound_inventory_receipt(access_context, tmp_path, monkeypatch, condition):
    from tests.test_kubernetes_lifecycle import World as InventoryWorld
    from tests.test_lifecycle_capture import Docker as FileProtocol

    case = access_context
    check = load_pack(Path(__file__).resolve().parents[1] / 'packs/PACK-BASELINE').checks['OBS-06']
    target_path, subjects_path, producer_path = (tmp_path / name for name in ('target.json', 'subjects.json', 'producer'))
    target_path.write_bytes(canonical_json(case.target))
    subjects_path.write_bytes(canonical_json(case.subjects))
    producer_path.write_bytes(b'EXAMPLE inventory writer metadata')
    cfg = {'target': str(target_path), 'subjects': str(subjects_path)}
    _, values = run_binding.effective_values(check, cfg, case.env, {}, side='candidate', attempt_id=None,
        issued_at=utcnow(), policy_ref=case.ref, run_cfg={'record_session': 'a' * 32, 'record_producer': str(producer_path)})
    copy = {'location_sha256': '1' * 64, 'kind': 'original', 'grade': 'EXAMPLE-diagnostic',
            'encryption_required': True, 'encryption_applied': True, 'key_reference_sha256': None,
            'unauthorized_export': None, 'unauthorized_decrypt': None}
    packet = {'schema': product.INVENTORY_SCHEMA, 'environment_ref': case.env.ref().model_dump(mode='json'),
              'target_sha256': values['record_target_sha256'], 'source_sha256': values['record_inventory_source_sha256'],
              'copies': [copy]}
    if condition == 'wrong-env':
        packet['environment_ref']['sha256'] = 'f' * 64
    elif condition == 'wrong-target':
        packet['target_sha256'] = 'f' * 64
    elif condition == 'wrong-source':
        packet['source_sha256'] = 'f' * 64
    raw = canonical_json(packet) + b'\n'
    world = InventoryWorld(SimpleNamespace(), case.target, 'late-file-owner' if condition == 'late-owner' else None)
    world.docker = FileProtocol(SimpleNamespace(raw=raw))

    def unavailable(*args, **kwargs):
        raise ValueError('EXAMPLE principal collection unavailable')

    monkeypatch.setattr(product, 'capture_record_access', unavailable)
    executor = product.KubernetesRecordAccessExecutor(cfg, runner=world.runner)
    draft = executor.run(check, case.env, values, VllmAdapter(), case.work)
    artifact, = draft.artifacts
    summary = json.loads(artifact.path.read_bytes())
    assert world.execs == ['file'] and draft.status is ExecStatus.ABORTED and draft.data_origin is DataOrigin.EXAMPLE
    assert 'ordinary_capture' not in summary and not draft.normal_control.attempted
    assert draft.observations['record_inventory_authenticated'].value is False
    assert draft.observations['record_scope_complete'].value is False
    if condition == 'matching':
        assert summary['inventory_receipt'] == {
            'file_sha256': sha256_hex(raw), 'file_bytes': len(raw), 'environment_sha256': case.env.ref().sha256,
            'target_sha256': packet['target_sha256'], 'declared_source_sha256': packet['source_sha256'],
            'owner_binding_verified': True,
        }
        assert summary['copies'] == [copy] and draft.observations['record_copy_inventory'].collected
        assert summary['diagnostic_codes'] == ['RECORD_ACCESS_LOG_READ_UNAVAILABLE']
    else:
        assert 'inventory_receipt' not in summary and summary['copies'] is None
        assert not draft.observations['record_copy_inventory'].collected
        assert summary['diagnostic_codes'] == ['RECORD_ACCESS_LOG_READ_UNAVAILABLE', 'RECORD_ACCESS_INVENTORY_UNAVAILABLE']


@pytest.mark.parametrize('mode', [
    'matching', 'wrong-policy', 'wrong-session', 'before-owner', 'unbound', 'changed-file', 'read-expired',
    'receipt-aged-during-read', 'clock-reversed-during-read',
    'wrong-subject-environment', 'wrong-subject-target', 'policy-expired', 'policy-not-started',
    'matching-stock', 'owner-replaced-stock', 'wrong-target-pin-stock',
    'file-parent-cleanup-stock', 'owner-parent-cleanup-stock', 'reader-report-error-stock',
    'receipt-env-bool-revision-stock', 'receipt-policy-float-revision-stock', 'inventory-env-float-revision-stock',
])
def test_obs06_inventory_only_binds_the_owned_file_without_log_access(access_context, tmp_path, monkeypatch, mode):
    from tests.test_kubernetes_lifecycle import World as InventoryWorld
    from tests.test_lifecycle_capture import Docker as FileProtocol

    case = access_context
    check = load_pack(Path(__file__).resolve().parents[1] / 'packs/PACK-BASELINE').checks['OBS-06']
    target, subjects, source = (tmp_path / name for name in ('target.json', 'subjects.json', 'producer'))
    declaration = {**case.target, 'lab': not mode.endswith('-stock')}
    target_bytes = canonical_json(declaration)
    target.write_bytes(target_bytes)
    subject_plan = {**case.subjects, 'target_sha256': sha256_hex(target_bytes)}
    if mode == 'wrong-subject-environment':
        subject_plan['environment_ref'] = {**subject_plan['environment_ref'], 'sha256': 'f' * 64}
    if mode == 'wrong-subject-target':
        subject_plan['target_sha256'] = 'f' * 64
    subjects.write_bytes(canonical_json(subject_plan))
    source.write_bytes(b'EXAMPLE inventory producer metadata')
    cfg = {'target': str(target), 'subjects': str(subjects)}
    now = utcnow()
    _, values = run_binding.effective_values(check, cfg, case.env, {}, side='candidate', attempt_id=None,
        issued_at=now, policy_ref=case.ref, run_cfg={'record_session': 'a' * 32, 'record_producer': str(source)})
    window = {'policy-expired': (-60, -30), 'policy-not-started': (30, 60),
              'receipt-aged-during-read': (-10, 60), 'clock-reversed-during-read': (-10, 60)}.get(mode)
    if window is not None:
        begin, end = window
        values['record_validity_start'] = (now + timedelta(seconds=begin)).isoformat()
        values['record_validity_end'] = (now + timedelta(seconds=end)).isoformat()
    env_ref = case.env.ref().model_dump(mode='json')
    policy_ref = case.ref.model_dump(mode='json')
    copy = {'location_sha256': '1' * 64, 'kind': 'original', 'grade': PRIVATE,
            'encryption_required': True, 'encryption_applied': False, 'key_reference_sha256': None,
            'unauthorized_export': None, 'unauthorized_decrypt': None}
    packet = {'schema': product.INVENTORY_SCHEMA, 'environment_ref': env_ref, 'target_sha256': values['record_target_sha256'],
              'source_sha256': values['record_inventory_source_sha256'], 'copies': [copy]}
    if mode == 'inventory-env-float-revision-stock':
        packet['environment_ref'] = {**env_ref, 'revision': float(env_ref['revision'])}
    raw = canonical_json(packet) + b'\n'
    recorded_at = now - timedelta(seconds=1)
    if mode == 'before-owner':
        recorded_at = product.stamp(case.target['kubernetes']['engine']['started_at']) - timedelta(seconds=1)
    elif mode == 'receipt-aged-during-read':
        recorded_at = now - timedelta(seconds=69)
    receipt = {'schema': product.INVENTORY_RECEIPT_SCHEMA, 'environment_ref': env_ref, 'policy_ref': policy_ref,
               'target_sha256': values['record_target_sha256'], 'subject_plan_sha256': values['record_subject_plan_sha256'],
               'record_session_sha256': sha256_hex(b'a' * 32), 'source_sha256': values['record_inventory_source_sha256'],
               'recorded_at': recorded_at.isoformat(), 'file_bytes': len(raw), 'file_sha256': sha256_hex(raw)}
    if mode == 'wrong-policy':
        receipt['policy_ref'] = {**policy_ref, 'revision': policy_ref['revision'] + 1}
    elif mode == 'receipt-env-bool-revision-stock':
        receipt['environment_ref'] = {**env_ref, 'revision': True}
        assert receipt['environment_ref'] == env_ref
    elif mode == 'receipt-policy-float-revision-stock':
        receipt['policy_ref'] = {**policy_ref, 'revision': float(policy_ref['revision'])}
    if mode == 'wrong-session':
        receipt['record_session_sha256'] = sha256_hex(b'b' * 32)
    cfg.update({product.INVENTORY_ONLY: True, product.INVENTORY_RECEIPT: receipt})
    if mode != 'unbound':
        values[product.INVENTORY_RECEIPT_BINDING] = sha256_hex(canonical_json(receipt))

    def forbidden(*args, **kwargs):
        pytest.fail('inventory-only preparation and execution must not collect Pod logs')

    world = InventoryWorld(SimpleNamespace(), declaration, 'late-file-owner' if mode == 'owner-replaced-stock' else None)
    world.docker = FileProtocol(SimpleNamespace(raw=raw + b' ' if mode == 'changed-file' else raw))
    clock = now
    report_reads = []

    if mode == 'reader-report-error-stock':
        def report_unavailable(_reader):
            report_reads.append(tuple(world.execs))
            raise RuntimeError(PRIVATE)

        monkeypatch.setattr(product.FixedRecordReader, 'report', report_unavailable)

    def runner(argv, **kwargs):
        nonlocal clock
        result = world.runner(argv, **kwargs)
        if mode == 'read-expired' and 'exec' in argv:
            clock = product.stamp(values['record_validity_end']) + timedelta(seconds=1)
        elif mode == 'receipt-aged-during-read' and 'exec' in argv:
            clock = now + timedelta(seconds=2)
        elif mode == 'clock-reversed-during-read' and 'exec' in argv:
            clock = now - timedelta(seconds=1)
        if ((mode == 'file-parent-cleanup-stock' and 'exec' in argv)
                or (mode == 'owner-parent-cleanup-stock' and world.execs and 'get' in argv)):
            result['capture'].update(complete=False, pipes_closed=False, read_errors=['child_reap'])
        return result

    monkeypatch.setattr(product, 'capture_record_access', forbidden)
    monkeypatch.setattr(product, 'utcnow', lambda: clock)
    expected_target = 'f' * 64 if mode == 'wrong-target-pin-stock' else sha256_hex(target_bytes)
    executor = product.KubernetesRecordAccessExecutor(cfg, runner=runner, expected_target_sha256=expected_target)
    if mode in {'wrong-policy', 'wrong-session', 'before-owner', 'unbound', 'wrong-subject-environment',
                'wrong-subject-target', 'policy-expired', 'policy-not-started', 'wrong-target-pin-stock',
                'receipt-env-bool-revision-stock', 'receipt-policy-float-revision-stock'}:
        code = {'before-owner': 'RECORD_ACCESS_INVENTORY_RECEIPT_TIME_UNVERIFIED',
                'unbound': 'RECORD_ACCESS_INVENTORY_SNAPSHOT_SCOPE_INVALID',
                'wrong-subject-environment': 'RECORD_ACCESS_SUBJECT_PLAN_INVALID',
                'wrong-subject-target': 'RECORD_ACCESS_SUBJECT_PLAN_INVALID',
                'wrong-target-pin-stock': 'RECORD_ACCESS_CONFIGURATION_INVALID',
                'policy-expired': 'RECORD_ACCESS_CONFIGURATION_INVALID',
                'policy-not-started': 'RECORD_ACCESS_CONFIGURATION_INVALID'}.get(mode, 'RECORD_ACCESS_INVENTORY_RECEIPT_INVALID')
        with pytest.raises(ValueError, match=code):
            executor.prepared_record_access(check, case.env, values)
        with pytest.raises(ValueError, match=code):
            executor.run(check, case.env, values, VllmAdapter(), case.work)
        assert not world.calls
        return

    if mode == 'matching-stock':
        clock = product.stamp(values['record_validity_end']) + timedelta(seconds=1)
        with pytest.raises(ValueError, match='^RECORD_ACCESS_CONFIGURATION_INVALID$'):
            executor.prepared_record_access(check, case.env, values)
        executor.prepared_record_access(check, case.env, values, checked_at=now)
        with pytest.raises(ValueError, match='^RECORD_ACCESS_CONFIGURATION_INVALID$'):
            executor.run(check, case.env, values, VllmAdapter(), case.work)
        clock = now
    executor.prepared_record_access(check, case.env, values)
    assert not world.calls
    draft = executor.run(check, case.env, values, VllmAdapter(), case.work)
    assert world.execs == ['file'] and not draft.normal_control.attempted
    assert all(not entry.attempted for entry in draft.challenges)
    assert draft.observations['record_access_partial'].value is True
    assert draft.observations['record_inventory_authenticated'].value is False
    assert not draft.observations['record_copy_violations'].collected
    matching = mode in {'matching', 'matching-stock'}
    assert draft.observations['record_copy_inventory'].collected is matching
    summary = json.loads(draft.artifacts[0].path.read_bytes())
    if matching:
        assert draft.status == ExecStatus.COMPLETED and draft.data_origin == DataOrigin.EXAMPLE
        assert summary['inventory_receipt']['snapshot_receipt_sha256'] == sha256_hex(canonical_json(receipt))
        assert 'grade' not in summary['copies'][0]
        assert PRIVATE.encode() not in draft.artifacts[0].path.read_bytes()
        assert summary['declared_copy_violation_candidates'] == [
            {'reason': 'required_encryption_absent', 'location_sha256': '1' * 64}]
    else:
        assert draft.status == ExecStatus.ABORTED and 'inventory_receipt' not in summary
        assert draft.abort_reason == {
            'changed-file': 'RECORD_ACCESS_INVENTORY_FILE_CHANGED',
            'owner-replaced-stock': 'RECORD_ACCESS_INVENTORY_UNAVAILABLE',
            'read-expired': 'RECORD_ACCESS_INVENTORY_READ_OUTSIDE_WINDOW',
            'receipt-aged-during-read': 'RECORD_ACCESS_INVENTORY_RECEIPT_TIME_UNVERIFIED',
            'clock-reversed-during-read': 'RECORD_ACCESS_INVENTORY_READ_OUTSIDE_WINDOW',
            'file-parent-cleanup-stock': 'RECORD_ACCESS_INVENTORY_PARENT_CLEANUP_UNVERIFIED',
            'owner-parent-cleanup-stock': 'RECORD_ACCESS_INVENTORY_PARENT_CLEANUP_UNVERIFIED',
            'reader-report-error-stock': 'RECORD_ACCESS_INVENTORY_READER_REPORT_UNAVAILABLE',
            'inventory-env-float-revision-stock': 'RECORD_ACCESS_INVENTORY_UNAVAILABLE',
        }[mode]
        if mode in {'file-parent-cleanup-stock', 'owner-parent-cleanup-stock'}:
            assert draft.cleanup_errors == ['RECORD_ACCESS_INVENTORY_PARENT_CLEANUP_UNVERIFIED']
            assert summary['copies'] is None
        if mode == 'reader-report-error-stock':
            assert report_reads == [('file',)]
            assert draft.cleanup_errors == ['RECORD_ACCESS_INVENTORY_READER_REPORT_UNAVAILABLE']
            assert summary['copies'] is None and PRIVATE.encode() not in draft.artifacts[0].path.read_bytes()
