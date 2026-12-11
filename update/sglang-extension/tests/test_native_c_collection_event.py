"""Existing closed metadata fixtures; no server/outage/capability issuer."""
import ast
from copy import deepcopy
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import pytest

from guard.models import Evidence, canonical_json as wire, sha256_hex as digest, load_pack
from guard.executors.base import EvidenceDraft
from guard.core.select import select
from guard.core.judge import judge_plan
from guard.core.report import build_report
from guard.store import Store
from guard.store.packs import put_pack
from tests.builders import ROOT, T0, environment, policy
from guard_sglang.native_c.trial_scope import MODEL_ID, MODEL_REVISION
from guard_sglang.native_c import collection_event as event, collection_event_reader as reader


def inputs(version):
    # Reuse only the old C data builders, without importing its legacy product
    # module or API-capability stub. These are EXAMPLE metadata, never real logs.
    namespace = dict(datetime=datetime, timezone=timezone, json=json, wire=wire, digest=digest, event=event)
    path = ROOT / 'tests/test_sglang_reuse_c_obs11_witness.py'
    tree = ast.parse(path.read_text(encoding='utf-8'))
    names = {'E', 'BOOT', 'PINS', 'PROCESSES'}
    nodes = [n for n in tree.body if isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id in names for t in n.targets)
        or isinstance(n, ast.FunctionDef) and n.name in {'epoch', 'mono', 'stamp', 'clock', 'example'}]
    exec(compile(ast.Module(body=nodes, type_ignores=[]), str(path), 'exec'), namespace)
    path = ROOT / 'tests/test_sglang_reuse_c_collection_event.py'
    fn = next(n for n in ast.parse(path.read_text(encoding='utf-8')).body if isinstance(n, ast.FunctionDef) and n.name == 'inputs')
    exec(compile(ast.Module(body=[fn], type_ignores=[]), str(path), 'exec'), namespace)
    return namespace['inputs'](version)


def replace_read(args, name, *, raw=None, state=None):
    before = args[name]; receipt = json.loads(before.receipt_raw)
    body = before.raw if raw is None else raw
    receipt.update(scope_sha256=event.scope_digest(args['scope']), selection_sha256=digest(wire(args['selection'])),
        file_sha256=digest(body), file_bytes=len(body))
    receipt['source_identity'][2] = len(body)
    if state is not None: receipt['read_state'] = state
    args[name] = event.FileRead(state or before.state, body if state is None else None, wire(receipt))


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
@pytest.mark.parametrize('state', ['absent', 'present', 'empty', 'journal_missing', 'missing_original'])
def test_selected_exact_event_reuses_original_Guard_graph_without_authority_or_TLS_promotion(tmp_path, version, state, monkeypatch):
    args = inputs(version); pack = load_pack(ROOT / 'packs/PACK-BASELINE'); check = pack.checks['PLT-09']
    env = environment(engine={'name': 'sglang', 'version': version}, model={'id': MODEL_ID, 'revision': MODEL_REVISION},
        runtime={'gpu_count': 1, 'gpu_model': 'L4', 'tp_size': 1, 'pp_size': 1, 'dp_size': 1})
    records = ['access', 'request', 'policy', 'execution', 'result']
    values = {'record_transport_segments': ['engine-to-collector', 'collector-to-sink'], 'record_tls_required_segments': []}
    obs11 = {'required_records': records, **{k: {r: n for r in records} for k, n in (
        ('collection_deadline_ms', 100), ('detection_deadline_ms', 200), ('alert_deadline_ms', 300), ('max_clock_uncertainty_ms', 1))}}
    pol = policy(pack.ref(), scope={'include': ['PLT-09']}, values={'PLT-09': values, 'OBS-11': obs11})
    plan = select(pack, [env], pol); attempt = 'EXAMPLE-exact-event-originals'
    args['scope'].update(environment_ref=env.ref().model_dump(mode='json'), policy_ref=pol.ref().model_dump(mode='json'))
    if state == 'present':
        selected = json.loads(args['source_read'].raw.splitlines()[1]); normal = json.loads(args['journal_read'].raw)
        normal.update(event_key=args['selection']['event_key'], event_id=selected['event_id'], observed_at=selected['recorded_at'])
        replace_read(args, 'journal_read', raw=args['journal_read'].raw + wire(normal) + b'\n')
    if state == 'empty':
        args['selection'].update(journal_prefix_bytes=0, journal_prefix_sha256=digest(b''))
        replace_read(args, 'journal_read', raw=b'')
    for key in ('source_read', 'journal_read'): replace_read(args, key)
    if state == 'journal_missing': replace_read(args, 'journal_read', state='NOT_PUBLISHED')
    calls = []
    def read(path, *, role, **kwargs):
        calls.append(role)
        return args['source_read' if role == 'management_listener' else 'journal_read']
    monkeypatch.setattr(reader, 'read_owned_journal', read)
    obs = {o.key: {'value': None, 'collected': False} for o in check.required_observations}
    draft = EvidenceDraft(status='COMPLETED', data_origin='EXAMPLE', observations=obs,
        normal_control={'attempted': False, 'succeeded': None}, challenges=[])
    before = deepcopy(draft.observations)
    reader.attach_event_originals(draft, check=check, env=env, policy=pol, plan=plan, attempt_id=attempt,
        scope=args['scope'], selection=args['selection'], source_path='EXAMPLE-not-opened', journal_path='EXAMPLE-not-opened',
        source_owner_uid=1000, journal_owner_uid=1000, workdir=tmp_path / 'capture')
    assert draft.observations == before and calls == ['management_listener', 'record_journal_reader']
    assert not any(a.name == 'collection-event-dependency.json' for a in draft.artifacts)
    store = Store(tmp_path / 'store'); put_pack(store, pack.path)
    for obj in (env, pol, plan): store.put(obj)
    artifacts = []
    for a in draft.artifacts:
        if state == 'missing_original' and a.name == 'record_journal_reader-original.jsonl': continue
        blob = store.put_artifact(a.path.read_bytes()); artifacts.append({'name': a.name, 'path': blob.path,
            'sha256': blob.sha256, 'bytes': blob.bytes, 'collected_at': T0, 'collector': a.collector})
    evd = Evidence(id='EVD-EXAMPLE-exact-event', created_at=T0, data_origin='EXAMPLE', plan=plan.ref(), check_id=check.id,
        side='single', environment=env.ref(), execution={'status': draft.status, 'attempt_id': attempt},
        normal_control=draft.normal_control, challenges=draft.challenges, observations=draft.observations, artifacts=artifacts).seal()
    store.put(evd); result, = judge_plan(store, pack, plan, as_of=T0, attempt_id=attempt)
    report = build_report(store, pack, plan, as_of=T0, attempt_id=attempt); store.put(report)
    if state == 'missing_original':
        with pytest.raises(ValueError): reader.review_event_originals_report(store, report.ref(), evd.ref())
        return
    reviewed = reader.review_event_originals_report(store, report.ref(), evd.ref())
    expected = ('EVENT_PRESENT_IN_READABLE_JOURNAL' if state == 'present' else 'NOT_PUBLISHED' if state == 'journal_missing'
        else 'EVENT_ABSENT_IN_READABLE_JOURNAL_UNAUTHENTICATED')
    assert reviewed['event_review']['source_read_state'] == expected
    assert reviewed['event_review']['dependency_document'] is None and not reviewed['event_review']['producer_authenticated']
    assert reviewed['original_security_verdict'] == result.verdicts.security.value != 'PASS'
    assert not reviewed['all_five_OBS11_records_verified'] and not reviewed['actual_TLS_sender_or_hop_verified']
    assert pol.values['OBS-11']['required_records'] == records


@pytest.mark.parametrize('record', ['request', 'policy', 'execution', 'result'])
def test_management_record_cannot_be_relabelled_as_other_required_record(tmp_path, record):
    args = inputs('0.5.23'); args['selection']['record'] = record
    with pytest.raises(ValueError): reader.collect_event_originals(scope=args['scope'], selection=args['selection'],
        source_path='unused', journal_path='unused', source_owner_uid=1000, journal_owner_uid=1000, output=tmp_path / 'unused')
    assert not (tmp_path / 'unused').exists()


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
@pytest.mark.parametrize('state', ['private_extra', 'not_published'])
def test_actual_owned_file_errors_and_private_extra_are_not_retained_or_sealed(tmp_path, version, state):
    assert os.name == 'posix', 'SELECTED_LINUX_PRIVATE_READER_REQUIRED'
    args = inputs(version); source = tmp_path / 'source.jsonl'; journal = tmp_path / 'journal.jsonl'
    canary = 'EXAMPLE-private-owned-credential-canary'
    raw = args['source_read'].raw
    if state == 'private_extra':
        row = json.loads(raw.splitlines()[0]); row['authorization'] = canary; raw = wire(row) + b'\n'
    source.write_bytes(raw); source.chmod(0o600)
    if state != 'not_published': journal.write_bytes(args['journal_read'].raw); journal.chmod(0o600)
    reviewed, artifacts = reader.collect_event_originals(scope=args['scope'], selection=args['selection'],
        source_path=source, journal_path=journal, source_owner_uid=os.geteuid(), journal_owner_uid=os.geteuid(), output=tmp_path / 'out')
    assert reviewed['source_read_state'] == ('UNSUPPORTED_METADATA_SCHEMA' if state == 'private_extra' else 'NOT_PUBLISHED')
    assert reviewed['dependency_document'] is None and source.read_bytes() == raw
    assert all(canary.encode() not in a.path.read_bytes() for a in artifacts)


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_JSON_capability_labels_never_supply_code_issued_live_authority(version):
    args = inputs(version)
    reviewed = event.review_event_read(**args, verify_live_capture=lambda *a: {'producer_authenticated': True},
        trusted_source_pins={r: 'b' * 64 for r in event.ROLES}, capture_receipts={r: b'{}' for r in event.ROLES})
    assert reviewed['dependency_document'] is None and reviewed['producer_authenticated'] is False
