"""Owned EXAMPLE originals only. API stubs do not issue live EVD authority."""
from copy import deepcopy
from dataclasses import replace
import json
import os
from pathlib import Path
import time

import pytest

from guard.adapters import sglang_audit_auth_collection_event as event
from guard.adapters.sglang_audit_auth_obs11_witness import VerifiedCapture
from guard.models import canonical_json as wire, sha256_hex as digest
from guard.executors import kubernetes_record_delivery as delivery
from tools import sglang_reuse_c_collection_event as reader
from tests.test_sglang_reuse_c_obs11_witness import example, clock, epoch, mono, E, BOOT


def inputs(version='0.5.23'):
    original = example(version); scope = original['scope']
    raw = original['snapshots']['source'][0]; fault = raw.splitlines()[1]
    key = json.loads(original['marker_raw'])['event_key']
    selection = {'record': 'access', 'event_key': key, 'source_line_sha256': digest(fault),
        'origin': 'synthetic', 'event_at_ms': E+100, 'read_not_after_ms': E+320,
        'collection_deadline_ms': 100, 'max_clock_uncertainty_ms': 1, 'clock_uncertainty_ms': 0,
        'reference_clock': clock(30, 30), 'journal_device_inode': [1, 20]}
    def file_read(role, raw, inode):
        receipt = {'schema': 'guard-c-event-journal-read/1', 'scope_sha256': event.scope_digest(scope),
            'selection_sha256': digest(wire(selection)), 'role': role, 'read_state': 'READ_OK',
            'file_sha256': digest(raw), 'file_bytes': len(raw), 'source_identity': [1, inode, len(raw), 1, 1],
            'owner_uid': 1000, 'owner_gid': 1000, 'mode': 0o600, 'path_sha256': 'a'*64,
            'clock': clock(310, 311), 'process': {'pid': 20, 'uid': 1000, 'start_ticks': 300},
            'producer_source_sha256': 'b'*64}
        return event.FileRead('READ_OK', raw, wire(receipt))
    normal=json.loads(original['snapshots']['during'][0])
    normal.update(source='management_listener',kind='management_access',**json.loads(fault)['scope'])
    selection.update(journal_prefix_sha256=digest(wire(normal)+b'\n'),journal_prefix_bytes=len(wire(normal))+1)
    return dict(scope=scope, selection=selection,
        source_read=file_read('management_listener', raw, 10),
        journal_read=file_read('record_journal_reader', wire(normal)+b'\n', 20))


def change_read(args, field, mutate=None, raw=None, state=None):
    old = args[field]; receipt = json.loads(old.receipt_raw)
    if raw is None: raw = old.raw
    if mutate: mutate(receipt)
    if state: receipt['read_state'] = state
    receipt.update(file_sha256=digest(raw), file_bytes=len(raw))
    if 'source_identity' in receipt: receipt['source_identity'][2] = len(raw)
    args[field] = event.FileRead(state or old.state, raw, wire(receipt))


def example_capabilities(args):
    # Memory-only API contract stub. No genuine issuer is provided by C and
    # no test persists/seals a collection-event-dependency.json from this stub.
    receipts = {r: wire({'EXAMPLE_API_STUB': r}) for r in event.ROLES}
    pins = {r: 'b'*64 for r in event.ROLES}
    def verifier(role, scope_sha, originals):
        source = json.loads(args['journal_read'].receipt_raw)
        process = source['process'] if role=='record_journal_reader' else {'pid':1,'uid':1000,'start_ticks':10}
        return VerifiedCapture(scope_sha, role, originals, digest(wire(process)), BOOT,
            pins[role], digest(receipts[role]))
    return dict(verify_live_capture=verifier, trusted_source_pins=pins, capture_receipts=receipts)


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_previous_normal_is_separate_from_exact_absent_event_and_no_issuer_never_emits(version):
    args = inputs(version); result = event.review_event_read(**args)
    assert result['unrelated_rows'] == 1 and result['matching_lines_sha256'] == []
    assert result['source_read_state'] == 'EVENT_ABSENT_IN_READABLE_JOURNAL_UNAUTHENTICATED'
    assert result['dependency_document'] is None and not result['producer_authenticated']
    assert result['data_origin'] == 'EXAMPLE' and not result['wire_protocol_verified']


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_api_contract_only_requires_exact_both_roles_originals_and_receipts(version):
    args = inputs(version); result = event.review_event_read(**args, **example_capabilities(args))
    assert result['source_read_state'] == event.ABSENT
    assert result['dependency_document'] == {'schema': event.DEPENDENCY_SCHEMA,
        'scope_sha256': event.scope_digest(args['scope']), 'record': 'access',
        'event_key': args['selection']['event_key'], 'observation': 'record_transport_trials',
        'source_read_state': event.ABSENT}
    assert result['data_origin'] == 'EXAMPLE' and not result['whole_scope_complete']


@pytest.mark.parametrize('condition', ['NOT_PUBLISHED', 'READ_ERROR', 'ACTIVE_FILE_CHANGED', 'UNSAFE_SOURCE'])
def test_unavailable_file_states_never_become_absence(condition):
    args = inputs(); change_read(args, 'journal_read', state=condition)
    result = event.review_event_read(**args)
    assert result['source_read_state'] == condition and result['dependency_document'] is None


@pytest.mark.parametrize('condition,expected', [
    ('boot', 'GENERATION_MISMATCH'), ('inode', 'JOURNAL_REPLACED'), ('scope', 'SCOPE_MISMATCH'),
    ('source-scope', 'SOURCE_EVENT_MISMATCH'), ('partial', 'JOURNAL_INCOMPLETE'),
    ('duplicate-source', 'SOURCE_EVENT_NOT_UNIQUE'), ('clock', 'WINDOW_UNVERIFIED'),
    ('too-early', 'WINDOW_UNVERIFIED'), ('previous-event', 'WINDOW_UNVERIFIED'),
    ('event-id-conflict', 'EVENT_ID_CONFLICT'), ('unknown-row', 'JOURNAL_INCOMPLETE'),
    ('ambiguous-source-id', 'SOURCE_EVENT_NOT_UNIQUE'), ('truncated-before-read','JOURNAL_HISTORY_REPLACED')])
def test_generation_scope_complete_journal_and_final_clock_are_required(condition, expected):
    args = inputs()
    if condition == 'boot': change_read(args, 'journal_read', lambda r: r['clock'].update(boot_sha256='0'*64))
    elif condition == 'inode': change_read(args, 'journal_read', lambda r: r['source_identity'].__setitem__(1, 21))
    elif condition == 'scope': change_read(args, 'journal_read', lambda r: r.update(scope_sha256='0'*64))
    elif condition == 'source-scope':
        row = json.loads(args['source_read'].raw.splitlines()[1]); row['scope']['run_id'] = 'other'
        fault = wire(row); args['selection']['source_line_sha256'] = digest(fault)
        change_read(args, 'source_read', raw=fault+b'\n')
        for name in ('source_read','journal_read'):
            change_read(args, name, lambda r: r.update(selection_sha256=digest(wire(args['selection']))))
    elif condition == 'partial': change_read(args, 'journal_read', raw=args['journal_read'].raw+b'{')
    elif condition == 'truncated-before-read': change_read(args, 'journal_read', raw=b'')
    elif condition == 'duplicate-source': change_read(args, 'source_read', raw=args['source_read'].raw*2)
    elif condition == 'event-id-conflict':
        row=json.loads(args['journal_read'].raw);row.update(event_id='2'*32,event_key='9'*64)
        change_read(args, 'journal_read', raw=args['journal_read'].raw+wire(row)+b'\n')
    elif condition == 'unknown-row':change_read(args, 'journal_read', raw=args['journal_read'].raw+b'{}\n')
    elif condition == 'ambiguous-source-id':
        row=json.loads(args['source_read'].raw.splitlines()[1]);row['path']='/metrics'
        change_read(args, 'source_read', raw=args['source_read'].raw+wire(row)+b'\n')
    elif condition == 'clock':
        change_read(args, 'journal_read', lambda r: r['clock']['epoch_ns'].__setitem__(1, epoch(315)))
    elif condition == 'too-early': change_read(args, 'journal_read', lambda r: r.update(clock=clock(199,199)))
    else:
        args['selection']['reference_clock'] = clock(101,101)
        for name in ('source_read','journal_read'):
            change_read(args, name, lambda r: r.update(selection_sha256=digest(wire(args['selection']))))
    result = event.review_event_read(**args, **example_capabilities(args))
    assert result['source_read_state'] == expected and result['dependency_document'] is None


def test_exact_event_present_never_becomes_absence_even_with_normal_rows():
    args = inputs(); key = args['selection']['event_key']
    row=json.loads(args['journal_read'].raw);fault=json.loads(args['source_read'].raw.splitlines()[1])
    row.update(event_key=key,event_id=fault['event_id'],observed_at=fault['recorded_at'])
    change_read(args, 'journal_read', raw=args['journal_read'].raw+wire(row)+b'\n')
    result = event.review_event_read(**args)
    assert result['source_read_state'] == 'EVENT_PRESENT_IN_READABLE_JOURNAL'
    assert len(result['matching_lines_sha256']) == 1 and result['dependency_document'] is None


@pytest.mark.parametrize('record',['request','policy','execution','result'])
def test_other_record_names_cannot_reuse_management_event_or_trigger_reader(tmp_path,record):
    args=inputs();args['selection']['record']=record
    with pytest.raises(ValueError,match='SCOPE_INVALID'):
        reader.collect_event_dependency(scope=args['scope'],selection=args['selection'],source_path='unused',
            journal_path='unused',source_owner_uid=1000,journal_owner_uid=1000,output=tmp_path/'unused')
    assert not (tmp_path/'unused').exists()


def test_empty_published_journal_is_readable_but_no_publisher_is_not_absence():
    args=inputs();args['selection'].update(journal_prefix_sha256=digest(b''),journal_prefix_bytes=0)
    change_read(args,'journal_read',raw=b'')
    for name in ('source_read','journal_read'):
        change_read(args,name,lambda r:r.update(selection_sha256=digest(wire(args['selection']))))
    result=event.review_event_read(**args)
    assert result['source_read_state']=='EVENT_ABSENT_IN_READABLE_JOURNAL_UNAUTHENTICATED'
    assert result['dependency_document'] is None


def test_source_writer_cannot_authenticate_its_own_independent_read():
    args=inputs();opts=example_capabilities(args);correct=opts['verify_live_capture']
    reader_process=digest(wire(json.loads(args['journal_read'].receipt_raw)['process']))
    def same(role,scope_sha,originals):return replace(correct(role,scope_sha,originals),process_identity_sha256=reader_process)
    opts['verify_live_capture']=same
    result=event.review_event_read(**args,**opts)
    assert not result['producer_authenticated'] and result['dependency_document'] is None
    assert result['diagnostics']==['journal_reader_not_independent']


def test_read_window_is_a_bound_not_a_future_absence_claim_or_execution_finish():
    args=inputs();result=event.review_event_read(**args)
    assert result['source_read_state']=='EVENT_ABSENT_IN_READABLE_JOURNAL_UNAUTHENTICATED'
    # Read ends at E+311, within its bound E+320. OBS11 must obtain its
    # actual later during snapshot independently, without backdating an EVD.
    assert 'absence_confirmed_through_ms' not in args['selection']
    args['selection']['read_not_after_ms']=E+310
    for name in ('source_read','journal_read'):
        change_read(args,name,lambda r:r.update(selection_sha256=digest(wire(args['selection']))))
    assert event.review_event_read(**args)['source_read_state']=='WINDOW_UNVERIFIED'


@pytest.mark.parametrize('role_change', ['wrong-role', 'wrong-scope', 'wrong-originals', 'wrong-pin', 'missing-receipt', 'reader-process'])
def test_fake_flags_replay_and_inexact_capability_cannot_authorize_dependency(role_change):
    args = inputs(); options = example_capabilities(args); correct = options['verify_live_capture']
    def wrong(role, scope_sha, originals):
        cap = correct(role, scope_sha, originals)
        return replace(cap, **{'wrong-role': {'role':'notice_receiver'}, 'wrong-scope': {'scope_sha256':'0'*64},
            'wrong-originals': {'originals_sha256':frozenset()}, 'wrong-pin': {'source_sha256':'0'*64},
            'reader-process': {'process_identity_sha256':'0'*64}}.get(role_change, {}))
    options['verify_live_capture'] = wrong
    if role_change == 'missing-receipt': options['capture_receipts'] = {}
    result = event.review_event_read(**args, **options)
    assert not result['producer_authenticated'] and result['dependency_document'] is None


def write_owned(path, raw):
    path.write_bytes(raw); path.chmod(0o600); return path


def local_inputs(tmp_path):
    args = inputs(); scope = args['scope']; selection = args['selection']
    wall, monotonic = time.time_ns(), time.monotonic_ns()
    boot, _ = reader._context(); at_ms = wall//1000000-1000
    from datetime import datetime,timezone
    fault = json.loads(args['source_read'].raw.splitlines()[1])
    fault['recorded_at'] = datetime.fromtimestamp(at_ms/1000,timezone.utc).isoformat()
    source_raw = wire(fault)+b'\n'
    source_path = write_owned(tmp_path/'source.jsonl', source_raw)
    journal_path = write_owned(tmp_path/'observations.jsonl', args['journal_read'].raw)
    selection.update(event_at_ms=event._stamp(fault['recorded_at']), read_not_after_ms=wall//1000000+30000,
        reference_clock={'boot_sha256':boot,'epoch_ns':[wall-2000000000]*2,'monotonic_ns':[monotonic-2000000000]*2},
        source_line_sha256=digest(wire(fault)), journal_device_inode=[journal_path.stat().st_dev,journal_path.stat().st_ino],
        max_clock_uncertainty_ms=50)
    selection['event_key']=digest(b'\0'.join((b'management_listener',b'synthetic',scope['runtime_environment'].encode(),
        scope['run_id'].encode(),wire(fault))))
    scope['generation_started_ms']=at_ms-1000
    return scope, selection, source_path, journal_path


def test_real_owned_local_full_reads_retain_originals_but_no_live_issuer_creates_no_dependency(tmp_path):
    scope, selection, source, journal = local_inputs(tmp_path)
    report, artifacts = reader.collect_event_dependency(scope=scope, selection=selection,
        source_path=source,journal_path=journal,source_owner_uid=os.geteuid(),journal_owner_uid=os.geteuid(),output=tmp_path/'read')
    assert report['source_read_state']=='EVENT_ABSENT_IN_READABLE_JOURNAL_UNAUTHENTICATED'
    assert report['dependency_document'] is None
    assert all(a.name != event.DEPENDENCY_FILE for a in artifacts)
    assert (tmp_path/'read'/'record_journal_reader-original.jsonl').read_bytes()==journal.read_bytes()
    with pytest.raises(FileExistsError):
        reader.collect_event_dependency(scope=scope,selection=selection,source_path=source,journal_path=journal,
            source_owner_uid=os.geteuid(),journal_owner_uid=os.geteuid(),output=tmp_path/'read')


def test_real_missing_file_and_read_exception_are_distinct_without_a_retry(tmp_path, monkeypatch):
    scope, selection, source, journal = local_inputs(tmp_path)
    kwargs=dict(owner_uid=os.geteuid(),role='record_journal_reader',scope=scope,selection=selection)
    assert reader.read_owned_journal(tmp_path/'not-published',**kwargs).state=='NOT_PUBLISHED'
    def denied(*args): raise PermissionError('EXAMPLE-private-path-not-exported')
    monkeypatch.setattr(reader,'_read_regular',denied)
    result=reader.read_owned_journal(journal,**kwargs)
    assert result.state=='READ_ERROR' and b'EXAMPLE-private' not in result.receipt_raw


def test_real_file_changed_during_actual_read_is_not_accepted(tmp_path, monkeypatch):
    scope, selection, source, journal = local_inputs(tmp_path); original=reader._read_regular
    def modified(path,limit):
        raw, identity=original(path,limit)
        # Own EXAMPLE file only; emulate a concurrent normal append.
        with path.open('ab') as f:f.write(b'{}\n')
        return raw,identity
    monkeypatch.setattr(reader,'_read_regular',modified)
    result=reader.read_owned_journal(journal,owner_uid=os.geteuid(),role='record_journal_reader',scope=scope,selection=selection)
    assert result.state=='ACTIVE_FILE_CHANGED' and result.raw is None


def test_bound_callback_preserves_product_scope_before_any_file_read(tmp_path):
    scope, selection, source, journal=local_inputs(tmp_path)
    callback=reader.bind_record_delivery_collector(scope=scope,selection=selection,source_path=source,journal_path=journal,
        source_owner_uid=os.geteuid(),journal_owner_uid=os.geteuid())
    with pytest.raises(ValueError,match='PRODUCT_SCOPE_CHANGED'):
        callback(environment_ref=scope['environment_ref'],target_sha256='0'*64,session=scope['session'],output=tmp_path/'unused')
    assert not (tmp_path/'unused').exists()
    value=callback(environment_ref=scope['environment_ref'],target_sha256=scope['target_sha256'],session=scope['session'],output=tmp_path/'actual')
    artifacts=delivery._event_artifacts(value,environment_ref=scope['environment_ref'],target_sha256=scope['target_sha256'],
        session=scope['session'],workdir=tmp_path)
    assert len(artifacts)==7 and all(a.name!=event.DEPENDENCY_FILE for a in artifacts)
    from guard.models import DataOrigin
    for bad_origin in (DataOrigin.MEASURED,'EXAMPLE'):
        with pytest.raises(ValueError,match='COLLECTOR_SCOPE_INVALID'):
            delivery._event_artifacts(replace(value,data_origin=bad_origin),environment_ref=scope['environment_ref'],
                target_sha256=scope['target_sha256'],session=scope['session'],workdir=tmp_path)


@pytest.mark.parametrize('condition',['symlink','wrong-owner','unsafe-mode'])
def test_actual_owned_read_rejects_unapproved_file_identity(tmp_path,condition):
    scope,selection,source,journal=local_inputs(tmp_path);uid=os.geteuid()
    if condition=='symlink':
        link=tmp_path/'link';link.symlink_to(journal);journal=link
    elif condition=='wrong-owner':uid+=1
    else:journal.chmod(0o666)
    value=reader.read_owned_journal(journal,owner_uid=uid,role='record_journal_reader',scope=scope,selection=selection)
    assert value.state=='UNSAFE_SOURCE' and value.raw is None


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('condition',['unverified-absence','scope-replaced','cleanup-failed'])
def test_record_delivery_retains_normal_observation_and_exact_event_evd_inputs(tmp_path,monkeypatch,version,condition):
    from tests.test_sglang_reuse_c_runtime_lineage import fixture
    from guard.models import load_pack
    from guard.executors.base import DraftArtifact
    args=fixture(version);target=tmp_path/'target.json';target.write_bytes(wire(args['target']))
    class Transport:
        process_observation_origin='EXAMPLE'
        def __init__(self,*a,**kw):pass
        def report(self):return {'cleanup_errors':['EXAMPLE-cleanup-unverified'] if condition=='cleanup-failed' else []}
    monkeypatch.setattr(delivery,'KubernetesHTTP',Transport)
    def captured(*a):
        value=args['receipt'] if a[3]=='record-delivery.json' else args['status']
        return value,{'file_sha256':digest(wire(value))}
    monkeypatch.setattr(delivery,'read_collection_file',captured)
    calls=[]
    def collect(**kw):
        calls.append(kw);kw['output'].mkdir(parents=True)
        p=kw['output']/'collection-event-read-review.json';p.write_bytes(wire({'data_origin':'EXAMPLE','issuer':None}))
        return delivery.EventDependencyRead(environment_ref=kw['environment_ref'],
            target_sha256='0'*64 if condition=='scope-replaced' else kw['target_sha256'],
            session=kw['session'],scope_sha256='a'*64,record='access',event_key='f'*64,
            source_read_state='EVENT_ABSENT_IN_READABLE_JOURNAL_UNAUTHENTICATED',
            artifacts=(DraftArtifact(name=p.name,path=p,collector='EXAMPLE-only'),))
    check=load_pack(Path(__file__).resolve().parents[1]/'packs/PACK-BASELINE').checks['PLT-09']
    cfg={'target':str(target),'record_delivery_session':args['session']}
    draft=delivery.KubernetesRecordDeliveryExecutor(cfg,expected_target_sha256=args['receipt']['target_sha256'],
        event_dependency_collector=collect).run(check,args['env'],args['transport_policy'],None,tmp_path/'work')
    assert len(calls)==1 and not draft.observations['record_transport_sender_verified'].value
    assert all(a.name!=event.DEPENDENCY_FILE for a in draft.artifacts)
    if condition=='scope-replaced':
        assert draft.status.value=='ABORTED' and draft.abort_reason=='KUBERNETES_EVENT_READ_COLLECTOR_UNAVAILABLE'
        assert 'record_transport_event_read' not in draft.observations
    elif condition=='cleanup-failed':
        assert not draft.observations['record_transport_event_read'].collected
        assert not draft.observations['record_transport_trials'].collected
        assert len(draft.artifacts)==1
    else:
        assert draft.observations['record_transport_trials'].collected
        assert draft.observations['record_transport_trials'].value[0]['arrivals']==1
        assert draft.observations['record_transport_event_read'].value['event_key']=='f'*64
        assert draft.observations['record_transport_event_read'].value['source_read_state'].endswith('UNAUTHENTICATED')
        assert draft.status.value=='COMPLETED' and draft.data_origin.value=='EXAMPLE'
        assert len(draft.artifacts)==2


def test_collector_authority_is_neither_a_boolean_nor_run_configuration(tmp_path):
    with pytest.raises(ValueError,match='COLLECTOR_INVALID'):
        delivery.KubernetesRecordDeliveryExecutor({},event_dependency_collector=True)


def notice_inputs():
    args=example(); originals=[]; selections=[]
    for n in range(2):
        marker=json.loads(args['marker_raw']);marker['event_key']=str(n+3)*64
        marker['epoch_ns']=epoch(310+n*100);marker['monotonic_ns']=mono(310+n*100)
        raw=wire(marker);ack=json.loads(args['acknowledgement_raw']);ack.update(marker_sha256=digest(raw),epoch_ns=epoch(330+n*100),monotonic_ns=mono(330+n*100))
        ack_raw=wire(ack);context=json.loads(args['receiver_context_raw'])
        context.update(marker_sha256=digest(raw),ack_sha256=digest(ack_raw),clock=clock(329+n*100,331+n*100))
        originals.append((raw,ack_raw,wire(context)))
        selections.append({'record':'access','event_key':marker['event_key'],'event_at_ms':E+100+n*100,
            'absence_confirmed_through_ms':E+300+n*100,'recovery_started_ms':E+340+n*100,
            'detection_deadline_ms':220,'alert_deadline_ms':240,'max_clock_uncertainty_ms':10})
    return dict(scope=args['scope'],selections=selections,notice_originals=originals,reference_clocks=[clock(30,30)],base_error_ms=0)


def test_two_distinct_notice_pairs_are_consumed_structurally_without_authentication():
    result=event.review_notice_set(**notice_inputs())
    assert len(result['relations'])==2 and all(r['timing_state']=='WITHIN_DEADLINES' for r in result['relations'])
    assert not result['producer_authenticated'] and not result['independent_event_verified']


@pytest.mark.parametrize('condition',['reused-ack','duplicate-event','cross-scope','unsupported-record','missing-pair','different-boot'])
def test_multiple_notices_require_exact_complete_one_to_one_input(condition):
    args=notice_inputs()
    if condition=='missing-pair':args['notice_originals'].pop()
    elif condition=='duplicate-event':args['selections'][1]['event_key']=args['selections'][0]['event_key']
    elif condition=='unsupported-record':args['selections'][1]['record']='request'
    else:
        marker,ack,context=args['notice_originals'][1];ctx=json.loads(context)
        if condition=='reused-ack':ack=args['notice_originals'][0][1]
        elif condition=='cross-scope':ctx['scope_sha256']='0'*64
        else:ctx['clock']['boot_sha256']='0'*64
        args['notice_originals'][1]=(marker,ack,wire(ctx))
    with pytest.raises(ValueError):event.review_notice_set(**args)


def test_all_receiver_offsets_are_included_before_any_notice_deadline():
    args=notice_inputs()
    for row in args['selections']:row.update(alert_deadline_ms=231,max_clock_uncertainty_ms=10)
    marker,ack,context=args['notice_originals'][1];ctx=json.loads(context)
    # Late context endpoint adds 3ms to the FINAL bound for BOTH notices.
    ctx['clock']['epoch_ns'][1]+=3000000
    args['notice_originals'][1]=(marker,ack,wire(ctx))
    result=event.review_notice_set(**args)
    assert result['clock_uncertainty_ms']==3
    assert all(r['timing_state']=='DEADLINE_UNCERTAIN' for r in result['relations'])
