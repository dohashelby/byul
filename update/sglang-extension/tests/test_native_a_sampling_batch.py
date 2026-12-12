"""Once-only batching and real-timing contract on declared EXAMPLE rows.

No HTTP/engine/GPU is executed. Timing captures below are explicitly typed unit
specimens, never authentication or actual current probe/source qualification.
"""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from copy import deepcopy
import json,pytest
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_a.sglang_reuse_a_sampling_batch import (
    SglangReuseASamplingBatchSender,SglangReuseASamplingBatchOriginal,SglangReuseASamplingBatchCapture,
    batch_binding,review_sampling_batch,recipe_files)
from guard_sglang.native_a.sglang_reuse_a_sampling_trials import SglangReuseASamplingRequest,SglangReuseASamplingTrialCollector
from test_native_a_sampling_trials import setup,exe,definition


def request(plan,expected,name):
    return SglangReuseASamplingRequest(name,plan.binding(name,expected),'POST',plan.scope['path'],
        plan.cases[name]['body_sha256'],plan.body(name))


def source_original(plan,requests,send):
    originals={r.case_id:send(r) for r in requests}
    rows=[dict(id=r.case_id,method='POST',mode='json',outcome=originals[r.case_id].capture.response_status,
        capture_complete=True,connection_id='owned-connection-'+r.case_id,
        timing_basis='batch_monotonic_client_connection_only',dispatch_ms=0,request_sent_ms=1,headers_ms=2,end_ms=8,
        body='PRIVATE-RAW-DO-NOT-EXPORT') for r in requests]
    raw=canonical_json(rows)
    cap=SglangReuseASamplingBatchCapture(batch_binding(requests),sha256_hex(raw),'a'*64,'b'*64,
        plan.scope['target_sha256'],plan.scope['binding_sha256'],plan.scope_sha,'c'*64)
    return SglangReuseASamplingBatchOriginal(originals,raw,cap)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_existing_collector_pairs_two_requests_in_one_callback_preserves_originals_and_same_probe_timing_in_artifact(version,tmp_path):
    from types import SimpleNamespace
    from guard.models import Ref,DataOrigin
    plan,expected,policy,send,sent=setup(tmp_path,version);batches=[]
    def batch(requests):batches.append(tuple(r.case_id for r in requests));return source_original(plan,requests,send)
    sender=SglangReuseASamplingBatchSender(plan,expected=expected,send_batch=batch,executed_source_sha256='a'*64)
    collector=SglangReuseASamplingTrialCollector(expected=expected,send_case=sender)
    env=SimpleNamespace(engine=SimpleNamespace(name='sglang',version=version),data_origin=DataOrigin.EXAMPLE,
        ref=lambda:Ref.model_validate(plan.scope['environment_ref']))
    draft=exe(plan,expected,policy,collector).run(definition(),env,plan.values,None,tmp_path/'draft')
    assert len(sent)==len(set(sent))==17 and len(batches)==14
    assert {b for b in batches if len(b)==2}==set(plan.groups)
    review=json.loads(draft.artifacts[0].path.read_bytes());recorded=review['collection']['client_batches']
    pairs=[b for b in recorded['batches'] if len(b['case_ids'])==2]
    assert len(pairs)==3 and all(b['qualified'] and b['same_probe_run_verified'] and b['overlap_observed'] for b in pairs)
    assert all(b['distinct_client_connections_observed'] and not b['actual_worker_overlap_verified'] for b in pairs)
    assert review['parallel_controls']['all_required_parallel_client_controls_verified'] is True
    assert not review['parallel_controls']['actual_worker_overlap_verified']
    assert recorded['callback_wait_is_transport_evidence'] is False and recorded['automatic_retries']==0
    assert b'PRIVATE-RAW-DO-NOT-EXPORT' not in canonical_json(recorded)
    assert not draft.observations['runner_consumption_verified'].collected
    assert any(p.name=='kubernetes_normal_request_latency.py' for p in recipe_files())
    with pytest.raises(ValueError,match='ALREADY_ATTEMPTED'):collector(plan)


@pytest.mark.parametrize('damage',['missing-cap','json-cap','source','scope','batch','raw','rows','status','incomplete',
    'basis','bool-time','float-time','order','overflow','connection'])
def test_same_callback_or_same_clock_label_cannot_replace_current_single_probe_source_receipt(damage,tmp_path):
    plan,expected,policy,send,sent=setup(tmp_path);requests=tuple(request(plan,expected,n) for n in plan.groups[0])
    original=source_original(plan,requests,send);cap=original.capture
    if damage=='missing-cap':cap=None
    elif damage=='json-cap':cap=vars(cap)
    elif damage in {'source','scope','batch','raw'}:
        key={'source':'executed_source_sha256','scope':'scope_sha256','batch':'batch_binding_sha256','raw':'transport_original_sha256'}[damage]
        cap=replace(cap,**{key:'0'*64})
    else:
        rows=json.loads(original.transport_original)
        if damage=='rows':rows[0]['id']='other-case'
        elif damage=='status':rows[0]['outcome']=500
        elif damage=='incomplete':rows[0]['capture_complete']=False
        elif damage=='basis':rows[0]['timing_basis']='separate-probe-relative'
        elif damage=='bool-time':rows[0]['request_sent_ms']=True
        elif damage=='float-time':rows[0]['request_sent_ms']=1.0
        elif damage=='order':rows[0]['headers_ms']=0
        elif damage=='overflow':rows[0]['end_ms']=120001
        else:rows[0]['connection_id']=''
        raw=canonical_json(rows);cap=replace(cap,transport_original_sha256=sha256_hex(raw));original=replace(original,transport_original=raw)
    result=review_sampling_batch(plan,requests,replace(original,capture=cap),executed_source_sha256='a'*64,timeout=120)
    assert not result['qualified'] and result['overlap_observed'] is None and result['gaps']


def test_known_nonoverlap_and_shared_connection_are_not_fabricated_as_success_or_worker_failure(tmp_path):
    plan,expected,policy,send,sent=setup(tmp_path);requests=tuple(request(plan,expected,n) for n in plan.groups[0])
    original=source_original(plan,requests,send);rows=json.loads(original.transport_original)
    rows[1].update(dispatch_ms=9,request_sent_ms=10,headers_ms=11,end_ms=12,connection_id=rows[0]['connection_id'])
    raw=canonical_json(rows);original=replace(original,transport_original=raw,capture=replace(original.capture,transport_original_sha256=sha256_hex(raw)))
    result=review_sampling_batch(plan,requests,original,executed_source_sha256='a'*64,timeout=120)
    assert result['qualified'] and result['overlap_observed'] is False and result['distinct_client_connections_observed'] is False
    assert not result['actual_worker_overlap_verified'] and not result['whole_scope_complete']


def test_missing_timing_capture_does_not_discard_already_collected_request_originals_or_replay(tmp_path):
    plan,expected,policy,send,sent=setup(tmp_path);calls=[]
    def batch(requests):calls.append(tuple(r.case_id for r in requests));return replace(source_original(plan,requests,send),capture=None)
    sender=SglangReuseASamplingBatchSender(plan,expected=expected,send_batch=batch,executed_source_sha256='a'*64)
    requests=tuple(request(plan,expected,n) for n in plan.groups[0])
    with ThreadPoolExecutor(2) as pool:results=list(pool.map(sender,requests))
    assert len(calls)==1 and all(r.capture for r in results)
    assert sender.snapshot()['batches'][0]['qualified'] is False
    with pytest.raises(ValueError,match='ALREADY_ATTEMPTED'):sender(requests[0])


def test_missing_pair_or_changed_body_never_dispatches_a_single_half_pair_or_automatically_retries(tmp_path):
    plan,expected,policy,send,sent=setup(tmp_path);calls=[]
    sender=SglangReuseASamplingBatchSender(plan,expected=expected,send_batch=lambda r:calls.append(r),
        executed_source_sha256='a'*64,peer_timeout=0.01)
    first,second=[request(plan,expected,n) for n in plan.groups[0]]
    with pytest.raises(ValueError,match='REQUEST_UNMATCHED'):sender(replace(first,body={'other':True}))
    with pytest.raises(ValueError,match='PEER_UNOBSERVED'):sender(first)
    with pytest.raises(ValueError,match='GROUP_ALREADY_CLOSED'):sender(second)
    assert calls==[]


@pytest.mark.parametrize('damage',['snapshot-only','no-cap','nonoverlap','shared-connection','wrong-original',
    'no-response-decision','other-attempt','dict-sender','missing-group'])
def test_parallel_consumer_rechecks_retained_originals_not_snapshots_or_callback_timing(damage,tmp_path):
    from guard_sglang.native_a.sglang_reuse_a_sampling_batch import review_sampling_parallel_controls
    from guard_sglang.native_a.sglang_reuse_a_sampling_trials import review_sampling_case
    plan,expected,policy,send,sent=setup(tmp_path)
    sender=SglangReuseASamplingBatchSender(plan,expected=expected,
        send_batch=lambda r:source_original(plan,r,send),executed_source_sha256='a'*64)
    collector=SglangReuseASamplingTrialCollector(expected=expected,send_case=sender)
    originals=collector(plan)
    trials=[review_sampling_case(plan,n,o,expected=expected) for n,o in originals.items()]
    assert review_sampling_parallel_controls(plan,sender,trials)['all_required_parallel_client_controls_verified']
    group=set(plan.groups[0]);index=next(i for i,o in enumerate(sender._retained) if set(o.originals)==group)
    original=sender._retained[index]
    if damage=='snapshot-only':sender._retained=[]
    elif damage=='no-cap':sender._retained[index]=replace(original,capture=None)
    elif damage in {'nonoverlap','shared-connection'}:
        rows=json.loads(original.transport_original)
        if damage=='nonoverlap':rows[1].update(dispatch_ms=9,request_sent_ms=10,headers_ms=11,end_ms=12)
        else:rows[1]['connection_id']=rows[0]['connection_id']
        raw=canonical_json(rows);sender._retained[index]=replace(original,transport_original=raw,
            capture=replace(original.capture,transport_original_sha256=sha256_hex(raw)))
    elif damage=='wrong-original':
        normal=next(n for n in group if plan.cases[n]['role']=='parallel-normal')
        originals2=dict(original.originals);originals2[normal]=originals['normal-before']
        sender._retained[index]=replace(original,originals=originals2)
    elif damage=='no-response-decision':
        next(t for t in trials if t['case_id'] in group and t['role']=='parallel-normal')['normal_completed']=False
    elif damage=='other-attempt':next(t for t in trials if t['case_id'] in group)['case_attempt_sha256']='0'*64
    elif damage=='dict-sender':sender=sender.snapshot()
    else:sender._retained.pop(index)
    result=review_sampling_parallel_controls(plan,sender,trials)
    assert not result['all_required_parallel_client_controls_verified']
    assert not result['actual_worker_overlap_verified'] and not result['device_completion_verified']
    assert not result['whole_scope_complete']
