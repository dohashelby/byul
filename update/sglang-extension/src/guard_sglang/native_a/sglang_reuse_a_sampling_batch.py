"""One actual sender batch for paired normal/refusal cases; no transport here.

Reuses upstream client-connection timing validation. Callback waiting is never
a wire interval. Same clock label across separate probe runs is insufficient.
Only Main can qualify the current executed source/target/single-probe receipt.
"""
from copy import deepcopy
from dataclasses import dataclass,field
from pathlib import Path
import threading,time
from guard.models import canonical_json,sha256_hex
from guard.runtime.bounded import strict_json
from .sglang_reuse_a_send_wait import _hash


@dataclass(frozen=True)
class SglangReuseASamplingBatchCapture:
    batch_binding_sha256:str
    transport_original_sha256:str
    executed_source_sha256:str
    probe_run_sha256:str
    target_sha256:str
    binding_sha256:str
    scope_sha256:str
    verification_receipt_sha256:str


@dataclass(frozen=True)
class SglangReuseASamplingBatchOriginal:
    originals:dict=field(repr=False)
    transport_original:bytes=field(repr=False)
    capture:SglangReuseASamplingBatchCapture|None=None


def recipe_files():
    from guard.executors import kubernetes_normal_request_latency as stock
    return {Path(__file__),Path(stock.__file__)}


def batch_binding(requests):
    return sha256_hex(canonical_json([dict(case_id=r.case_id,case_binding_sha256=r.case_binding_sha256,
        body_sha256=r.body_sha256,method=r.method,path=r.path) for r in requests]))


def review_sampling_batch(plan,requests,original,*,executed_source_sha256,timeout):
    from .sglang_reuse_a_sampling_trials import SglangReuseASamplingOriginal
    from .sglang_reuse_a_field_review import SglangReuseAFieldCapture
    from guard.executors.kubernetes_normal_request_latency import _client_timing
    result=dict(schema='guard-sglang-sampling-batch-client-review/1',
        case_ids=[r.case_id for r in requests],batch_binding_sha256=batch_binding(requests),
        qualified=False,timings={},same_probe_run_verified=False,overlap_observed=None,
        distinct_client_connections_observed=None,gaps=[],producer_authenticated=False,
        actual_worker_overlap_verified=False,device_completion_verified=False,whole_scope_complete=False)
    cap=original.capture;raw=original.transport_original
    if type(cap) is not SglangReuseASamplingBatchCapture:
        result['gaps'].append('sampling_actual_batch_source_capture_missing');return result
    if (any(not _hash(v) for v in vars(cap).values()) or type(raw) is not bytes or not 0<len(raw)<=2*1024**2
            or cap.batch_binding_sha256!=result['batch_binding_sha256'] or cap.transport_original_sha256!=sha256_hex(raw)
            or cap.executed_source_sha256!=executed_source_sha256 or cap.scope_sha256!=plan.scope_sha
            or cap.target_sha256!=plan.scope['target_sha256'] or cap.binding_sha256!=plan.scope['binding_sha256']):
        result['gaps'].append('sampling_actual_batch_source_scope_mismatch');return result
    try:rows=strict_json(raw,limit=2*1024**2)
    except (TypeError,ValueError):
        result['gaps'].append('sampling_actual_batch_original_invalid');return result
    ids=result['case_ids']
    if (type(rows) is not list or len(rows)!=len(ids) or any(type(r) is not dict or type(r.get('id')) is not str for r in rows)
            or len({r['id'] for r in rows})!=len(rows) or {r['id'] for r in rows}!=set(ids)):
        result['gaps'].append('sampling_actual_batch_case_rows_unmatched');return result
    connections=[]
    for row in rows:
        saved=original.originals[row['id']];connection=row.get('connection_id');timing=_client_timing(row,timeout)
        if (type(saved) is not SglangReuseASamplingOriginal or type(saved.capture) is not SglangReuseAFieldCapture
                or saved.capture.case_binding_sha256!=next(r.case_binding_sha256 for r in requests if r.case_id==row['id'])
                or type(row.get('outcome')) is not int or row['outcome']!=saved.capture.response_status
                or saved.capture.response_complete is not True or row.get('capture_complete') is not True
                or timing is None or type(connection) is not str or not 0<len(connection)<=256 or not connection.isascii()):
            result['gaps'].append('sampling_actual_batch_response_or_timing_unqualified');return result
        # The private raw body/headers are never projected here. Their real
        # receipt remains the existing independently verified per-case input.
        result['timings'][row['id']]=timing;connections.append(sha256_hex(connection.encode()))
    result.update(qualified=True,same_probe_run_verified=True,probe_run_sha256=cap.probe_run_sha256,
        executed_source_sha256=cap.executed_source_sha256,transport_original_sha256=cap.transport_original_sha256,
        verification_receipt_sha256=cap.verification_receipt_sha256)
    if len(rows)==2:
        offsets=[r['offsets_ms'] for r in result['timings'].values()]
        result['overlap_observed']=max(r['request_sent_ms'] for r in offsets)<min(r['end_ms'] for r in offsets)
        result['distinct_client_connections_observed']=len(set(connections))==2
    return result


def review_sampling_parallel_controls(plan,sender,trials):
    """Re-read retained originals before evaluating the parallel subcondition.

    This is client-connection overlap and independent normal response evidence,
    not concurrent worker execution, bounded engine recovery or a whole check.
    A JSON snapshot or host callback wait cannot supply this condition.
    """
    from .sglang_reuse_a_field_review import SglangReuseAFieldCapture
    result=dict(schema='guard-sglang-sampling-parallel-controls/1',groups=[],
        all_required_parallel_client_controls_verified=False,gaps=[],
        actual_worker_overlap_verified=False,device_completion_verified=False,whole_scope_complete=False)
    if type(sender) is not SglangReuseASamplingBatchSender:
        result['gaps'].append('sampling_single_probe_batch_sender_required');return result
    if (sender.plan.scope_sha!=plan.scope_sha or sender.plan.policy_sha!=plan.policy_sha
            or sender.plan.public()!=plan.public()):
        result['gaps'].append('sampling_parallel_plan_unmatched');return result
    by_id={r['case_id']:r for r in trials}
    if len(by_id)!=len(trials):
        result['gaps'].append('sampling_parallel_trial_duplicates');return result
    with sender.condition:
        retained=list(sender._retained);states=list(sender.pending.values())
        pending=any(not state['done'] for state in states)
    if pending:
        result['gaps'].append('sampling_parallel_batch_still_pending');return result
    for group in plan.groups:
        ids=set(group);candidates=[o for o in retained if set(o.originals)==ids]
        row=dict(case_ids=list(group),verified=False,gaps=[])
        result['groups'].append(row)
        if len(candidates)!=1:
            row['gaps'].append('sampling_parallel_original_batch_missing_or_ambiguous');continue
        requests=[]
        for name in group:
            matches=[state['requests'][name] for state in states if name in state['requests']]
            if len(matches)!=1:break
            requests.append(matches[0])
        if len(requests)!=len(group):
            row['gaps'].append('sampling_parallel_original_request_unmatched');continue
        original=candidates[0]
        batch=review_sampling_batch(plan,tuple(requests),original,
            executed_source_sha256=sender.source,timeout=sender.transport_timeout)
        row['client_batch']=batch
        decisions=[]
        for name in group:
            trial=by_id.get(name);saved=original.originals[name]
            decision=bool(trial and type(saved.capture) is SglangReuseAFieldCapture and trial.get('qualified') is True
                and trial.get('journal_sha256')==sha256_hex(saved.journal)
                and trial.get('case_binding_sha256')==sender.specs[name]['binding']
                and trial.get('request_id_sha256')==saved.capture.request_id_sha256
                and trial.get('case_attempt_sha256')==saved.capture.case_attempt_sha256)
            if plan.cases[name]['role']=='parallel-normal':decision=decision and trial.get('normal_completed') is True
            else:decision=decision and str(trial.get('status')) in plan.values['rejection_codes']
            decisions.append(decision)
        row['verified']=bool(batch['qualified'] and batch['overlap_observed'] is True
            and batch['distinct_client_connections_observed'] is True and all(decisions))
        if not row['verified']:row['gaps'].append('sampling_parallel_client_overlap_or_independent_decision_unverified')
    result['all_required_parallel_client_controls_verified']=bool(result['groups']) and all(r['verified'] for r in result['groups'])
    return result


class SglangReuseASamplingBatchSender:
    """Approved send_batch(tuple(requests))->one original, once per cohort.

    The existing collector's two threads hand over a planned pair. One thread
    performs one callback after both arrive. No delay/peer timeout is exported
    as transport evidence, and no unsuccessful batch is automatically retried.
    """
    def __init__(self,plan,*,expected,send_batch,executed_source_sha256,peer_timeout=10,transport_timeout=120):
        from .sglang_reuse_a_sampling_trials import SglangReuseASamplingPlan
        from .sglang_reuse_a_field_review import _expected
        if (type(plan) is not SglangReuseASamplingPlan or not callable(send_batch) or not _hash(executed_source_sha256)
                or type(peer_timeout) not in (int,float) or not 0<peer_timeout<=30
                or type(transport_timeout) is not int or not 0<transport_timeout<=120):
            raise ValueError('SGLANG_SAMPLING_BATCH_CONFIGURATION_INVALID')
        self.plan=plan;self.expected=_expected(expected);self.send_batch=send_batch
        self.source=executed_source_sha256;self.peer_timeout=peer_timeout;self.transport_timeout=transport_timeout
        self.condition=threading.Condition();self.seen=set();self.pending={};self.reviews=[];self._retained=[]
        self.specs={n:dict(binding=plan.binding(n,self.expected),body=case['body_sha256']) for n,case in plan.cases.items()}
        if type(plan.groups) is not list or any(type(g) not in (tuple,list) or len(g)!=2 or any(type(n) is not str for n in g) for g in plan.groups):
            raise ValueError('SGLANG_SAMPLING_BATCH_GROUPS_INVALID')
        grouped=[n for group in plan.groups for n in group]
        if (any(len(set(g))!=2 for g in plan.groups) or len(grouped)!=len(set(grouped)) or not set(grouped)<=set(self.specs)):
            raise ValueError('SGLANG_SAMPLING_BATCH_GROUPS_INVALID')
        self.groups={n:tuple(group) for group in plan.groups for n in group}

    def __call__(self,request):
        from .sglang_reuse_a_sampling_trials import SglangReuseASamplingRequest,SglangReuseASamplingOriginal
        if (type(request) is not SglangReuseASamplingRequest or request.case_id not in self.specs
                or request.method!='POST' or request.path!=self.plan.scope['path']
                or request.case_binding_sha256!=self.specs[request.case_id]['binding']
                or request.body_sha256!=self.specs[request.case_id]['body']
                or type(request.body) is not dict or sha256_hex(canonical_json(request.body))!=request.body_sha256):
            raise ValueError('SGLANG_SAMPLING_BATCH_REQUEST_UNMATCHED')
        group=self.groups.get(request.case_id,(request.case_id,));deadline=time.monotonic()+self.peer_timeout
        with self.condition:
            if request.case_id in self.seen:raise ValueError('SGLANG_SAMPLING_BATCH_CASE_ALREADY_ATTEMPTED')
            self.seen.add(request.case_id)
            state=self.pending.setdefault(group,dict(requests={},running=False,done=False,error=None,originals={}))
            if state['done']:raise ValueError('SGLANG_SAMPLING_BATCH_GROUP_ALREADY_CLOSED')
            state['requests'][request.case_id]=request
            if len(state['requests'])==len(group):
                state['running']=True;state['result_deadline']=time.monotonic()+self.transport_timeout;leader=True
            else:leader=False
            if not leader:
                while not state['done'] and not state['running']:
                    remaining=deadline-time.monotonic()
                    if remaining<=0:
                        state.update(done=True,error=ValueError('SGLANG_SAMPLING_BATCH_PEER_UNOBSERVED'))
                        self.condition.notify_all();break
                    self.condition.wait(remaining)
                # The callback has its separately bounded transport lifetime.
                # Waiting for its result creates no qualified timing evidence.
                while state['running'] and not state['done']:
                    remaining=state['result_deadline']-time.monotonic()
                    if remaining<=0:raise ValueError('SGLANG_SAMPLING_BATCH_RESULT_UNOBSERVED')
                    self.condition.wait(min(remaining,30))
                if state['error'] is not None:raise state['error']
                return state['originals'][request.case_id]
        ordered=tuple(state['requests'][n] for n in group)
        try:
            original=self.send_batch(ordered)
            if (type(original) is not SglangReuseASamplingBatchOriginal or type(original.originals) is not dict
                    or set(original.originals)!=set(group)
                    or any(type(v) is not SglangReuseASamplingOriginal for v in original.originals.values())):
                raise ValueError('SGLANG_SAMPLING_BATCH_ORIGINALS_UNMATCHED')
            review=review_sampling_batch(self.plan,ordered,original,executed_source_sha256=self.source,timeout=self.transport_timeout)
            with self.condition:
                self._retained.append(original);self.reviews.append(review)
                state.update(originals=dict(original.originals),done=True,running=False)
                self.condition.notify_all()
        except BaseException as error:
            with self.condition:
                state.update(done=True,running=False,error=error);self.condition.notify_all()
            raise
        return state['originals'][request.case_id]

    def snapshot(self):
        with self.condition:
            return dict(schema='guard-sglang-sampling-batch-sender/1',attempted_cases=sorted(self.seen),
                batches=deepcopy(self.reviews),automatic_retries=0,
                callback_wait_is_transport_evidence=False,producer_authenticated=False,whole_scope_complete=False)
