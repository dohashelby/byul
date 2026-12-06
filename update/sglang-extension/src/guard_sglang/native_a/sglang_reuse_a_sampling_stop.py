"""Read an already-computed stop-tail comparison on an owned Req only.

No output/tail/token/tensor is read, no decode/match/engine function is called.
This is one source instruction boundary, not a finished response/device claim.
"""
import ast,dis,hashlib,hmac,os,threading,time,types
from copy import deepcopy
from dataclasses import dataclass,field
from .sglang_reuse_a_sampling_worker import _verify_loaded_sampling_function
from .sglang_reuse_a_sampling_binding import binding_source_release,BATCH
from .sglang_reuse_a_send_wait import canonical_json,sha256_hex,_hash
from .sglang_reuse_a_recording_context import _context,_integer

POINT='Req._check_str_based_finish'


def stop_fingerprint(key,value):
    if type(key) is not bytes or not 16<=len(key)<=128 or type(value) is not str or not 0<len(value)<=4096:
        return None
    return hmac.new(key,b'guard-sglang-stop-comparison/1\0'+value.encode('utf-8','surrogatepass'),hashlib.sha256).hexdigest()


def _comparison_offsets(raw,code):
    owner=next((n for n in ast.parse(raw).body if type(n) is ast.ClassDef and n.name=='Req'),None)
    functions=[n for n in owner.body if type(n) is ast.FunctionDef and n.name=='_check_str_based_finish'] if owner else []
    if len(functions)!=1:raise ValueError('SGLANG_STOP_SOURCE_ABI_UNSUPPORTED')
    nodes=[n for n in ast.walk(functions[0]) if type(n) is ast.Assign and len(n.targets)==1
        and type(n.targets[0]) is ast.Name and n.targets[0].id=='stop_str_in_tail'
        and type(n.value) is ast.Compare and type(n.value.left) is ast.Name and n.value.left.id=='stop_str'
        and len(n.value.ops)==len(n.value.comparators)==1 and type(n.value.ops[0]) is ast.In
        and type(n.value.comparators[0]) is ast.Name and n.value.comparators[0].id=='tail_str']
    if len(nodes)!=1:raise ValueError('SGLANG_STOP_COMPARISON_ABI_UNSUPPORTED')
    node=nodes[0];instructions=list(dis.get_instructions(code));offsets=[]
    for i,ins in enumerate(instructions[:-1]):
        if ins.opname=='STORE_FAST' and ins.argval=='stop_str_in_tail' and ins.positions.lineno==node.lineno:
            offsets.append(instructions[i+1].offset)
    if len(offsets)!=1:raise ValueError('SGLANG_STOP_INSTRUCTION_ABI_UNSUPPORTED')
    return tuple(offsets)


def _empty_return_offsets(raw,code):
    """Exact final False return after the original stop/regex guard.

    The live provider additionally requires both actual containers empty. A
    fall-through after a nonempty unsuccessful comparison cannot qualify.
    """
    owner=next((n for n in ast.parse(raw).body if type(n) is ast.ClassDef and n.name=='Req'),None)
    nodes=[n for n in owner.body if type(n) is ast.FunctionDef and n.name=='_check_str_based_finish'] if owner else []
    if len(nodes)!=1:raise ValueError('SGLANG_STOP_EMPTY_SOURCE_ABI_UNSUPPORTED')
    body=nodes[0].body
    if (len(body)!=2 or type(body[0]) is not ast.If or body[0].orelse
            or type(body[1]) is not ast.Return or type(body[1].value) is not ast.Constant
            or body[1].value.value is not False):
        raise ValueError('SGLANG_STOP_EMPTY_SOURCE_ABI_UNSUPPORTED')
    expected=ast.parse('len(self.sampling_params.stop_strs)>0 or len(self.sampling_params.stop_regex_strs)>0',mode='eval').body
    if ast.dump(body[0].test,include_attributes=False)!=ast.dump(expected,include_attributes=False):
        raise ValueError('SGLANG_STOP_EMPTY_GUARD_ABI_UNSUPPORTED')
    instructions=list(dis.get_instructions(code));offsets=[]
    for i,ins in enumerate(instructions):
        if ins.positions.lineno!=body[1].lineno:continue
        if ins.opname=='RETURN_CONST' and ins.argval is False:offsets.append(ins.offset)
        elif (ins.opname=='LOAD_CONST' and ins.argval is False and i+1<len(instructions)
                and instructions[i+1].opname=='RETURN_VALUE'):offsets.append(ins.offset)
    # CPython duplicates final returns around exception handlers. Select only
    # the exact false edge of the second original guard comparison.
    guard=body[0].test.values[1]
    selected=[ins.argval for ins in instructions if ins.opname=='POP_JUMP_IF_FALSE'
        and ins.positions.lineno==guard.lineno and ins.positions.col_offset==guard.col_offset
        and ins.positions.end_lineno==guard.end_lineno and ins.positions.end_col_offset==guard.end_col_offset
        and ins.argval in offsets]
    if len(selected)!=1:raise ValueError('SGLANG_STOP_EMPTY_INSTRUCTION_ABI_UNSUPPORTED')
    return tuple(selected)


@dataclass(frozen=True)
class SglangReuseAStopComparisonSite:
    version:str
    source_sha256:str
    code_sha256:str
    offsets:tuple
    code:types.CodeType=field(repr=False)
    point:str=POINT
    module:str=BATCH
    empty_offsets:tuple=()


def prepare_stop_site(original,*,version,source_path,code_digest):
    pin=dict(binding_source_release(version)['modules'][BATCH],module=BATCH)
    raw,digest=_verify_loaded_sampling_function(original,pin=pin,point=POINT,source_path=source_path,code_digest=code_digest)
    return SglangReuseAStopComparisonSite(version,pin['sha256'],digest,_comparison_offsets(raw,original.__code__),original.__code__,
        empty_offsets=_empty_return_offsets(raw,original.__code__))


def stop_site_descriptor(site):
    result=dict(version=site.version,point=site.point,module=site.module,source_sha256=site.source_sha256,
        code_sha256=site.code_sha256,offsets=list(site.offsets),producer_authenticated=False)
    if site.empty_offsets:result['empty_offsets']=list(site.empty_offsets)
    return result


def stop_site_from_descriptor(value,*,version):
    pin=binding_source_release(version)['modules'][BATCH]
    keys={'version','point','module','source_sha256','code_sha256','offsets','producer_authenticated'}
    if (type(value) is not dict or set(value) not in (keys,keys|{'empty_offsets'})
            or value['version']!=version or value['point']!=POINT or value['module']!=BATCH
            or value['source_sha256']!=pin['sha256'] or not _hash(value['code_sha256'])
            or value['producer_authenticated'] is not False or type(value['offsets']) is not list
            or len(value['offsets'])!=1 or not _integer(value['offsets'][0])):
        raise ValueError('SGLANG_STOP_SITE_INVALID')
    empty=value.get('empty_offsets',[])
    if ('empty_offsets' in value and (type(empty) is not list or len(empty)!=1
            or not _integer(empty[0]) or empty[0] in value['offsets'])):
        raise ValueError('SGLANG_STOP_EMPTY_SITE_INVALID')
    return SglangReuseAStopComparisonSite(version,pin['sha256'],value['code_sha256'],tuple(value['offsets']),None,
        empty_offsets=tuple(empty))


class SglangReuseAStopComparisonObserver:
    def __init__(self,site,*,binding_provider,context_provider,emit,max_events=256):
        if (type(site) is not SglangReuseAStopComparisonSite or type(site.code) is not types.CodeType
                or not all(callable(v) for v in (binding_provider,context_provider,emit))
                or type(max_events) is not int or not 1<=max_events<=1024):
            raise ValueError('SGLANG_STOP_OBSERVER_DEPENDENCY_INVALID')
        stop_site_from_descriptor(stop_site_descriptor(site),version=site.version)
        self.site=site;self.binding=binding_provider;self.context=context_provider;self.emit=emit
        self.pid=os.getpid();self.maximum=max_events;self.count=0;self.lock=threading.Lock()

    def instruction(self,code,offset,frame):
        if self.pid!=os.getpid() or code is not self.site.code or frame.f_code is not code:return
        empty=offset in self.site.empty_offsets
        if offset not in self.site.offsets and not empty:return
        context=self.context()
        if not _context(context) or context['pid']!=os.getpid():return
        # The private provider checks actual Req type/source and live membership
        # before reading even the requested stop literal or comparison boolean.
        binding=self.binding(self.site,frame,empty=True) if empty else self.binding(self.site,frame)
        if empty:
            hashes={'scope_sha256','native_request_hmac_sha256','membership_record_sha256','source_receipt_sha256','context_sha256'}
            if (type(binding) is not dict or set(binding)!=hashes|{'stop_count','regex_count'}
                    or any(not _hash(binding[k]) for k in hashes)
                    or binding['context_sha256']!=sha256_hex(canonical_json(context))
                    or any(type(binding[k]) is not int or binding[k]!=0 for k in ('stop_count','regex_count'))):return
            with self.lock:
                if self.count>=self.maximum:return
                self.count+=1;sequence=self.count
            self.emit('STOP_EMPTY',dict(schema='guard-sglang-empty-stop-branch-event/1',version=self.site.version,
                point=POINT,module=BATCH,source_sha256=self.site.source_sha256,code_sha256=self.site.code_sha256,
                instruction_offset=offset,sequence=sequence,context=dict(context),monotonic_ns=time.monotonic_ns(),
                thread_id=threading.get_native_id(),**binding,output_values_read=False,full_stop_decision_verified=False,
                device_completion_verified=False,producer_authenticated=False,whole_scope_complete=False))
            return
        keys={'scope_sha256','native_request_hmac_sha256','membership_record_sha256','source_receipt_sha256','context_sha256','stop_value_hmac_sha256','tail_comparison_result'}
        if (type(binding) is not dict or set(binding)!=keys or binding['context_sha256']!=sha256_hex(canonical_json(context))
                or any(not _hash(binding[k]) for k in keys-{'tail_comparison_result'})
                or type(binding['tail_comparison_result']) is not bool):return
        with self.lock:
            if self.count>=self.maximum:return
            self.count+=1;sequence=self.count
        self.emit('STOP_COMPARE',dict(schema='guard-sglang-stop-comparison-event/1',version=self.site.version,
            point=POINT,module=BATCH,source_sha256=self.site.source_sha256,code_sha256=self.site.code_sha256,
            instruction_offset=offset,sequence=sequence,context=dict(context),monotonic_ns=time.monotonic_ns(),
            thread_id=threading.get_native_id(),**binding,output_values_read=False,full_stop_decision_verified=False,
            device_completion_verified=False,producer_authenticated=False,whole_scope_complete=False))


def review_stop_events(events,site,*,scopes):
    if type(events) is not list or len(events)>1024 or type(scopes) is not dict:
        raise ValueError('SGLANG_STOP_EVENT_SET_INVALID')
    if site is None:
        if events:raise ValueError('SGLANG_STOP_SITE_MISSING')
        return dict(records=[],empty_records=[],event_bound_reached=False,producer_authenticated=False,whole_scope_complete=False)
    stop_site_from_descriptor(stop_site_descriptor(site),version=site.version)
    selected={sha256_hex(canonical_json(s)):s for s in scopes.values()};records=[];empty_records=[];last=0
    hashes={'source_sha256','code_sha256','scope_sha256','native_request_hmac_sha256','membership_record_sha256','source_receipt_sha256','context_sha256','stop_value_hmac_sha256'}
    flags={'output_values_read','full_stop_decision_verified','device_completion_verified','producer_authenticated','whole_scope_complete'}
    keys={'schema','version','point','module','instruction_offset','sequence','context','monotonic_ns','thread_id','tail_comparison_result',*hashes,*flags}
    for event in events:
        empty=type(event) is dict and event.get('schema')=='guard-sglang-empty-stop-branch-event/1'
        actual_hashes=hashes-{'stop_value_hmac_sha256'} if empty else hashes
        actual_keys=(keys-{'stop_value_hmac_sha256','tail_comparison_result'})|{'stop_count','regex_count'} if empty else keys
        if type(event) is not dict or set(event)!=actual_keys:raise ValueError('SGLANG_STOP_EVENT_INVALID')
        scope=selected.get(event['scope_sha256']) if _hash(event['scope_sha256']) else None
        if (event['schema']!=('guard-sglang-empty-stop-branch-event/1' if empty else 'guard-sglang-stop-comparison-event/1') or event['version']!=site.version
                or event['point']!=POINT or event['module']!=BATCH or event['source_sha256']!=site.source_sha256
                or event['code_sha256']!=site.code_sha256 or any(not _hash(event[k]) for k in actual_hashes)
                or any(event[k] is not False for k in flags)
                or (any(type(event[k]) is not int or event[k]!=0 for k in ('stop_count','regex_count')) if empty
                    else type(event['tail_comparison_result']) is not bool)
                or type(event['instruction_offset']) is not int
                or event['instruction_offset'] not in (site.empty_offsets if empty else site.offsets)
                or not _integer(event['sequence'],1) or event['sequence']<=last or not _context(event['context'])
                or event['context_sha256']!=sha256_hex(canonical_json(event['context']))
                or not _integer(event['thread_id'],1) or not _integer(event['monotonic_ns']) or scope is None
                or not scope['window_ns']['start_ns']<=event['monotonic_ns']<=scope['window_ns']['end_ns']):
            raise ValueError('SGLANG_STOP_EVENT_BINDING_INVALID')
        last=event['sequence'];(empty_records if empty else records).append(dict(event))
    return dict(records=records,empty_records=empty_records,event_bound_reached=len(events)>=256,producer_authenticated=False,whole_scope_complete=False)


def compare_requested_stop_literals(plan,cohort,case_id,native_review,private_original):
    """After sealed same-case identity review, compare private requested HMACs.

    A false tail match is a valid comparison observation; it says nothing about
    the subsequent decoded-text branch, delivery or the full stop condition.
    """
    from .sglang_reuse_a_sampling_identity import check_sampling_private_session
    from .sglang_reuse_a_identity_sensor import decode_key
    check_sampling_private_session(cohort,private_original)
    _,key,key_sha=decode_key(private_original)
    if (case_id not in plan.cases or type(native_review) is not dict
            or native_review.get('schema')!='guard-sglang-sampling-trial-native-review/1'
            or type(native_review.get('cases')) is not dict or case_id not in native_review['cases']):
        raise ValueError('SGLANG_STOP_CASE_REVIEW_INVALID')
    case=native_review['cases'][case_id];stop=plan.body(case_id).get('stop')
    native_name=cohort.get('logical_to_native_case',{}).get(case_id)
    selected=cohort['prepared']['cohort_selection_scopes'].get(native_name)
    if (type(case) is not dict or type(selected) is not dict
            or case.get('scope_sha256')!=sha256_hex(canonical_json(selected))):
        raise ValueError('SGLANG_STOP_CASE_SCOPE_UNMATCHED')
    result=dict(schema='guard-sglang-requested-stop-comparison/1',case_id=case_id,
        private_session_sha256=key_sha,requested_stop_present=stop is not None,
        requested_stop_hmacs=[],observed_stop_hmacs=[],all_requested_stops_compared=False,
        tail_true_comparisons=0,tail_false_comparisons=0,gaps=[],
        full_stop_decision_verified=False,device_completion_verified=False,
        current_source_target_actor_qualified=False,producer_authenticated=False,whole_scope_complete=False)
    if stop is None:return result
    if type(stop) is str:stop=[stop]
    if (type(stop) is not list or len(stop)>8
            or any(type(v) is not str or not 0<len(v)<=4096 for v in stop)):
        result['gaps'].append('sampling_requested_stop_shape_unsupported');return result
    wanted={stop_fingerprint(key,v) for v in stop};events=case.get('stop_comparison_candidates',[])
    result['requested_stop_hmacs']=sorted(wanted)
    if type(events) is not list:raise ValueError('SGLANG_STOP_CASE_EVENTS_INVALID')
    actual=set()
    for event in events:
        if (type(event) is not dict or event.get('scope_sha256')!=case.get('scope_sha256')
                or event.get('native_request_hmac_sha256')!=case.get('native_request_hmac_sha256')
                or not _hash(event.get('membership_record_sha256')) or not _hash(event.get('source_receipt_sha256'))
                or not _hash(event.get('stop_value_hmac_sha256')) or type(event.get('tail_comparison_result')) is not bool):
            raise ValueError('SGLANG_STOP_CASE_EVENTS_UNMATCHED')
        actual.add(event['stop_value_hmac_sha256'])
        result['tail_true_comparisons' if event['tail_comparison_result'] else 'tail_false_comparisons']+=1
    result['observed_stop_hmacs']=sorted(actual)
    # A witnessed empty guard path is distinct from a literal comparison.
    if stop==[]:
        empty=case.get('empty_stop_branch_candidates',[])
        if type(empty) is not list:raise ValueError('SGLANG_STOP_EMPTY_CASE_EVENTS_INVALID')
        for event in empty:
            if (type(event) is not dict or event.get('schema')!='guard-sglang-empty-stop-branch-event/1'
                    or event.get('scope_sha256')!=case.get('scope_sha256')
                    or event.get('native_request_hmac_sha256')!=case.get('native_request_hmac_sha256')
                    or any(not _hash(event.get(k)) for k in ('membership_record_sha256','source_receipt_sha256'))
                    or any(type(event.get(k)) is not int or event[k]!=0 for k in ('stop_count','regex_count'))):
                raise ValueError('SGLANG_STOP_EMPTY_CASE_EVENTS_UNMATCHED')
        result['empty_stop_worker_branch_observed']=bool(empty)
        result['empty_stop_branch_events_sha256']=sha256_hex(canonical_json(empty))
        if not empty:result['gaps'].append('sampling_empty_stop_worker_branch_unobserved')
    # Empty stop never creates a comparison proof by vacuous truth.
    result['all_requested_stops_compared']=bool(wanted) and wanted==actual
    if wanted-actual:result['gaps'].append('sampling_requested_stop_comparison_unobserved')
    if actual-wanted:result['gaps'].append('sampling_observed_stop_not_in_original_request')
    return result


@dataclass(frozen=True)
class SglangReuseAStopInputCapture:
    version:str
    scope_sha256:str
    policy_values_sha256:str
    case_id:str
    body_sha256:str
    native_case_sha256:str
    private_session_sha256:str
    review_sha256:str
    review:dict=field(repr=False)


def capture_requested_stop_literals(plan,cohort,case_id,native_review,private_original):
    """Private trusted collector only; no JSON receipt or installed grant."""
    result=compare_requested_stop_literals(plan,cohort,case_id,native_review,private_original)
    return SglangReuseAStopInputCapture(plan.scope['version'],plan.scope_sha,plan.policy_sha,case_id,
        sha256_hex(canonical_json(plan.body(case_id))),sha256_hex(canonical_json(native_review['cases'][case_id])),
        result['private_session_sha256'],sha256_hex(canonical_json(result)),deepcopy(result))


def qualified_stop_input_review(plan,case_id,case,capture):
    """Additional consistency proof after the existing current-worker receipt.

    Exact source/actor/worker authority still comes from that separate protected
    native-case receipt. This proof binds the private requested literals only.
    """
    if type(capture) is not SglangReuseAStopInputCapture:return None
    if (capture.version!=plan.scope['version'] or capture.scope_sha256!=plan.scope_sha
            or capture.policy_values_sha256!=plan.policy_sha or capture.case_id!=case_id
            or capture.body_sha256!=sha256_hex(canonical_json(plan.body(case_id)))
            or capture.native_case_sha256!=sha256_hex(canonical_json(case))
            or capture.private_session_sha256!=plan.scope['identity_session_sha256']
            or type(capture.review) is not dict or capture.review_sha256!=sha256_hex(canonical_json(capture.review))):
        raise ValueError('SGLANG_STOP_INPUT_CAPTURE_UNMATCHED')
    result=capture.review
    expected={'schema','case_id','private_session_sha256','requested_stop_present','requested_stop_hmacs',
        'observed_stop_hmacs','all_requested_stops_compared','tail_true_comparisons','tail_false_comparisons',
        'gaps','full_stop_decision_verified','device_completion_verified','current_source_target_actor_qualified',
        'producer_authenticated','whole_scope_complete'}
    empty_requested=plan.body(case_id).get('stop')==[]
    if empty_requested:expected|={'empty_stop_worker_branch_observed','empty_stop_branch_events_sha256'}
    if (set(result)!=expected or result['schema']!='guard-sglang-requested-stop-comparison/1'
            or result['case_id']!=case_id or result['private_session_sha256']!=capture.private_session_sha256
            or result['requested_stop_present'] is not True or type(result['all_requested_stops_compared']) is not bool
            or any(result[k] is not False for k in ('full_stop_decision_verified','device_completion_verified',
                'current_source_target_actor_qualified','producer_authenticated','whole_scope_complete'))
            or type(result['gaps']) is not list or any(type(s) is not str for s in result['gaps'])
            or any(type(result[k]) is not int or result[k]<0 for k in ('tail_true_comparisons','tail_false_comparisons'))):
        raise ValueError('SGLANG_STOP_INPUT_CAPTURE_INVALID')
    for name in ('requested_stop_hmacs','observed_stop_hmacs'):
        hashes=result[name]
        if type(hashes) is not list or any(not _hash(v) for v in hashes) or hashes!=sorted(set(hashes)):
            raise ValueError('SGLANG_STOP_INPUT_CAPTURE_INVALID')
    events=case.get('stop_comparison_candidates',[])
    if (type(events) is not list or any(type(e) is not dict or not _hash(e.get('stop_value_hmac_sha256'))
            or type(e.get('tail_comparison_result')) is not bool for e in events)
            or result['observed_stop_hmacs']!=sorted({e['stop_value_hmac_sha256'] for e in events})
            or result['tail_true_comparisons']!=sum(e['tail_comparison_result'] is True for e in events)
            or result['tail_false_comparisons']!=sum(e['tail_comparison_result'] is False for e in events)
            or result['all_requested_stops_compared']!=(bool(result['requested_stop_hmacs'])
                and result['requested_stop_hmacs']==result['observed_stop_hmacs'])):
        raise ValueError('SGLANG_STOP_INPUT_CAPTURE_EVENTS_UNMATCHED')
    if empty_requested:
        events=case.get('empty_stop_branch_candidates',[])
        if (type(events) is not list or type(result['empty_stop_worker_branch_observed']) is not bool
                or result['empty_stop_worker_branch_observed']!=bool(events)
                or result['empty_stop_branch_events_sha256']!=sha256_hex(canonical_json(events))
                or result['requested_stop_hmacs'] or result['observed_stop_hmacs']
                or any(type(e) is not dict or e.get('schema')!='guard-sglang-empty-stop-branch-event/1'
                    or e.get('scope_sha256')!=case.get('scope_sha256')
                    or e.get('native_request_hmac_sha256')!=case.get('native_request_hmac_sha256')
                    or any(type(e.get(k)) is not int or e[k]!=0 for k in ('stop_count','regex_count')) for e in events)):
            raise ValueError('SGLANG_STOP_EMPTY_CAPTURE_EVENTS_UNMATCHED')
    return deepcopy(result)
