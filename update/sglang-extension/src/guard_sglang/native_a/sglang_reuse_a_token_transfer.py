"""Existing CPU prefill staging call and original return, no tensor reads.

This source-bound observation covers CPU integer arguments and the assigned
staging object. It does not observe H2D completion, final worker/device token
values, cached-prefix consumption or resource return.
"""
import ast,dis,json,os,sys,threading,time,types
from array import array
from dataclasses import dataclass,field
from pathlib import Path
from .sglang_reuse_a_sampling_worker import _verify_loaded_sampling_function,SglangReuseASamplingRowBinding
from .sglang_reuse_a_sampling_binding import BATCH
from .sglang_reuse_a_send_wait import canonical_json,sha256_hex,_hash
from .sglang_reuse_a_recording_context import _context
from .sglang_reuse_a_token_witness import token_sequence_witness,MAX_TOKENS
from .sglang_reuse_a_input_path_sensor import SglangReuseANativeMembership,SglangReuseANativeMembershipCohort

CATALOG_SHA256='03b2fd88b1e568f2dfb3ff0673d206c9992774054f0c5193132741a8682d42bc'
COMMON='sglang.srt.utils.common'
POINT='ScheduleBatch.prepare_for_extend'
HELPER='flatten_arrays_to_pinned_cpu'


def transfer_source_release(version):
    raw=Path(__file__).with_name('assets').joinpath('sglang_reuse_a_token_transfer_sources.json').read_bytes()
    if sha256_hex(raw)!=CATALOG_SHA256:raise ValueError('SGLANG_TOKEN_TRANSFER_CATALOG_CHANGED')
    rows=[r for r in json.loads(raw)['releases'] if r['version']==version]
    if len(rows)!=1:raise ValueError('SGLANG_TOKEN_TRANSFER_VERSION_UNSUPPORTED')
    return rows[0]


@dataclass(frozen=True)
class SglangReuseATokenTransferSite:
    version:str
    point:str
    module:str
    source_sha256:str
    code_sha256:str
    helper_sha256:str
    helper_code_sha256:str
    offsets:tuple
    returns:tuple
    code:types.CodeType=field(repr=False)
    helper:object=field(repr=False)


def prepare_transfer_site(original,helper,*,version,source_path,helper_path,code_digest):
    pins=transfer_source_release(version)['modules'];pin=pins[BATCH]
    raw,digest=_verify_loaded_sampling_function(original,pin=pin,point=POINT,source_path=source_path,code_digest=code_digest)
    _,helper_digest=_verify_loaded_sampling_function(helper,pin=pins[COMMON],point=HELPER,source_path=helper_path,code_digest=code_digest)
    owner=next((n for n in ast.parse(raw).body if type(n) is ast.ClassDef and n.name=='ScheduleBatch'),None)
    functions=[n for n in owner.body if type(n) is ast.FunctionDef and n.name=='prepare_for_extend'] if owner else []
    calls=[n for f in functions for n in ast.walk(f) if type(n) is ast.Call and type(n.func) is ast.Name
        and n.func.id==HELPER and len(n.args)==2 and all(type(v) is ast.Name for v in n.args)
        and [v.id for v in n.args]==['input_ids','_pin']]
    offsets=[];returns=[]
    for i in dis.get_instructions(original.__code__):
        if i.opname in {'RETURN_VALUE','RETURN_CONST'}:returns.append(i.offset)
        if i.opname not in {'CALL','CALL_KW'}:continue
        p=i.positions
        if any((p.lineno,p.end_lineno,p.col_offset,p.end_col_offset)==(n.lineno,n.end_lineno,n.col_offset,n.end_col_offset) for n in calls):offsets.append(i.offset)
    if len(functions)!=1 or len(calls)!=1 or len(offsets)!=1 or not returns:
        raise ValueError('SGLANG_TOKEN_TRANSFER_CALLSITE_UNSUPPORTED')
    return SglangReuseATokenTransferSite(version,POINT,BATCH,pin['sha256'],digest,pins[COMMON]['sha256'],
        helper_digest,tuple(offsets),tuple(returns),original.__code__,helper)


class SglangReuseATokenTransferObserver:
    def __init__(self,site,*,batch_class,tensor_class,binding_provider,membership,fields,object_fingerprint,context_provider,emit,max_events=256):
        if (type(site) is not SglangReuseATokenTransferSite or type(site.code) is not types.CodeType
                or type(batch_class) is not type or not isinstance(tensor_class,type)
                or type(membership) not in (SglangReuseANativeMembership,SglangReuseANativeMembershipCohort)
                or not all(callable(v) for v in (binding_provider,fields,object_fingerprint,context_provider,emit))
                or type(max_events) is not int or not 1<=max_events<=1024):
            raise ValueError('SGLANG_TOKEN_TRANSFER_DEPENDENCY_INVALID')
        self.site=site;self.cls=batch_class;self.tensor_cls=tensor_class;self.bindings=binding_provider
        self.member=membership;self.fields=fields;self.object_id=object_fingerprint;self.context=context_provider
        self.emit=emit;self.maximum=max_events;self.pid=os.getpid();self.lock=threading.RLock();self.count=0;self.pending={}

    def _frame(self,frame):
        if self.pid!=os.getpid() or frame.f_code is not self.site.code or type(frame.f_locals.get('self')) is not self.cls:return None
        ctx=self.context()
        return ctx if _context(ctx) and ctx['pid']==os.getpid() else None

    def call(self,code,offset,callable_object,arg0,frame):
        if code is not self.site.code or offset not in self.site.offsets or callable_object is not self.site.helper:return
        context=self._frame(frame)
        if context is None or type(arg0) is not list or arg0 is not frame.f_locals.get('input_ids'):return
        local=frame.f_locals;batch=local['self'];reqs=self.fields(batch).get('reqs')
        prefixes=local.get('prefix_lens');lengths=local.get('extend_lens')
        if (type(reqs) is not list or type(prefixes) is not list or type(lengths) is not list
                or not 0<len(reqs)<=4096 or not len(reqs)==len(arg0)==len(prefixes)==len(lengths)):return
        rows=self.bindings(self.site,frame)
        if type(rows) is not tuple or not 1<=len(rows)<=64:return
        captured=[];total=0;context_sha=sha256_hex(canonical_json(context))
        for row in rows:
            if type(row) is not SglangReuseASamplingRowBinding or row.context_sha256!=context_sha:return
            index=row.row_index
            if type(index) is not int or not 0<=index<len(reqs):return
            selected=(self.member if type(self.member) is SglangReuseANativeMembership and self.member.scope_sha256==row.scope_sha256
                else self.member.by_scope.get(row.scope_sha256) if type(self.member) is SglangReuseANativeMembershipCohort else None)
            if selected is None:return
            origin=self.fields(reqs[index]).get('origin_input_ids');part=arg0[index]
            prefix=prefixes[index];length=lengths[index]
            if (type(part) is not array or part.typecode!='q' or part.itemsize!=8
                    or type(origin) not in (list,array) or type(prefix) is not int or prefix<0
                    or type(length) is not int or length<0 or len(part)!=length):return
            total+=len(origin)+len(part)
            if total>MAX_TOKENS:return
            whole=token_sequence_witness(origin,key=selected.key);suffix=token_sequence_witness(part,key=selected.key)
            if whole is None or suffix is None:return
            captured.append(dict(binding=row,origin=whole,extend=suffix,prefix_tokens=prefix,extend_tokens=length))
        key=(threading.get_native_id(),id(frame))
        with self.lock:
            if len(self.pending)>=64:return
            active=dict(operation=sha256_hex(os.urandom(32)),rows=captured,context=context)
            self.pending[key]=active;self._write(active,offset,'existing_cpu_staging_call',None)

    def returned(self,code,offset,frame):
        if code is not self.site.code or offset not in self.site.returns:return
        context=self._frame(frame)
        if context is None:return
        key=(threading.get_native_id(),id(frame))
        with self.lock:
            active=self.pending.pop(key,None)
            if active is None or active['context']!=context:return
            value=self.fields(frame.f_locals['self']).get('prefill_input_ids_cpu')
            assigned=(value is frame.f_locals.get('pinned_input_ids') and type(value) is self.tensor_cls)
            self._write(active,offset,'native_python_return',self.object_id(value) if assigned else None)

    def _write(self,active,offset,stage,staging):
        for data in active['rows']:
            if self.count>=self.maximum:return
            row=data['binding'];self.count+=1
            self.emit('TOKEN_TRANSFER',dict(schema='guard-sglang-token-cpu-transfer-event/1',version=self.site.version,
                point=self.site.point,module=self.site.module,source_sha256=self.site.source_sha256,code_sha256=self.site.code_sha256,
                helper_sha256=self.site.helper_sha256,helper_code_sha256=self.site.helper_code_sha256,
                instruction_offset=offset,stage=stage,context=active['context'],monotonic_ns=time.monotonic_ns(),
                thread_id=threading.get_native_id(),operation_sha256=active['operation'],scope_sha256=row.scope_sha256,
                native_request_hmac_sha256=row.native_request_hmac_sha256,membership_record_sha256=row.membership_record_sha256,
                source_receipt_sha256=row.source_receipt_sha256,row_index=row.row_index,origin=data['origin'],extend=data['extend'],
                prefix_tokens=data['prefix_tokens'],extend_tokens=data['extend_tokens'],staging_object_hmac_sha256=staging,
                cpu_staging_assignment_observed=staging is not None,worker_device_consumption_verified=False,
                device_completion_verified=False,token_values_retained=False,producer_authenticated=False,whole_scope_complete=False))

    def snapshot(self):
        with self.lock:return dict(events=self.count,pending_native_returns=len(self.pending),
            event_bound_reached=self.count>=self.maximum,worker_device_consumption_verified=False,whole_scope_complete=False)


def transfer_site_from_descriptor(value,*,version):
    from .sglang_reuse_a_recording_context import _integer
    keys={'version','point','module','source_sha256','code_sha256','helper_sha256','helper_code_sha256','offsets','returns','producer_authenticated'}
    pins=transfer_source_release(version)['modules']
    if (type(value) is not dict or set(value)!=keys or value['version']!=version or value['point']!=POINT
            or value['module']!=BATCH or value['source_sha256']!=pins[BATCH]['sha256'] or value['helper_sha256']!=pins[COMMON]['sha256']
            or any(not _hash(value[k]) for k in ('code_sha256','helper_code_sha256'))
            or type(value['offsets']) is not list or len(value['offsets'])!=1 or not _integer(value['offsets'][0])
            or type(value['returns']) is not list or not 1<=len(value['returns'])<=16
            or any(not _integer(i) for i in value['returns']) or len(set(value['returns']))!=len(value['returns'])
            or value['producer_authenticated'] is not False):raise ValueError('SGLANG_TOKEN_TRANSFER_SITE_INVALID')
    return SglangReuseATokenTransferSite(version,POINT,BATCH,value['source_sha256'],value['code_sha256'],
        value['helper_sha256'],value['helper_code_sha256'],tuple(value['offsets']),tuple(value['returns']),None,None)


def review_transfer_events(events,site,*,scopes):
    from .sglang_reuse_a_recording_context import _integer
    if type(events) is not list or len(events)>1024 or type(scopes) is not dict:
        raise ValueError('SGLANG_TOKEN_TRANSFER_EVENTS_INVALID')
    if site is None:
        if events:raise ValueError('SGLANG_TOKEN_TRANSFER_SITE_UNOBSERVED')
        return dict(pairs=[],incomplete_native_returns=0,worker_device_consumption_verified=False,whole_scope_complete=False)
    if type(site) is not SglangReuseATokenTransferSite:raise ValueError('SGLANG_TOKEN_TRANSFER_SITE_INVALID')
    transfer_site_from_descriptor(dict(version=site.version,point=site.point,module=site.module,
        source_sha256=site.source_sha256,code_sha256=site.code_sha256,helper_sha256=site.helper_sha256,
        helper_code_sha256=site.helper_code_sha256,offsets=list(site.offsets),returns=list(site.returns),
        producer_authenticated=False),version=site.version)
    selected={sha256_hex(canonical_json(s)):s for s in scopes.values()}
    keys={'schema','version','point','module','source_sha256','code_sha256','helper_sha256','helper_code_sha256',
        'instruction_offset','stage','context','monotonic_ns','thread_id','operation_sha256','scope_sha256',
        'native_request_hmac_sha256','membership_record_sha256','source_receipt_sha256','row_index','origin','extend',
        'prefix_tokens','extend_tokens','staging_object_hmac_sha256','cpu_staging_assignment_observed',
        'worker_device_consumption_verified','device_completion_verified','token_values_retained','producer_authenticated','whole_scope_complete'}
    active={};seen=set();pairs=[]
    def witness(value):
        return (type(value) is dict and set(value)=={'schema','tokens','sequence_hmac_sha256','token_values_retained'}
            and value['schema']=='guard-sglang-owned-token-sequence-witness/1' and _integer(value['tokens'])
            and value['tokens']<=MAX_TOKENS and _hash(value['sequence_hmac_sha256']) and value['token_values_retained'] is False)
    for row in events:
        if type(row) is not dict or set(row)!=keys:raise ValueError('SGLANG_TOKEN_TRANSFER_EVENT_INVALID')
        stage=row['stage'];staging=row['staging_object_hmac_sha256']
        if (row['schema']!='guard-sglang-token-cpu-transfer-event/1'
                or any(row[k]!=getattr(site,k) for k in ('version','point','module','source_sha256','code_sha256','helper_sha256','helper_code_sha256'))
                or not _hash(row['scope_sha256']) or row['scope_sha256'] not in selected or not _context(row['context']) or not _integer(row['monotonic_ns'])
                or not _integer(row['instruction_offset'])
                or any(not _hash(row[k]) for k in ('operation_sha256','native_request_hmac_sha256','membership_record_sha256','source_receipt_sha256'))
                or not _integer(row['thread_id']) or not _integer(row['row_index']) or row['row_index']>=64
                or not _integer(row['prefix_tokens']) or not _integer(row['extend_tokens'])
                or not witness(row['origin']) or not witness(row['extend']) or row['extend']['tokens']!=row['extend_tokens']
                or type(stage) is not str or stage not in {'existing_cpu_staging_call','native_python_return'}
                or row['instruction_offset'] not in (site.offsets if stage=='existing_cpu_staging_call' else site.returns)
                or any(row[k] is not False for k in ('worker_device_consumption_verified','device_completion_verified','token_values_retained','producer_authenticated','whole_scope_complete'))
                or type(row['cpu_staging_assignment_observed']) is not bool
                or row['cpu_staging_assignment_observed'] is not (staging is not None)
                or staging is not None and (not _hash(staging) or stage!='native_python_return')):
            raise ValueError('SGLANG_TOKEN_TRANSFER_BINDING_INVALID')
        key=(sha256_hex(canonical_json(row['context'])),row['thread_id'],row['operation_sha256'],row['row_index'])
        if stage=='existing_cpu_staging_call':
            if key in seen:raise ValueError('SGLANG_TOKEN_TRANSFER_OPERATION_REUSED')
            seen.add(key);active[key]=row;continue
        first=active.pop(key,None)
        fixed=keys-{'instruction_offset','stage','monotonic_ns','staging_object_hmac_sha256','cpu_staging_assignment_observed'}
        if first is None or row['monotonic_ns']<first['monotonic_ns'] or any(first[k]!=row[k] for k in fixed):
            raise ValueError('SGLANG_TOKEN_TRANSFER_RETURN_UNPAIRED')
        pairs.append(dict(call=first,returned=row,cpu_staging_assignment_observed=row['cpu_staging_assignment_observed'],
            full_uncached_origin_staged=(row['cpu_staging_assignment_observed'] and row['prefix_tokens']==0 and row['origin']==row['extend']),
            worker_device_consumption_verified=False,whole_scope_complete=False))
    return dict(pairs=pairs,incomplete_native_returns=len(active),worker_device_consumption_verified=False,whole_scope_complete=False)


def frontend_transfer_candidates(frontend_reviews,transfer_reviews):
    """Native RID/witness scope joins; no cross-process monotonic ordering."""
    if type(frontend_reviews) is not list or type(transfer_reviews) is not list:
        raise ValueError('SGLANG_TOKEN_TRANSFER_FRONTEND_SET_INVALID')
    results=[]
    for review in frontend_reviews:
        for front in review['pairs']:
            if not front['unique_renderer'] or not front['same_keyed_token_values']:continue
            dto=front['dto'];candidates=[]
            for transfer in transfer_reviews:
                for pair in transfer['pairs']:
                    call=pair['call']
                    if any(call[k]!=dto[k] for k in ('scope_sha256','native_request_hmac_sha256','source_receipt_sha256')):continue
                    candidates.append(dict(membership_record_sha256=call['membership_record_sha256'],context=call['context'],
                        cpu_staging_assignment_observed=pair['cpu_staging_assignment_observed'],
                        same_frontend_and_scheduler_origin_values=call['origin']==dto['tokens'],
                        full_uncached_staging_values_match=pair['full_uncached_origin_staged'] and call['origin']==dto['tokens'],
                        cached_prefix_tokens=call['prefix_tokens'],extend_tokens=call['extend_tokens']))
            results.append(dict(scope_sha256=dto['scope_sha256'],native_request_hmac_sha256=dto['native_request_hmac_sha256'],
                candidates=candidates,unique_transfer=len(candidates)==1,worker_device_consumption_verified=False,whole_scope_complete=False))
    return dict(schema='guard-sglang-token-frontend-cpu-staging-candidates/1',cases=results,
        actual_source_target_qualified=False,worker_device_consumption_verified=False,whole_scope_complete=False)
