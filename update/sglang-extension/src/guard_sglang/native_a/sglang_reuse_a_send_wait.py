"""Passive awaited-ASGI-send metadata, never body contents or recipient proof.

The wrapper is installed only inside an already admitted SGLang invocation.
It never selects requests, opens a connection, calls receive, retries a send,
changes a message, waits on a device, or computes body/token digests.
"""
from dataclasses import dataclass
import os
import json
import hashlib
import re
import threading
import time

from .sglang_reuse_a_recording_context import _context, _integer


def canonical_json(value):
    # Same canonical byte rule as the upstream host contract, kept stdlib-only
    # for source installation where the guard host package is not installed.
    return json.dumps(value,sort_keys=True,ensure_ascii=False,separators=(',',':')).encode('utf-8')


def sha256_hex(value):return hashlib.sha256(value).hexdigest()


def _hash(value):
    return type(value) is str and re.fullmatch('[0-9a-f]{64}',value) is not None


@dataclass(frozen=True)
class SglangReuseASendBinding:
    source_scope_sha256: str
    external_request_hmac_sha256: str
    asgi_invocation_hmac_sha256: str
    attempt_hmac_sha256: str | None
    context_sha256: str


def _binding(value):
    if (type(value) is not SglangReuseASendBinding
            or any(not _hash(getattr(value,key)) for key in
                ('source_scope_sha256','external_request_hmac_sha256',
                 'asgi_invocation_hmac_sha256','context_sha256'))
            or value.attempt_hmac_sha256 is not None and not _hash(value.attempt_hmac_sha256)):
        raise ValueError('SGLANG_SEND_WAIT_BINDING_INVALID')
    return value


def wrap_send(send, *, binding, fingerprint, emit, context_provider, app_closed,
              window_ns):
    """Observe exactly one call of the same awaited callback per message.

    Binding is a current internal capability; no JSON capability loader exists.
    The Main-owned current-source identity bootstrap supplies the exact private
    fingerprint and native process/clock context after request admission.
    Duration includes event-loop scheduling/backpressure, not pure I/O latency.
    """
    binding=_binding(binding)
    if (not all(callable(value) for value in (send,fingerprint,emit,context_provider,app_closed))
            or type(window_ns) is not dict or set(window_ns)!={'start_ns','end_ns'}
            or not all(_integer(window_ns[k]) for k in window_ns)
            or window_ns['start_ns']>window_ns['end_ns']):
        raise ValueError('SGLANG_SEND_WAIT_DEPENDENCY_INVALID')
    window=dict(window_ns);pid=os.getpid();lock=threading.Lock();count=0;bounded=False

    def output(event,payload):
        try:emit(event,payload)
        except Exception:pass  # Never replace native callback behavior.

    def gap(code):
        output('SG_ASGI_SEND_WAIT_GAP',{'schema':'guard-sglang-asgi-send-wait-gap/1',
            'scope_sha256':binding.source_scope_sha256,
            'asgi_invocation_hmac_sha256':binding.asgi_invocation_hmac_sha256,
            'code':code,'producer_authenticated':False,'whole_scope_complete':False})

    async def observed(message):
        nonlocal count,bounded
        frame=None
        try:
            entered=time.monotonic_ns();context=context_provider();closed=app_closed()
            if (os.getpid()!=pid or not _context(context) or context['pid']!=pid
                    or sha256_hex(canonical_json(context))!=binding.context_sha256
                    or type(closed) is not bool or not window['start_ns']<=entered<=window['end_ns']):
                raise ValueError('source scope unavailable')
            emit_bound=False
            with lock:
                if count>=64:
                    emit_bound=not bounded;bounded=True;selected=False
                else:count+=1;selected=True
            if emit_bound:gap('send_wait_observation_bound')
            if selected:
                operation=fingerprint('native-state',b'asgi-send-operation/1\0'+os.urandom(32))
                identity=fingerprint('native-state',b'asgi-send-message-object/1\0'+str(id(message)).encode('ascii'))
                if not _hash(operation) or not _hash(identity):raise ValueError('fingerprint unavailable')
                kind=(message.get('type') if type(message) is dict else None)
                kind=kind if type(kind) is str and kind in {'http.response.start','http.response.body'} else 'other'
                frame={'schema':'guard-sglang-asgi-send-wait/1','scope_sha256':binding.source_scope_sha256,
                    'external_request_hmac_sha256':binding.external_request_hmac_sha256,
                    'asgi_invocation_hmac_sha256':binding.asgi_invocation_hmac_sha256,
                    'attempt_hmac_sha256':binding.attempt_hmac_sha256,
                    'context':dict(context),'operation_hmac_sha256':operation,
                    'message_object_hmac_sha256':identity,'message_kind':kind,
                    'entered_ns':entered,'started_ns':None,'finished_ns':None,
                    'app_closed_observed':closed,'producer_authenticated':False,
                    'output_origin_verified':False,'output_delivery_verified':False,
                    'resource_return_verified':False,'whole_scope_complete':False}
                output('SG_ASGI_SEND_WAIT',{**frame,'phase':'ENTER'})
        except Exception:
            gap('send_wait_source_input_unavailable');frame=None
        # Start is sampled after ENTER emission: source logging before the
        # await cannot be counted as time spent awaiting the send callback.
        started=time.monotonic_ns() if frame is not None else None
        try:
            result=await send(message)
        except BaseException:
            finished=time.monotonic_ns() if frame is not None else None
            if frame is not None:
                try:
                    closed=app_closed()
                    if type(closed) is not bool:raise ValueError('closed state unavailable')
                    output('SG_ASGI_SEND_WAIT',{**frame,'phase':'RAISE','started_ns':started,
                        'finished_ns':finished,'app_closed_observed':closed})
                except Exception:gap('send_wait_terminal_input_unavailable')
            raise
        finished=time.monotonic_ns() if frame is not None else None
        if frame is not None:
            try:
                closed=app_closed()
                if type(closed) is not bool:raise ValueError('closed state unavailable')
                output('SG_ASGI_SEND_WAIT',{**frame,'phase':'RETURN','started_ns':started,
                    'finished_ns':finished,'app_closed_observed':closed})
            except Exception:gap('send_wait_terminal_input_unavailable')
        return result
    return observed


_KEYS={'schema','scope_sha256','external_request_hmac_sha256','asgi_invocation_hmac_sha256',
    'attempt_hmac_sha256','context','operation_hmac_sha256','message_object_hmac_sha256',
    'message_kind','entered_ns','started_ns','finished_ns','app_closed_observed','phase',
    'producer_authenticated','output_origin_verified','output_delivery_verified',
    'resource_return_verified','whole_scope_complete'}
_FALSE={'producer_authenticated','output_origin_verified','output_delivery_verified',
    'resource_return_verified','whole_scope_complete'}


class SglangReuseASendWaitParser:
    """Strict source pairs from a separately verified current wire reader.

    Hashes and context equality are consistency checks, never authentication.
    Same message-object identity may be reused and proves no output origin.
    """
    def __init__(self,binding,*,context,window_ns):
        self.binding=_binding(binding)
        if (not _context(context) or sha256_hex(canonical_json(context))!=binding.context_sha256
                or type(window_ns) is not dict or set(window_ns)!={'start_ns','end_ns'}
                or not all(_integer(window_ns[k]) for k in window_ns)
                or window_ns['start_ns']>window_ns['end_ns']):
            raise ValueError('SGLANG_SEND_WAIT_PARSER_SCOPE_INVALID')
        self.context=dict(context);self.window=dict(window_ns);self.calls={};self.pairs=[];self.gaps=set()
        self.previous_seq=-1;self.previous_stamp=-1

    def consume(self,event,payload,stamp,seq):
        if (not _integer(seq) or not _integer(stamp) or seq<=self.previous_seq or stamp<self.previous_stamp):
            raise ValueError('SGLANG_SEND_WAIT_SOURCE_SEQUENCE_INVALID')
        self.previous_seq,self.previous_stamp=seq,stamp
        binding=self.binding;p=payload
        if event=='SG_ASGI_SEND_WAIT_GAP':
            if (type(p) is not dict or set(p)!={'schema','scope_sha256','asgi_invocation_hmac_sha256',
                    'code','producer_authenticated','whole_scope_complete'}
                    or p['schema']!='guard-sglang-asgi-send-wait-gap/1'
                    or p['scope_sha256']!=binding.source_scope_sha256
                    or p['asgi_invocation_hmac_sha256']!=binding.asgi_invocation_hmac_sha256
                    or type(p['code']) is not str or p['code'] not in {'send_wait_observation_bound',
                        'send_wait_source_input_unavailable','send_wait_terminal_input_unavailable'}
                    or p['producer_authenticated'] is not False or p['whole_scope_complete'] is not False):
                raise ValueError('SGLANG_SEND_WAIT_GAP_INVALID')
            self.gaps.add(p['code']);return
        if (event!='SG_ASGI_SEND_WAIT' or type(p) is not dict or set(p)!=_KEYS
                or p['schema']!='guard-sglang-asgi-send-wait/1'
                or p['scope_sha256']!=binding.source_scope_sha256
                or p['external_request_hmac_sha256']!=binding.external_request_hmac_sha256
                or p['asgi_invocation_hmac_sha256']!=binding.asgi_invocation_hmac_sha256
                or p['attempt_hmac_sha256']!=binding.attempt_hmac_sha256
                or p['context']!=self.context
                or not _hash(p['operation_hmac_sha256']) or not _hash(p['message_object_hmac_sha256'])
                or type(p['phase']) is not str or p['phase'] not in {'ENTER','RETURN','RAISE'}
                or type(p['message_kind']) is not str or p['message_kind'] not in
                    {'http.response.start','http.response.body','other'}
                or type(p['app_closed_observed']) is not bool
                or any(p[k] is not False for k in _FALSE)
                or not _integer(p['entered_ns'])
                or not self.window['start_ns']<=p['entered_ns']<=self.window['end_ns']
                or p['entered_ns']>stamp):
            raise ValueError('SGLANG_SEND_WAIT_ROW_INVALID')
        operation=p['operation_hmac_sha256']
        if p['phase']=='ENTER':
            if (p['started_ns'] is not None or p['finished_ns'] is not None
                    or operation in self.calls or len(self.calls)>=64):
                raise ValueError('SGLANG_SEND_WAIT_ENTER_INVALID')
            self.calls[operation]={'payload':dict(p),'seq':seq,'closed':False,'stamp':stamp}
            return
        call=self.calls.get(operation)
        if (call is None or call['closed'] or not _integer(p['started_ns']) or not _integer(p['finished_ns'])
                or not p['entered_ns']<=call['stamp']<=p['started_ns']<=p['finished_ns']<=stamp
                or any(p[k]!=call['payload'][k] for k in _KEYS-{'phase','started_ns','finished_ns','app_closed_observed'})
                or call['payload']['app_closed_observed'] is True and p['app_closed_observed'] is not True):
            raise ValueError('SGLANG_SEND_WAIT_PAIR_INVALID')
        call['closed']=True
        self.pairs.append({**p,'enter_seq':call['seq'],'terminal_seq':seq,
            'awaited_send_duration_ns':p['finished_ns']-p['started_ns'],
            'source_metadata_before_await_ns':p['started_ns']-p['entered_ns'],
            'entered_after_app_closed':call['payload']['app_closed_observed'],
            'independent_recipient_observed':False,'socket_buffer_ownership_verified':False})

    def finish(self):
        gaps=set(self.gaps)
        if any(not call['closed'] for call in self.calls.values()):gaps.add('send_wait_terminal_unobserved')
        return {'schema':'guard-sglang-asgi-send-wait-summary/1','context':dict(self.context),
            'scope_sha256':self.binding.source_scope_sha256,'pairs':list(self.pairs),'gaps':sorted(gaps),
            'output_origin_verified':False,'output_delivery_verified':False,
            'resource_return_verified':False,'whole_scope_complete':False,'producer_authenticated':False}


def review_send_wait_originals(records, *, binding, window_ns):
    """Join current send sources to the original ASGI invocation and file refs.

    Inputs are bounded source-reader projections, not a JSON permit issuer.
    The reader must separately verify START/header/source pins/hash chain and
    seal/process/target/PLAN/attempt binding before setting its physical flag.
    No independent client receipt, engine work or buffer lease is synthesized.
    """
    from .sglang_reuse_a_cohort_budget import _source_reference
    binding=_binding(binding)
    if type(records) is not list or len(records)>16:
        raise ValueError('SGLANG_SEND_WAIT_RECORD_SET_INVALID')
    missing=set();observed=[];selected_records=0
    for record in records:
        if (type(record) is not dict or set(record)!={'name','sha256','bytes','summary'}
                or type(record['summary']) is not dict
                or set(record['summary'])!={'context','recording_closed','physical_process_binding_verified',
                    'asgi','send_wait_events','gaps'}):
            raise ValueError('SGLANG_SEND_WAIT_RECORD_INVALID')
        summary=record['summary'];context=summary['context']
        if (not _context(context) or type(summary['gaps']) is not list or len(summary['gaps'])>2048
                or any(type(gap) is not str or re.fullmatch(r'[a-z0-9_:.\-]{1,128}',gap) is None for gap in summary['gaps'])
                or type(summary['asgi']) is not list or len(summary['asgi'])>2048
                or type(summary['send_wait_events']) is not list or len(summary['send_wait_events'])>129
                or any(type(summary[k]) is not bool for k in ('recording_closed','physical_process_binding_verified'))):
            raise ValueError('SGLANG_SEND_WAIT_SUMMARY_INVALID')
        if sha256_hex(canonical_json(context))!=binding.context_sha256:
            missing.add('send_wait_current_process_binding_unmatched');continue
        selected_records+=1
        if summary['recording_closed'] is not True or summary['physical_process_binding_verified'] is not True:
            missing.add('send_wait_closed_current_source_unverified');continue
        if summary['gaps']:missing.add('send_wait_original_recording_has_gaps')
        asgi=[];asgi_seqs=set()
        for item in summary['asgi']:
            keys={'phase','asgi_request_hmac_sha256','asgi_invocation_hmac_sha256','more_body',
                'output_delivery_verified','seq','monotonic_ns'}
            if (type(item) is not dict or not keys<=set(item)
                    or not set(item)<=keys|{'asgi_attempt_hmac_sha256','http_status'}
                    or type(item['phase']) is not str or item['phase'] not in {'APP_ENTER','APP_RETURN',
                        'APP_RAISE','DISCONNECT_RECEIVED','BODY_SEND_RETURN','RESPONSE_START_SEND_RETURN'}
                    or not _hash(item['asgi_invocation_hmac_sha256'])
                    or item['asgi_request_hmac_sha256'] is not None and not _hash(item['asgi_request_hmac_sha256'])
                    or not _integer(item['seq']) or item['seq'] in asgi_seqs or not _integer(item['monotonic_ns'])
                    or item['output_delivery_verified'] is not False
                    or item['more_body'] is not None and type(item['more_body']) is not bool
                    or item['phase']!='BODY_SEND_RETURN' and item['more_body'] is not None
                    or ('http_status' in item)!=(item['phase']=='RESPONSE_START_SEND_RETURN')
                    or 'http_status' in item and (type(item['http_status']) is not int or not 100<=item['http_status']<=599)
                    or 'asgi_attempt_hmac_sha256' in item and (item['phase']!='APP_ENTER'
                        or not _hash(item['asgi_attempt_hmac_sha256']))):
                raise ValueError('SGLANG_SEND_WAIT_ASGI_REFERENCE_INVALID')
            asgi_seqs.add(item['seq'])
            if item['asgi_invocation_hmac_sha256']==binding.asgi_invocation_hmac_sha256:asgi.append(item)
        enters=[row for row in asgi if row['phase']=='APP_ENTER']
        ends=[row for row in asgi if row['phase'] in {'APP_RETURN','APP_RAISE'}]
        if (len(enters)!=1 or enters[0]['asgi_request_hmac_sha256']!=binding.external_request_hmac_sha256
                or enters[0].get('asgi_attempt_hmac_sha256')!=binding.attempt_hmac_sha256):
            missing.add('send_wait_original_asgi_invocation_unbound');continue
        if any(row['asgi_request_hmac_sha256']!=binding.external_request_hmac_sha256 for row in asgi):
            raise ValueError('SGLANG_SEND_WAIT_ASGI_REQUEST_CHANGED')
        if len(ends)>1 or ends and ends[0]['seq']<=enters[0]['seq']:
            raise ValueError('SGLANG_SEND_WAIT_ASGI_SEQUENCE_INVALID')
        if not ends:missing.add('send_wait_original_app_terminal_unobserved')
        parser=SglangReuseASendWaitParser(binding,context=context,window_ns=window_ns)
        for row in summary['send_wait_events']:
            if (type(row) is not dict or set(row)!={'event','payload','seq','monotonic_ns'}
                    or not _integer(row['seq']) or row['seq'] in asgi_seqs or row['seq']<=enters[0]['seq']):
                raise ValueError('SGLANG_SEND_WAIT_SOURCE_ROW_INVALID')
            parser.consume(row['event'],row['payload'],row['monotonic_ns'],row['seq'])
        parsed=parser.finish();missing.update(parsed['gaps'])
        for pair in parsed['pairs']:
            reference=_source_reference(record,call_seq=pair['enter_seq'],return_seq=pair['terminal_seq'])
            app_reference=_source_reference(record,seq=enters[0]['seq'])
            if reference is None or app_reference is None:
                missing.add('send_wait_original_reference_unverified');continue
            if (pair['entered_ns']<enters[0]['monotonic_ns']
                    or ends and pair['entered_after_app_closed']!=(ends[0]['seq']<pair['enter_seq'])
                    or not ends and pair['entered_after_app_closed']):
                raise ValueError('SGLANG_SEND_WAIT_APP_CLOCK_OR_STATE_INVALID')
            observed.append({**pair,'source_reference':reference,'asgi_entry_reference':app_reference,
                'asgi_terminal_reference':_source_reference(record,seq=ends[0]['seq']) if ends else None,
                'terminal_after_app_return_record':bool(ends and ends[0]['seq']<pair['terminal_seq'])})
    if selected_records>1:
        raise ValueError('SGLANG_SEND_WAIT_SOURCE_RECORD_AMBIGUOUS')
    if not observed:missing.add('send_wait_source_pairs_unobserved')
    missing.update({'send_wait_independent_recipient_uncollected','send_wait_output_origin_unverified',
        'send_wait_connection_buffer_lease_uncollected','send_wait_same_request_work_return_uncollected',
        'send_wait_independent_client_clock_receipt_uncollected'})
    return {'schema':'guard-sglang-asgi-send-wait-review/1','scope_sha256':binding.source_scope_sha256,
        'external_request_hmac_sha256':binding.external_request_hmac_sha256,
        'asgi_invocation_hmac_sha256':binding.asgi_invocation_hmac_sha256,
        'attempt_hmac_sha256':binding.attempt_hmac_sha256,'send_pairs':observed,'gaps':sorted(missing),
        'send_callback_return_count':sum(row['phase']=='RETURN' for row in observed),
        'send_callback_raise_count':sum(row['phase']=='RAISE' for row in observed),
        'output_origin_verified':False,'output_delivery_verified':False,
        'resource_return_verified':False,'whole_scope_complete':False,'producer_authenticated':False}
