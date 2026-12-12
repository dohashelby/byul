"""Owned ASGI fixtures only. No sockets, engine, GPU, retry or recipient stand-in."""
import asyncio
from copy import deepcopy
import hashlib
import hmac
import os
import time

import pytest

from guard.models import canonical_json,sha256_hex
from guard_sglang.native_a import sglang_reuse_a_send_wait as source


def context():
    return dict(pid=os.getpid(),start_ticks=1,uid=2000,boot_sha256='1'*64,
        pid_namespace=2,time_namespace=3,time_offsets_sha256='4'*64)


def fingerprint(domain,raw):
    return hmac.new(b'OWNED-EXAMPLE-ONLY',domain.encode()+b':'+raw,'sha256').hexdigest()


def fixture(version='0.5.23',*,closed=False):
    now=time.monotonic_ns();ctx=context();events=[];state={'closed':closed}
    binding=source.SglangReuseASendBinding(sha256_hex(canonical_json({'EXAMPLE_version':version})),
        'a'*64,'b'*64,None,sha256_hex(canonical_json(ctx)))
    window=dict(start_ns=now-1_000_000_000,end_ns=now+120_000_000_000)
    def emit(event,payload):events.append((event,payload,time.monotonic_ns()))
    def wrap(send):return source.wrap_send(send,binding=binding,fingerprint=fingerprint,emit=emit,
        context_provider=context,app_closed=lambda:state['closed'],window_ns=window)
    return binding,window,events,state,wrap


class UnreadBody:
    def __len__(self):raise AssertionError('body length was read')
    def __bytes__(self):raise AssertionError('body bytes were read')
    def __iter__(self):raise AssertionError('body iterator was read')
    def __repr__(self):raise AssertionError('body repr was read')


def parse(binding,window,events):
    parser=source.SglangReuseASendWaitParser(binding,context=context(),window_ns=window)
    for seq,(event,payload,stamp) in enumerate(events,1):parser.consume(event,payload,stamp,seq)
    return parser.finish()


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('kind',['http.response.start','http.response.body'])
def test_same_message_once_native_return_body_privacy_and_independent_evidence(version,kind):
    binding,window,events,_,wrap=fixture(version);message={'type':kind,'body':UnreadBody()};returned=object();calls=[]
    async def send(value):calls.append(value);return returned
    assert asyncio.run(wrap(send)(message)) is returned
    assert calls==[message] and calls[0] is message
    result=parse(binding,window,events);row,=result['pairs']
    assert row['phase']=='RETURN' and row['message_kind']==kind
    assert row['awaited_send_duration_ns']>=0 and row['source_metadata_before_await_ns']>=0
    assert row['attempt_hmac_sha256'] is None and result['gaps']==[]
    assert not any(result[k] for k in ('output_origin_verified','output_delivery_verified','resource_return_verified','whole_scope_complete'))
    assert row['independent_recipient_observed'] is False
    assert 'body' not in row and 'body_sha256' not in row


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_original_baseexception_is_re_raised_once(version):
    binding,window,events,_,wrap=fixture(version)
    class NativeStop(BaseException):pass
    error=NativeStop();calls=[]
    async def send(value):calls.append(value);raise error
    with pytest.raises(NativeStop) as caught:asyncio.run(wrap(send)({'type':'http.response.body'}))
    assert caught.value is error and len(calls)==1
    result=parse(binding,window,events)
    assert result['pairs'][0]['phase']=='RAISE'
    assert not result['output_delivery_verified']


def test_logging_before_await_is_not_counted_as_awaited_send(monkeypatch):
    ctx=context();now=[100]
    binding=source.SglangReuseASendBinding('a'*64,'b'*64,'c'*64,None,sha256_hex(canonical_json(ctx)))
    events=[]
    def emit(event,payload):events.append((event,payload,now[0]));now[0]+=50
    async def send(value):now[0]+=10;return value
    monkeypatch.setattr(source.time,'monotonic_ns',lambda:now[0])
    wrapped=source.wrap_send(send,binding=binding,fingerprint=fingerprint,emit=emit,context_provider=context,
        app_closed=lambda:False,window_ns=dict(start_ns=0,end_ns=1000))
    message={'type':'http.response.body','body':UnreadBody()}
    assert asyncio.run(wrapped(message)) is message
    row,=parse(binding,dict(start_ns=0,end_ns=1000),events)['pairs']
    assert row['awaited_send_duration_ns']==10 and row['source_metadata_before_await_ns']==50


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_concurrent_send_operations_and_open_terminal_are_not_conflated(version):
    binding,window,events,_,wrap=fixture(version)
    async def run():
        ready=asyncio.Event();release=asyncio.Event();count=0
        async def send(message):
            nonlocal count
            count+=1
            if count==2:ready.set()
            await release.wait();return message
        observed=wrap(send)
        messages=[{'type':'http.response.body','body':UnreadBody()} for _ in range(2)]
        tasks=[asyncio.create_task(observed(message)) for message in messages]
        await ready.wait()
        partial=parse(binding,window,events)
        assert partial['pairs']==[] and 'send_wait_terminal_unobserved' in partial['gaps']
        release.set();results=await asyncio.gather(*tasks)
        assert all(a is b for a,b in zip(results,messages))
    asyncio.run(run());rows=parse(binding,window,events)['pairs']
    assert len(rows)==2 and len({r['operation_hmac_sha256'] for r in rows})==2
    assert len({r['message_object_hmac_sha256'] for r in rows})==2


def test_bounded_observation_never_suppresses_original_send():
    binding,window,events,_,wrap=fixture();calls=[]
    async def send(message):calls.append(message);return message
    async def run():
        observed=wrap(send)
        for _ in range(65):
            message={'type':'http.response.body'}
            assert await observed(message) is message
    asyncio.run(run());result=parse(binding,window,events)
    assert len(calls)==65 and len(result['pairs'])==64
    assert result['gaps']==['send_wait_observation_bound']


def test_unavailable_current_source_keeps_send_and_reports_fixed_gap():
    binding,window,events,_,_=fixture();calls=[]
    async def send(message):calls.append(message);return message
    wrapped=source.wrap_send(send,binding=binding,fingerprint=fingerprint,
        emit=lambda event,payload:events.append((event,payload,time.monotonic_ns())),
        context_provider=lambda:{},app_closed=lambda:False,window_ns=window)
    message={'type':'http.response.body','body':UnreadBody()}
    assert asyncio.run(wrapped(message)) is message and calls==[message]
    assert parse(binding,window,events)['gaps']==['send_wait_source_input_unavailable']


@pytest.mark.parametrize('mutation',['unknown_content','changed_operation','negative_clock','false_to_true_qualification'])
def test_malformed_owned_payloads_do_not_enter_consumer(mutation):
    binding,window,events,_,wrap=fixture()
    async def send(message):return message
    asyncio.run(wrap(send)({'type':'http.response.body'}))
    events=deepcopy(events);event,row,stamp=events[-1]
    if mutation=='unknown_content':row['unrelated_body']='OWNED EXAMPLE NEVER EXPORT'
    elif mutation=='changed_operation':row['operation_hmac_sha256']='f'*64
    elif mutation=='negative_clock':row['finished_ns']=-1
    else:row['output_delivery_verified']=True
    with pytest.raises(ValueError):parse(binding,window,events)


def record_from(binding,events,*,late=False):
    start=min(p['entered_ns'] for _,p,_ in events);finish=max(stamp for _,_,stamp in events)
    def app(phase,seq,stamp):return dict(phase=phase,seq=seq,monotonic_ns=stamp,
        asgi_request_hmac_sha256=binding.external_request_hmac_sha256,
        asgi_invocation_hmac_sha256=binding.asgi_invocation_hmac_sha256,
        more_body=None,output_delivery_verified=False)
    asgi=[app('APP_ENTER',0,start-2)]
    if late:asgi.append(app('APP_RETURN',1,start-1));offset=2
    else:offset=1;asgi.append(app('APP_RETURN',len(events)+1,finish+1))
    return {'name':f"pid-{os.getpid()}-1.jsonl",'sha256':'f'*64,'bytes':2000,
        'summary':{'context':context(),'recording_closed':True,'physical_process_binding_verified':True,
            'asgi':asgi,'send_wait_events':[dict(event=event,payload=payload,monotonic_ns=stamp,seq=seq)
                for seq,(event,payload,stamp) in enumerate(events,offset)],'gaps':[]}}


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('late',[False,True])
def test_closed_current_source_joins_asgi_original_file_refs_and_retains_late_send(version,late):
    binding,window,events,_,wrap=fixture(version,closed=late)
    async def send(message):return message
    asyncio.run(wrap(send)({'type':'http.response.body','body':UnreadBody()}))
    result=source.review_send_wait_originals([record_from(binding,events,late=late)],binding=binding,window_ns=window)
    row,=result['send_pairs']
    assert row['entered_after_app_closed'] is row['terminal_after_app_return_record'] is late
    assert row['source_reference']['recording_sha256']=='f'*64
    assert row['asgi_entry_reference']['seq']==0 and result['send_callback_return_count']==1
    assert 'send_wait_independent_recipient_uncollected' in result['gaps']
    assert result['whole_scope_complete'] is result['output_delivery_verified'] is False


def test_current_original_attempt_mismatch_and_unclosed_source_stay_unqualified():
    binding,window,events,_,wrap=fixture()
    async def send(message):return message
    asyncio.run(wrap(send)({'type':'http.response.body'}))
    record=record_from(binding,events);record['summary']['asgi'][0]['asgi_attempt_hmac_sha256']='d'*64
    result=source.review_send_wait_originals([record],binding=binding,window_ns=window)
    assert result['send_pairs']==[] and 'send_wait_original_asgi_invocation_unbound' in result['gaps']
    record=record_from(binding,events);record['summary']['recording_closed']=False
    result=source.review_send_wait_originals([record],binding=binding,window_ns=window)
    assert result['send_pairs']==[] and 'send_wait_closed_current_source_unverified' in result['gaps']
