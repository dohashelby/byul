"""Synthetic close-clock contracts only; no socket, engine or GPU execution."""
from copy import deepcopy
import json
from threading import Lock

import pytest

from guard.models import canonical_json, sha256_hex
from guard.adapters.sglang_scheduler_flow_recording import parse_client_close_clock_receipt
from guard.adapters.sglang_scheduler_flow_analysis import _disconnect_boundary_timing
from guard.runtime.kubernetes_http import CANDIDATE_REQUEST_PROFILE, KubernetesBindingError, KubernetesHTTP
from tests.test_sglang_reuse_a_deadline_boundaries import sample


def packet(args, start=5_000_000, end=7_000_000):
    context = {**args[0][0]['summary']['context'], 'pid':200, 'start_ticks':20, 'uid':2000,
        'pid_namespace':900}  # A different process/UID/PID namespace can share a clock.
    binding = {'id':'EXAMPLE-owned-binding'}
    binding_sha = sha256_hex(canonical_json(binding))
    request_sha = sha256_hex(canonical_json({'id':'EXAMPLE-fixed-request-with-run-nonce'}))
    args[1]['expected_http_request_sha256'] = request_sha
    receipt = dict(schema='guard-http-client-close-clock/1',request_id='lif10-disconnect',
        request_sha256=request_sha,binding_sha256=binding_sha,probe_source_sha256='1'*64,
        connection_id='2'*24,context_before=context,context_after=deepcopy(context),
        close_started_monotonic_ns=start,close_finished_monotonic_ns=end)
    transport = dict(binding=binding,binding_sha256=binding_sha,probe_source_sha256='1'*64,
        collection_gap=False,cleanup_errors=[],client_close_clock_receipts=[receipt],
        requests=[dict(id='lif10-disconnect',request_sha256=request_sha,connection_id='2'*24,
            binding_verified_before_after=True,expected_client_close=True,capture_complete=False,outcome=200)])
    return transport,binding_sha,request_sha


def timed(args, transport, binding):
    return _disconnect_boundary_timing(*args,client_close_input=transport,native_binding_sha256=binding)


@pytest.mark.parametrize('command,stderr,closed,expected',[
    (['get','namespaces','lab','-o','json'],b'TLS handshake timeout',True,2),
    (['--namespace=lab','get','pod','engine','-o','json'],b'connection reset by peer',True,2),
    (['get','namespaces','lab','-o','json'],b'Forbidden',True,1),
    (['get','namespaces','lab','-o','json'],b'TLS handshake timeout',False,1),
    (['--namespace=lab','exec','engine','--','probe'],b'TLS handshake timeout',True,1),
])
def test_only_transient_owned_api_reads_are_retried(command,stderr,closed,expected):
    calls = []
    def runner(argv, **kwargs):
        calls.append((argv,kwargs))
        if len(calls) == 1:
            return {'returncode':1,'stderr_bytes':stderr,'stdout_bytes':b'',
                    'capture':{'complete':closed,'pipes_closed':closed,'timed_out':False}}
        return {'returncode':0,'stderr_bytes':b'','stdout_bytes':b'{"kind":"List"}',
                'capture':{'complete':True,'pipes_closed':True}}
    transport = KubernetesHTTP.__new__(KubernetesHTTP)
    transport.binary, transport.binding, transport.profile = 'kubectl', {'context':'owned'}, CANDIDATE_REQUEST_PROFILE
    transport.deadline, transport.clock, transport.runner = 30, lambda: 0, runner
    transport.lock, transport.cleanup_errors = Lock(), []
    if expected == 2:
        assert transport._call(command) == {'kind':'List'}
        assert calls[0][1]['timeout'] < calls[1][1]['timeout'] <= transport.deadline
    else:
        with pytest.raises(KubernetesBindingError) as failure:
            transport._call(command)
        assert failure.value.command_diagnostic in {'KUBERNETES_COMMAND_FAILED','KUBERNETES_COMMAND_CAPTURE_INCOMPLETE'}
    assert len(calls) == expected


@pytest.mark.parametrize('delay,expected',[(41,True),(40,None),(38,False)])
def test_close_interval_deadline_edges_do_not_choose_a_favorable_timestamp(delay,expected):
    args=sample();transport,binding,_=packet(args);args[1]['termination_max_delay_ms']=delay
    result=timed(args,transport,binding);comparison=result['client_close_clock_comparison']
    assert comparison['temporal_comparison_available'] is True
    point=next(p for p in comparison['boundaries'] if p['kind']=='request_kv_row_absent_return')
    assert point['elapsed_from_client_close_ns']=={'minimum':39_000_000,'maximum':41_000_000}
    assert point['within_declared_delay_from_client_close'] is expected
    assert result['client_close_clock_bound'] is result['termination_deadline_verified'] is False
    assert comparison['producer_authenticated'] is comparison['client_close_cause_verified'] is False
    assert comparison['device_completion_verified'] is comparison['allocator_return_verified'] is False
    assert 'client_close_clock_receipt_unavailable' not in result['gaps']
    assert 'client_close_clock_receipt_producer_unverified' in result['gaps']


@pytest.mark.parametrize('start,end,after',[(9_000_000,11_000_000,None),(10_000_000,10_000_000,True),
    (11_000_000,12_000_000,False)])
def test_engine_receipt_can_overlap_or_precede_the_close_call_without_causality(start,end,after):
    args=sample();transport,binding,_=packet(args,start,end)
    comparison=timed(args,transport,binding)['client_close_clock_comparison']
    point=comparison['boundaries'][0]
    assert point['kind']=='engine_asgi_disconnect_received'
    assert point['at_or_after_client_close'] is after
    assert point['within_declared_delay_from_client_close'] is (True if after is True else None)
    assert ('engine_disconnect_precedes_client_close_interval' in comparison['gaps']) is (after is False)


@pytest.mark.parametrize('clock_field',['boot_sha256','time_namespace','time_offsets_sha256'])
def test_cross_clock_context_has_no_offset_guess_or_boundary_comparison(clock_field):
    args=sample();transport,binding,_=packet(args)
    for field in ('context_before','context_after'):
        transport['client_close_clock_receipts'][0][field][clock_field] = 99 if clock_field=='time_namespace' else '9'*64
    result=timed(args,transport,binding);comparison=result['client_close_clock_comparison']
    assert comparison['temporal_comparison_available'] is False and not comparison['boundaries']
    assert 'client_close_engine_clock_domain_unverified' in result['gaps']
    assert result['boundaries']  # Original engine-only timing is retained.


@pytest.mark.parametrize('fault',['duplicate-receipt','unknown-field','wrong-source','wrong-binding','changed-binding',
    'wrong-request','wrong-connection','duplicate-request-row','changed-process','bool-time','reversed-time',
    'collection-gap','normal-response','missing-row-hash'])
def test_provided_receipts_require_fixed_request_connection_source_and_stable_context(fault):
    args=sample();transport,binding,request_sha=packet(args)
    receipt=transport['client_close_clock_receipts'][0];row=transport['requests'][0]
    if fault=='duplicate-receipt':transport['client_close_clock_receipts']*=2
    if fault=='unknown-field':receipt['body']='EXAMPLE-unwanted-body'
    if fault=='wrong-source':receipt['probe_source_sha256']='3'*64
    if fault=='wrong-binding':receipt['binding_sha256']='3'*64
    if fault=='changed-binding':transport['binding']['id']='EXAMPLE-another-owner'
    if fault=='wrong-request':receipt['request_sha256']='3'*64
    if fault=='wrong-connection':row['connection_id']='3'*24
    if fault=='duplicate-request-row':transport['requests']*=2
    if fault=='changed-process':receipt['context_after']['start_ticks']+=1
    if fault=='bool-time':receipt['close_started_monotonic_ns']=True
    if fault=='reversed-time':receipt['close_started_monotonic_ns']=receipt['close_finished_monotonic_ns']+1
    if fault=='collection-gap':transport['collection_gap']=True
    if fault=='normal-response':row['capture_complete']=True
    if fault=='missing-row-hash':row.pop('request_sha256')
    with pytest.raises(ValueError,match='SGLANG_CLIENT_CLOSE_'):
        parse_client_close_clock_receipt(transport,binding_sha256=binding,request_sha256=request_sha)
    result=timed(args,transport,binding)
    assert result['client_close_clock_comparison'] is None and result['boundaries']
    assert 'client_close_clock_receipt_invalid' in result['gaps']
    assert 'EXAMPLE-unwanted-body' not in json.dumps(result)


def test_old_relative_ms_never_become_a_client_clock_receipt():
    args=sample();transport,_,_=packet(args)
    transport.pop('client_close_clock_receipts')
    transport['requests'][0].update(client_close_ms=3,relative_clock='monotonic',
        clock=dict(basis='linux-monotonic-time-namespace-v1',time_namespace_inode=3,batch_started_monotonic_ns=1))
    result=timed(args,transport,None)
    assert result['client_close_clock_comparison'] is None
    assert 'client_close_clock_receipt_unavailable' in result['gaps']
    transport['client_close_clock_receipts']=None
    result=timed(args,transport,None)
    assert 'client_close_clock_receipt_invalid' in result['gaps']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_executor_wires_exact_fixed_http_request_hash_and_existing_transport_report(tmp_path,monkeypatch,version):
    from guard.executors import kubernetes_candidate_request_control as executor_module
    from guard.adapters import sglang_scheduler_flow_analysis as analysis_module
    from guard.executors.registry import build_executor
    from guard.adapters.engine_provider import get_provider
    from tests.test_sglang_request_identity_control import world,PACK
    env,_,_,cfg,_,values,runner,_,_=world(tmp_path,monkeypatch,version,'LIF-10',
        include_request_flow=True,include_scheduler_flow=True)
    hashes={};seen=[];original=analysis_module.analyze
    def wrapped_runner(argv,**kwargs):
        if 'input_bytes' in kwargs:
            payload=json.loads(kwargs['input_bytes'])
            for request in payload.get('requests',[]):
                hashes[request['id']]=sha256_hex(canonical_json(request))
                if request['id']=='lif10-disconnect':
                    assert float(argv[-1])==payload['timeout']
                    assert 0 < kwargs['timeout']-payload['timeout'] <= 5
        return runner(argv,**kwargs)
    def spy(prepared,native,trials,slot,transport=None):
        seen.append(transport)
        trial=next(t for t in trials if t['case_id']=='disconnect')
        assert trial['expected_http_request_sha256']==hashes['lif10-disconnect']
        assert transport['binding_sha256']==native['binding_sha256']
        return original(prepared,native,trials,slot,transport)
    monkeypatch.setattr(analysis_module,'analyze',spy)
    monkeypatch.setattr(executor_module,'sleep',lambda seconds:None)
    executor=build_executor('request_termination','kubernetes',{'request_termination':cfg},engine='sglang',version=version)
    executor.runner=wrapped_runner
    draft=executor.run(PACK.checks['LIF-10'],env,values,get_provider('sglang').adapter(),tmp_path/'work')
    output=json.loads(draft.artifacts[0].path.read_bytes());trial=next(t for t in output['trials'] if t['case_id']=='disconnect')
    assert len(seen)==1 and seen[0]==output['transport']
    assert trial['expected_http_request_sha256']==hashes['lif10-disconnect']
    assert output['whole_scope_complete'] is output['worker_gpu_release_verified'] is False
