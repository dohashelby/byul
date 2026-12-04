"""Actual private source wrappers over synthetic classes, no engine/GPU run."""
from copy import deepcopy
import json
import types

import pytest

from guard.adapters.sglang_combined_preparation import candidate_session, validate_session
from guard.adapters.sglang_request_identity_recording import parse_recording
from guard.adapters.sglang_scheduler_flow_sources import release, source_profile_for_session
from guard.adapters import sglang_scheduler_flow_sensor as sensor
from guard.adapters.sglang_scheduler_flow_recording import Parser
from tests.test_sglang_combined_bootstrap import fixture, loaded, IO
from tests.test_sglang_request_flow import IO_SOURCE
from tests.test_sglang_request_identity_recording import events, wire

BATCH_SOURCE = b'''from dataclasses import dataclass
@dataclass(slots=True)
class ReqKvInfo:
    req_pool_idx: object = None
    mamba_pool_idx: object = None
    kv_allocated_len: int = 0
    @property
    def holds_kv(self): raise AssertionError('EXAMPLE_PRIVATE_PROPERTY')
class Req:
    def __init__(self, rid, row=None):
        self.rid=rid;self.to_finish=None;self.finished_reason=None;self.kv=ReqKvInfo(row,None,8 if row is not None else 0)
class ScheduleBatch:
    def __init__(self, reqs): self.reqs=reqs
'''
SCHED_SOURCE = b'''class Scheduler:
    def __init__(self, waiting, running):
        self.waiting_queue=waiting;self.running=running;self.tp_rank=self.pp_rank=self.dp_rank=self.gpu_id=0
    def abort_request(self, recv_req):
        for req in list(self.waiting_queue):
            if recv_req.abort_all or req.rid.startswith(recv_req.rid):
                self.waiting_queue.remove(req);self._release_aborted_request(req)
        for req in self.collect_inflight_reqs():
            if recv_req.abort_all or req.rid.startswith(recv_req.rid): req.to_finish=object()
    def collect_inflight_reqs(self): return set(self.running)
    def _release_aborted_request(self, req): req.finished_reason=object()
'''
CACHE_SOURCE = b'''def release_kv_cache(req, tree_cache, *, checkpoint):
    req.kv.req_pool_idx=None;req.kv.kv_allocated_len=0
    return req
'''
PROCESSOR_SOURCE = b'''from dataclasses import dataclass
@dataclass(slots=True,frozen=True)
class SchedulerBatchResultProcessor:
    abort_request: object
    def process_batch_result_prefill(self, batch, result): return self.process_batch_result_decode(batch,result)
    def process_batch_result_decode(self, batch, result):
        for req in batch.reqs:
            if req.to_finish is not None:
                req.finished_reason=object();release_kv_cache(req,object(),checkpoint=False)
        return result
'''
RUNNER_SOURCE = b'''class ModelRunner:
    def __init__(self, output): self.output=output
    def forward(self, forward_batch): return self.output
'''
WORKER_SOURCE = b'''class TpModelWorker:
    def __init__(self, runner): self.model_runner=runner
    def forward_batch_generation(self, batch, forward_batch=None): return self.model_runner.forward(forward_batch)
'''


def native(monkeypatch, tmp_path, version, closed=()):
    module, assets, private, prepared, bases, writers, _ = fixture(monkeypatch, version,
        include_request_flow=True, include_scheduler_flow=True, closed=closed)
    module.install()
    sources = {IO: IO_SOURCE, sensor.BATCH: BATCH_SOURCE, sensor.SCHED: SCHED_SOURCE, sensor.CACHE: CACHE_SOURCE,
        sensor.PROCESSOR: PROCESSOR_SOURCE, sensor.RUNNER: RUNNER_SOURCE, sensor.WORKER: WORKER_SOURCE}
    modules = {name: loaded(monkeypatch, module, tmp_path, name, raw, bases) for name, raw in sources.items()}
    modules[sensor.PROCESSOR].release_kv_cache = modules[sensor.CACHE].release_kv_cache
    return prepared, modules, writers


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_native_abort_worker_chain_and_kv_slots_are_separate_observations(monkeypatch, tmp_path, version):
    prepared, modules, writers = native(monkeypatch, tmp_path, version)
    io,batch,sc,proc,runner,worker=(modules[n] for n in (IO,sensor.BATCH,sensor.SCHED,sensor.PROCESSOR,sensor.RUNNER,sensor.WORKER))
    class Secret:
        def __iter__(self): pytest.fail('payload iterated')
        def __len__(self): pytest.fail('payload length read')
        def __bool__(self): pytest.fail('tensor truth tested')
        def __str__(self): pytest.fail('payload stringified')
    queued, running = batch.Req('EXAMPLE_PRIVATE_queued'), batch.Req('EXAMPLE_PRIVATE_running',7)
    running.input_ids=Secret();running.output_ids=Secret();running.kv.mamba_pool_idx=Secret()
    scheduler=sc.Scheduler([queued],[running]);request=io.AbortReq('EXAMPLE_PRIVATE_',False)
    scheduler.abort_request(request)
    assert not scheduler.waiting_queue and queued.finished_reason is not None and running.to_finish is not None
    logical=batch.ScheduleBatch([running]);opaque=Secret();tp=worker.TpModelWorker(runner.ModelRunner(opaque))
    logical.forward_iter, logical.launch_ts = 17, 1.5
    assert tp.forward_batch_generation(logical,opaque) is opaque
    processor=proc.SchedulerBatchResultProcessor(scheduler.abort_request)
    copied = batch.ScheduleBatch([running])
    copied.forward_iter, copied.launch_ts = logical.forward_iter, logical.launch_ts
    assert processor.process_batch_result_decode(copied,opaque) is opaque
    assert running.kv.req_pool_idx is None and running.kv.kv_allocated_len==0
    captured=[(e,p) for e,p in writers['lif10'].events if e=='SG_SCHEDULER_FLOW']
    returned={p['point']:p for e,p in captured if p['phase']=='RETURN'}
    assert {'Scheduler.abort_request','Scheduler.collect_inflight_reqs','Scheduler._release_aborted_request',
        'TpModelWorker.forward_batch_generation','ModelRunner.forward','SchedulerBatchResultProcessor.process_batch_result_decode',
        'common.release_kv_cache'} <= returned.keys()
    assert returned['ModelRunner.forward']['parent_operation']==returned['TpModelWorker.forward_batch_generation']['operation']
    assert returned['ModelRunner.forward']['batch_hmac_sha256']==returned['TpModelWorker.forward_batch_generation']['batch_hmac_sha256']
    forward = returned['TpModelWorker.forward_batch_generation']
    processed = returned['SchedulerBatchResultProcessor.process_batch_result_decode']
    assert forward['batch_hmac_sha256'] != processed['batch_hmac_sha256']
    assert forward['forward_step_hmac_sha256'] == processed['forward_step_hmac_sha256']
    assert forward['forward_step_hmac_sha256'] == returned['ModelRunner.forward']['forward_step_hmac_sha256']
    cache=returned['common.release_kv_cache']['requests'][0]
    assert cache['kv_row_present'] is False and cache['kv_allocated_len']==0 and cache['mamba_slot_present'] is True
    assert all(p['gpu_completion_verified'] is p['actual_worker_consumption_verified'] is False for _,p in captured)
    assert 'EXAMPLE_PRIVATE_' not in json.dumps(captured)
    prefix=events(prepared['request_identity']['lif10'])[:1]
    for name,data in release(version)['sources'].items():
        prefix.append(('MODULE',{'module':name.removesuffix('.py').replace('/','.'),'verified':True,
            'source_sha256':data['sha256'],'code_sha256':'d'*64}))
    data=release(version)
    # IO is a dependency of the received abort point; the file pin comes from
    # the existing serving catalog, not a synthetic installed-image claim.
    from guard.adapters.sglang_serving_sources import source_profile
    info=source_profile(version)['sources'][IO.replace('.','/')+'.py']
    prefix.append(('MODULE',{'module':IO,'verified':True,'source_sha256':info['sha256'],'code_sha256':'d'*64}))
    _,summary=parse_recording(wire(prefix+captured+[('END',{'reason':'SEALED'})]),prepared['request_identity']['lif10'])
    assert not summary['assignments'] and summary['observed_scheduler_flow_count']==7
    assert 'request_assignment_unobserved' not in summary['gaps']
    assert all(p['source_pair_verified'] for p in summary['scheduler_flow'])
    assert summary['gpu_completion_verified'] is summary['actual_worker_consumption_verified'] is False


def test_warmup_and_unrelated_inventory_do_not_consume_request_trace_bound(monkeypatch,tmp_path):
    _,modules,writers=native(monkeypatch,tmp_path,'0.5.23')
    r=modules[sensor.RUNNER].ModelRunner(object());w=modules[sensor.WORKER].TpModelWorker(r)
    w.forward_batch_generation(None,object());r.forward(object())
    modules[sensor.SCHED].Scheduler([],[]).collect_inflight_reqs()
    assert not any(e=='SG_SCHEDULER_FLOW' for e,p in writers['lif10'].events)


def test_source_layer_is_explicit_and_all_private_keys_stay_separate():
    with pytest.raises(ValueError): candidate_session('0.5.23',include_scheduler_flow=True)
    assets,private,prepared=candidate_session('0.5.23',include_request_flow=True,include_scheduler_flow=True,
        include_log_integrity=True,include_initialization=True,include_usage_network=True,include_model_selection=True,include_input_path=True)
    assert prepared['schema'].endswith('/9') and len(private)==13 and validate_session(prepared)==assets
    source=source_profile_for_session('0.5.23',prepared)
    assert 'sglang/srt/managers/tp_worker.py' in source['groups']['scheduler_flow']
    forged=deepcopy(prepared);forged['request_identity']['lif10'].pop('native_scheduler_flow_enabled')
    with pytest.raises(ValueError):validate_session(forged)


def scheduler_events(native_id='a'*64, *, disconnect=False):
    row={'native_request_hmac_sha256':native_id,'request_object_hmac_sha256':'8'*64,'kv_object_hmac_sha256':'7'*64,
        'to_finish_present':True,'finished_reason_present':False,'kv_row_present':True,'mamba_slot_present':False,
        'kv_allocated_len':8,'matches_abort_target':None,'waiting_queue_present':None}
    common={'source_verified':True,'scheduler_owner_hmac_sha256':None,'abort_prefix_hmac_sha256':None,
        'abort_all':None,'selection_complete':True,'ranks':{k:None for k in ('tp_rank','pp_rank','dp_rank','gpu_id')},
        'actual_worker_consumption_verified':False,'gpu_completion_verified':False,'output_delivery_verified':False,'whole_scope_complete':False}
    def event(point,module,op,phase,parent=None,batch=None,state=None):
        return ('SG_SCHEDULER_FLOW',{**common,'point':point,'source_module':module,'operation':op,
            'phase':phase,'parent_operation':parent,'native_owner_hmac_sha256':'9'*64,
            'batch_hmac_sha256':batch,'selection_basis':'worker_parent_batch' if module==sensor.RUNNER else
                'single_request_argument' if module==sensor.CACHE else 'schedule_batch_argument','requests':[state or dict(row)]})
    forward = [event('TpModelWorker.forward_batch_generation',sensor.WORKER,10,'CALL',batch='6'*64),
        event('ModelRunner.forward',sensor.RUNNER,11,'CALL',10,'6'*64),
        event('ModelRunner.forward',sensor.RUNNER,11,'RETURN',10,'6'*64),
        event('TpModelWorker.forward_batch_generation',sensor.WORKER,10,'RETURN',batch='6'*64)]
    release = [event('common.release_kv_cache',sensor.CACHE,12,'CALL'),
        event('common.release_kv_cache',sensor.CACHE,12,'RETURN',state={**row,'kv_row_present':False,'kv_allocated_len':0})]
    if not disconnect:
        return forward + release

    cancel_before = {**row, 'matches_abort_target': True, 'to_finish_present': False}
    cancel_after = {**row, 'matches_abort_target': True}
    abort = [event('Scheduler.abort_request', sensor.SCHED, 8, 'CALL'),
             event('Scheduler.collect_inflight_reqs', sensor.SCHED, 9, 'CALL', parent=8),
             event('Scheduler.collect_inflight_reqs', sensor.SCHED, 9, 'RETURN', parent=8, state=cancel_before),
             event('Scheduler.abort_request', sensor.SCHED, 8, 'RETURN', state=cancel_after)]
    for _, payload in abort:
        payload['scheduler_owner_hmac_sha256'] = '5'*64
        if payload['point'] == 'Scheduler.abort_request':
            payload.update(abort_all=False, abort_prefix_hmac_sha256=native_id)
            payload['selection_basis'] = 'waiting_queue' if payload['phase'] == 'CALL' else 'waiting_and_native_inflight'
            if payload['phase'] == 'CALL':
                payload['requests'] = []
        elif payload['phase'] == 'CALL':
            payload.update(requests=None, selection_complete=False, selection_basis='return_unobserved')
        else:
            payload['selection_basis'] = 'native_inflight_return'

    processor_point = 'SchedulerBatchResultProcessor.process_batch_result_decode'
    finished = {**row, 'finished_reason_present': True}
    result_open = event(processor_point, sensor.PROCESSOR, 13, 'CALL', batch='6'*64)
    result_close = event(processor_point, sensor.PROCESSOR, 13, 'RETURN', batch='6'*64, state=finished)
    for _, payload in (result_open, *release, result_close):
        payload['scheduler_owner_hmac_sha256'] = '5'*64
    for _, payload in release:
        payload['parent_operation'] = 13
        payload['requests'][0]['finished_reason_present'] = True
    return abort + forward + [result_open, *release, result_close]


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('stage',['model-load','worker-ready'])
def test_all_selected_observers_assemble_with_startup_delay_and_exact_transitive_pins(version,stage):
    from guard.adapters import sglang_initialization_actuator as actuator
    from guard.models import sha256_hex
    assets,private,prepared=candidate_session(version,include_request_flow=True,include_scheduler_flow=True,
        include_log_integrity=True,include_initialization=True,include_usage_network=True,include_model_selection=True,include_input_path=True,
        initialization_delay={'stage':stage,'tp_rank':0,'pp_rank':0,'max_hold_ms':120000})
    validate_session(prepared)
    assert sha256_hex(assets['guard_initialization_sensor.py'])==actuator.INIT_SENSOR_SHA256
    assert prepared['native_scheduler_flow_integrated'] is True
    assert prepared['initialization']['delay']['stage']==stage
    assert len(private)==13 and prepared['gpu_execution'] is prepared['runtime_qualified'] is False


@pytest.mark.parametrize('fault',['source','parent','object','extra-token','gpu','negative-slot','wrong-module','duplicate'])
def test_strict_scheduler_parser_rejects_forged_native_claims(fault):
    values=scheduler_events();p=values[2][1]
    if fault=='source':
        # A missing dependency preserves an unqualified row rather than a
        # source/worker proof, so this is asserted separately below.
        ready={sensor.WORKER,sensor.BATCH,sensor.CACHE}
    else:ready=set().union(*sensor.REQUIRED.values())
    if fault=='parent':p['parent_operation']=999
    if fault=='object':p['requests'][0]['request_object_hmac_sha256']='0'*64
    if fault=='extra-token':p['requests'][0]['token_ids']=[123]
    if fault=='gpu':p['gpu_completion_verified']=True
    if fault=='negative-slot':p['requests'][0]['kv_allocated_len']=-1
    if fault=='wrong-module':p['source_module']=sensor.CACHE
    if fault=='duplicate':p['requests']*=2
    def parse():
        parser=Parser(ready)
        for i,(_,payload) in enumerate(values):parser.consume(payload,100+i,i,set())
        return parser.finish()
    if fault=='source':
        pairs,gaps=parse();assert 'scheduler_flow_source_unverified' in gaps
        assert not next(p for p in pairs if p['point']=='ModelRunner.forward')['source_pair_verified']
    else:
        with pytest.raises(ValueError):parse()


@pytest.mark.parametrize('fault', [None, 'boot', 'time-namespace', 'uid', 'pid-unbound', 'session', 'rid',
                                   'before-assignment', 'overlapping-assignment', 'duplicate-trial', 'later-assignment'])
def test_cross_process_links_require_owned_shared_clock_and_exact_native_id(fault):
    from guard.adapters.sglang_scheduler_flow_analysis import analyze
    _,_,prepared=candidate_session('0.5.23',include_request_flow=True,include_scheduler_flow=True)
    identity=prepared['request_identity']['lif10'];header=events(identity)[0][1]['context']
    parser=Parser(set().union(*sensor.REQUIRED.values()))
    for i,(_,payload) in enumerate(scheduler_events()):parser.consume(payload,100+i,i,set())
    pairs,_=parser.finish()
    assignment={'asgi_request_hmac_sha256':'e'*64,'asgi_invocation_hmac_sha256':'f'*64,'native_request_hmac_sha256':'a'*64,
                'started_ns':90,'finished_ns':99}
    child={**header,'pid':2234,'start_ticks':421}
    if fault=='boot':child['boot_sha256']='0'*64
    if fault=='time-namespace':child['time_namespace']+=1
    if fault=='uid':child['uid']+=1
    if fault=='rid':assignment['native_request_hmac_sha256']='0'*64
    if fault=='before-assignment':
        assignment.update(started_ns=110, finished_ns=120)
    assignments=[assignment]
    if fault in ('overlapping-assignment', 'later-assignment'):
        started=99 if fault=='overlapping-assignment' else 110
        assignments.append({**assignment, 'asgi_invocation_hmac_sha256':'1'*64,
                            'asgi_request_hmac_sha256':'2'*64, 'started_ns':started, 'finished_ns':started+1})
    projection={'session':identity['session'],'recordings':[
        {'summary':{'context':header,'physical_process_binding_verified':True,'assignments':assignments}},
        {'summary':{'context':child,'physical_process_binding_verified':fault!='pid-unbound','assignments':[],'scheduler_flow':pairs}}]}
    if fault=='session':projection['session']='0'*32
    trial={'case_id':'normal','attempted':True,'external_request_hmac_sha256':'e'*64}
    trials=[trial]
    if fault=='duplicate-trial':
        trials.append({**trial,'case_id':'second'})
    if fault=='later-assignment':
        trials.append({**trial,'case_id':'later','external_request_hmac_sha256':'2'*64})
    result=analyze(prepared,{'projection':projection},trials,'lif10')
    assert bool(result['trials']['normal']) is (fault in (None,'later-assignment'))
    assert bool(result['gaps']) is (fault is not None)
    if fault=='duplicate-trial':
        assert result['trials']['second']==[]
        assert 'CANDIDATE_SCHEDULER_FLOW_TRIAL_AMBIGUOUS:normal' in result['gaps']
    if fault=='overlapping-assignment':
        assert 'CANDIDATE_SCHEDULER_FLOW_ASSIGNMENT_AMBIGUOUS:normal' in result['gaps']
    if fault=='later-assignment':
        assert result['trials']['later']==[]
        assert all(row['assignment_finished_ns']==[99] for row in result['trials']['normal'])
    assert result['actual_worker_consumption_verified'] is result['gpu_completion_verified'] is False


@pytest.mark.parametrize('fault', [None, 'another-object', 'another-scheduler', 'another-batch',
                                   'copied-batch', 'step-mismatch', 'step-missing',
                                   'unqualified-result', 'prefix-only', 'retained-kv-row', 'client-close-unverified'])
def test_disconnect_chain_keeps_scheduler_and_worker_facts_separate_from_gpu_completion(fault):
    from guard.adapters.sglang_scheduler_flow_analysis import analyze
    _, _, prepared = candidate_session('0.5.23', include_request_flow=True, include_scheduler_flow=True)
    identity = prepared['request_identity']['lif10']
    frontend = events(identity)[0][1]['context']
    scheduler = {**frontend, 'pid': frontend['pid'] + 100}
    values = scheduler_events(disconnect=True)
    for _, payload in values:
        point = payload['point']
        if fault == 'another-object' and point == 'common.release_kv_cache':
            payload['requests'][0]['request_object_hmac_sha256'] = '0'*64
        if fault == 'another-scheduler' and point.endswith('.process_batch_result_decode'):
            payload['scheduler_owner_hmac_sha256'] = '0'*64
        if fault in {'another-batch', 'copied-batch', 'step-mismatch', 'step-missing'} and point.endswith('.process_batch_result_decode'):
            payload['batch_hmac_sha256'] = '0'*64
        if fault in {'copied-batch', 'step-mismatch', 'step-missing'} and point.endswith('.process_batch_result_decode'):
            payload['forward_step_hmac_sha256'] = 'a'*64
        if fault in {'copied-batch', 'step-mismatch'} and point in {'TpModelWorker.forward_batch_generation', 'ModelRunner.forward'}:
            payload['forward_step_hmac_sha256'] = ('a' if fault == 'copied-batch' else 'b')*64
        if fault == 'unqualified-result' and point.endswith('.process_batch_result_decode'):
            payload['source_verified'] = False
        if fault == 'prefix-only' and point == 'Scheduler.abort_request':
            payload['abort_prefix_hmac_sha256'] = '0'*64
        if fault == 'retained-kv-row' and point == 'common.release_kv_cache':
            payload['requests'][0]['kv_row_present'] = True
    parser = Parser(set().union(*sensor.REQUIRED.values()))
    for i, (_, payload) in enumerate(values):
        parser.consume(payload, 100 + i, i, set())
    pairs, _ = parser.finish()
    assignment = {'asgi_request_hmac_sha256': 'e'*64, 'asgi_invocation_hmac_sha256': 'f'*64,
                  'native_request_hmac_sha256': 'a'*64, 'started_ns': 90, 'finished_ns': 99}
    projection = {'session': identity['session'], 'recordings': [
        {'summary': {'context': frontend, 'physical_process_binding_verified': True, 'assignments': [assignment]}},
        {'summary': {'context': scheduler, 'physical_process_binding_verified': True, 'assignments': [],
                     'scheduler_flow': pairs}}]}
    trial = {'case_id': 'disconnect', 'attempted': True, 'expected_client_close': fault != 'client-close-unverified',
             'external_request_hmac_sha256': 'e'*64}
    result = analyze(prepared, {'projection': projection}, [trial], 'lif10')
    candidates = result['disconnect_candidates'].get('disconnect', [])
    assert bool(candidates) is (fault in (None, 'another-batch', 'copied-batch', 'step-mismatch', 'step-missing'))
    if candidates:
        linked, = candidates
        assert (linked['abort_operation'], linked['inflight_operation'], linked['batch_result_operation'],
                linked['kv_release_operation']) == (8, 9, 13, 12)
        assert linked['request_kv_row_absent_after_return']
        assert linked['scheduler_abort_return_to_kv_release_return_ns'] == 7
        assert linked['gpu_completion_verified'] is linked['worker_gpu_resource_release_verified'] is False
        assert linked['client_disconnect_cause_verified'] is False
        forwards = linked['same_batch_forward_candidates']
        assert bool(forwards) is (fault in (None, 'copied-batch'))
        if forwards:
            assert forwards[0]['batch_association_basis'] == (
                'native_forward_step' if fault == 'copied-batch' else 'same_batch_object')


@pytest.mark.parametrize('fault', [None, 'background', 'overlap', 'too-late', 'another-owner',
                                   'duplicate', 'state-reused', 'unclosed-parent', 'unobserved'])
def test_tokenizer_dispatch_links_only_unique_ordered_abort_for_the_same_request(fault):
    from guard.adapters.sglang_scheduler_flow_analysis import analyze
    _, _, prepared = candidate_session('0.5.23', include_request_flow=True, include_scheduler_flow=True)
    identity = prepared['request_identity']['lif10']
    frontend = events(identity)[0][1]['context']
    scheduler = {**frontend, 'pid': frontend['pid'] + 100}
    parser = Parser(set().union(*sensor.REQUIRED.values()))
    for i, (_, payload) in enumerate(scheduler_events(disconnect=True)):
        parser.consume(payload, 120 + i, i, set())
    pairs, _ = parser.finish()
    assignment = {'asgi_request_hmac_sha256': 'e'*64, 'asgi_invocation_hmac_sha256': 'f'*64,
                  'native_request_hmac_sha256': 'a'*64, 'native_owner_hmac_sha256': '9'*64,
                  'started_ns': 90, 'finished_ns': 99}
    state = {'native_request_hmac_sha256': 'a'*64, 'native_state_hmac_sha256': '7'*64, 'abort_sent': True}
    parent = {'point': 'TokenizerManager.abort_request', 'operation': 1, 'phase': 'RETURN',
              'source_pair_verified': True, 'selection_complete': True, 'abort_all': False,
              'asgi_invocation_hmac_sha256': 'f'*64, 'native_owner_hmac_sha256': '9'*64,
              'requests_before': [{**state, 'abort_sent': False}], 'requests': [state]}
    sender = {**parent, 'point': 'TokenizerManager._dispatch_to_scheduler', 'operation': 2, 'parent_operation': 1,
              'parent_encloses_call': True, 'started_ns': 110, 'finished_ns': 111, 'requests_before': [state]}
    if fault == 'background':
        parent['asgi_invocation_hmac_sha256'] = sender['asgi_invocation_hmac_sha256'] = None
    if fault == 'overlap':
        sender['finished_ns'] = 121
    if fault == 'too-late':
        sender.update(started_ns=121, finished_ns=122)
    if fault == 'another-owner':
        assignment['native_owner_hmac_sha256'] = '0'*64
    if fault == 'state-reused':
        sender['requests'] = [{**state, 'native_state_hmac_sha256': '0'*64}]
    if fault == 'unclosed-parent':
        sender['parent_encloses_call'] = False
    frontend_flows = [] if fault == 'unobserved' else [parent, sender]
    if fault == 'duplicate':
        frontend_flows.extend([{**parent, 'operation': 3}, {**sender, 'operation': 4, 'parent_operation': 3}])
    projection = {'session': identity['session'], 'recordings': [
        {'summary': {'context': frontend, 'physical_process_binding_verified': True, 'assignments': [assignment],
                     'native_flow': frontend_flows}},
        {'summary': {'context': scheduler, 'physical_process_binding_verified': True, 'assignments': [],
                     'scheduler_flow': pairs}}]}
    trial = {'case_id': 'disconnect', 'attempted': True, 'expected_client_close': True,
             'external_request_hmac_sha256': 'e'*64}

    result = analyze(prepared, {'projection': projection}, [trial], 'lif10')
    linked = result['abort_dispatches']['disconnect']
    assert bool(linked['links']) is (fault in (None, 'background', 'overlap'))
    assert linked['ambiguous'] is (fault == 'duplicate')
    assert result['disconnect_candidates']['disconnect']
    if linked['links']:
        row, = linked['links']
        assert (row['tokenizer_abort_operation'], row['tokenizer_dispatch_operation'], row['scheduler_abort_operation']) == (1, 2, 8)
        assert row['dispatch_start_to_scheduler_abort_start_ns'] == 10
        assert row['dispatch_return_precedes_scheduler_abort'] is (fault != 'overlap')
        assert row['tokenizer_asgi_invocation_observed'] is (fault != 'background')
        assert row['ipc_message_identity_verified'] is row['client_disconnect_cause_verified'] is False


def test_large_native_batch_stays_within_the_fixed_writer_row_bound(monkeypatch,tmp_path):
    from guard.adapters.sglang_request_identity_recording import canonical
    _,m,w=native(monkeypatch,tmp_path,'0.5.23')
    reqs=[m[sensor.BATCH].Req('EXAMPLE-'+str(i),i) for i in range(32)]
    opaque=object();worker=m[sensor.WORKER].TpModelWorker(m[sensor.RUNNER].ModelRunner(opaque))
    assert worker.forward_batch_generation(m[sensor.BATCH].ScheduleBatch(reqs),opaque) is opaque
    flow=[p for e,p in w['lif10'].events if e=='SG_SCHEDULER_FLOW']
    assert all(len(p['requests'])==32 and p['selection_complete'] for p in flow)
    assert all(len(canonical({'seq':1,'event':'SG_SCHEDULER_FLOW','monotonic_ns':100,
        'previous_sha256':'0'*64,'payload':p}))<=16384 for p in flow)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('cid',['LIF-10','LIF-12','REQ-12'])
def test_product_cli_collects_separate_worker_file_and_replays_partial_observations(tmp_path,monkeypatch,version,cid):
    import tests.test_sglang_request_identity_control as existing
    from guard.store import Store
    original=existing.world
    def selected(*args,**kwargs):return original(*args,**kwargs,include_request_flow=True,include_scheduler_flow=True)
    monkeypatch.setattr(existing,'world',selected)
    expected_status='COMPLETED' if cid=='LIF-10' else 'ABORTED'
    existing.test_cli_roundtrip_keeps_candidate_gaps_and_private_keys_out_of_bundle(
        tmp_path,monkeypatch,version,cid,expected_status=expected_status)
    evd,=Store(tmp_path/'store').find_latest('EVD',lambda o:True)
    trials=evd.observations['activation_steps'].value
    distinct_cases={'before','disconnect','after'} if cid=='LIF-10' else {'after'}
    assert {t['case_id'] for t in trials if t['scheduler_flow_candidates']}==distinct_cases
    for trial in trials:
        if trial['case_id'] not in distinct_cases:
            assert ('CANDIDATE_SCHEDULER_FLOW_TRIAL_AMBIGUOUS:' + trial['case_id']
                    in evd.observations['activation_missing'].value)
            continue
        expected_points = {'TpModelWorker.forward_batch_generation','ModelRunner.forward','common.release_kv_cache'}
        if cid == 'LIF-10' and trial['case_id'] == 'disconnect':
            expected_points.update({'Scheduler.abort_request', 'Scheduler.collect_inflight_reqs',
                                    'SchedulerBatchResultProcessor.process_batch_result_decode'})
            linked, = trial['scheduler_disconnect_candidates']
            dispatch, = trial['tokenizer_scheduler_abort_candidates']
            assert dispatch['scheduler_abort_operation'] == linked['abort_operation']
            assert dispatch['scheduler_process_context'] == linked['process_context']
            assert dispatch['tokenizer_process_context'] != linked['process_context']
            assert dispatch['ipc_message_identity_verified'] is dispatch['client_disconnect_cause_verified'] is False
            assert linked['same_batch_forward_candidates'] and linked['request_kv_row_absent_after_return']
            assert linked['gpu_completion_verified'] is linked['worker_gpu_resource_release_verified'] is False
        assert {r['point'] for r in trial['scheduler_flow_candidates']} == expected_points
        assert all(r['process_context']['pid']!=r['assignment_process_contexts'][0]['pid'] for r in trial['scheduler_flow_candidates'])
        assert all(not r['actual_worker_consumption_verified'] and not r['gpu_completion_verified'] for r in trial['scheduler_flow_candidates'])
    assert evd.observations['activation_violations'].value is None and not evd.observations['activation_scope_complete'].value
