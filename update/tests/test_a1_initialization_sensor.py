"""Exact pinned preparation code; MQ/config doubles are explicitly EXAMPLE."""
from copy import deepcopy
from collections import deque
from contextlib import nullcontext
import hashlib,json,multiprocessing,os,threading,time,types,weakref
from pathlib import Path
from types import SimpleNamespace as NS
from multiprocessing.connection import Connection
import pytest
from guard.adapters import vllm_lifecycle_sensor as base8,vllm_initialization_sensor as sensor,vllm_initialization_metadata as metadata
from guard.adapters import vllm_initialization_release_sensor as init_release,vllm_lifecycle_release_sensor as release_rows
from tests.test_lifecycle_sensor import CONTEXT
from tests.test_a1_rank_failure_sensor import codes,QuietLogger

REPO=Path(__file__).resolve().parents[2]
REFERENCE=Path(__file__).parent/'fixtures/vllm-mp-031/multiproc_executor.py'
PRIVATE='EXAMPLE_INITIALIZATION_PRIVATE'


class MQ:
    def __init__(self,*a,**kw):pass
    def export_handle(self):return None
    def wait_until_ready(self):pass
    @staticmethod
    def create_from_handle(*a):return MQ()


class OwnedReadyConnection(Connection):
    """EXAMPLE Windows named pipe adapter for Linux's exact Connection contract.

    The pinned source assertion is unchanged. Payload/EOF and wait still use
    this test's actual owned pipe; the adapter owns no serving process.
    """
    def __init__(self,inner):
        self._inner=inner
        super().__init__(inner.fileno(),readable=True,writable=False)
    def recv(self):return self._inner.recv()
    def _close(self):self._inner.close()


def make_world(session='a'*32,mode='normal',*,profile=sensor.PROFILE):
    release = profile == init_release.PROFILE
    reference = REFERENCE.parent.with_name('vllm-mp-030') / REFERENCE.name if release else REFERENCE
    source = (init_release if release else sensor).SOURCE_ADDITIONS[sensor.MP]
    raw=reference.read_bytes();assert hashlib.sha256(raw).hexdigest()==source
    compiled=codes(compile(raw,str(reference),'exec',dont_inherit=True,optimize=0))
    module=types.ModuleType(sensor.MP);module.__file__=str(reference)
    executor_cls=type('MultiprocExecutor',(),{'__module__':sensor.MP});worker_cls=type('WorkerProc',(),{'__module__':sensor.MP})
    class OMP:
        def __init__(self,config):pass
        def configure_omp_envs(self,**kwargs):return nullcontext()
    module.__dict__.update(weakref=weakref,deque=deque,FutureWrapper=object,WorkerProc=worker_cls,MessageQueue=MQ,
        MultiprocExecutor=executor_cls,Connection=multiprocessing.connection.Connection,multiprocessing=multiprocessing,
        cast=lambda cls,value:value,WorkerProcHandle=NS,OMPProcessManager=OMP,logger=QuietLogger(),
        set_multiprocessing_worker_envs=lambda n:None,aiter_requires_tcp_store=lambda:False,
        get_file_store_init_method=lambda:None,get_ip=lambda:None,set_torch_threads_for_runtime=lambda:None,
        get_mp_context=lambda:NS(Lock=threading.Lock,get_start_method=lambda:'spawn'),envs=NS(VLLM_MQ_MAX_CHUNK_BYTES_MB=1))
    for cls_name,methods in sensor.TARGETS.items():
        cls=vars(module)[cls_name]
        for method in methods:
            point=cls_name+'.'+method;fn=types.FunctionType(compiled[point],module.__dict__,method)
            setattr(cls,method,staticmethod(fn) if point in sensor.STATIC_POINTS else fn)
    module.WorkerProcHandle=type('WorkerProcHandle',(),{})
    module.WorkerProcHandle.from_unready_handle=staticmethod(lambda h,mq,peer_worker_response_mqs:NS(
        rank=h.rank,proc=h.proc,worker_response_mq=mq,peer_worker_response_mqs=peer_worker_response_mqs))
    base=types.ModuleType('_initialization_private_base');base.__file__=base8.__file__
    exec(compile(Path(base8.__file__).read_bytes(),base8.__file__,'exec',dont_inherit=True,optimize=0),base.__dict__)
    if release:
        observer_module = types.ModuleType('_initialization_private_release_observer')
        observer_module.__file__ = sensor.__file__
        exec(compile(Path(sensor.__file__).read_bytes(), sensor.__file__, 'exec', dont_inherit=True, optimize=0),
             observer_module.__dict__)
        init_release.configure(base, release_rows, observer_module)
    else:
        sensor.configure(base)
    class Observer(base.Observer):
        def __init__(self):super().__init__({'session':session},'b'*64);self.recorded=[]
        def _writer(self):return NS(context={**CONTEXT,'pid':os.getpid()})
        def emit(self,event,payload):self.recorded.append({'event':event,'payload':deepcopy(payload),'monotonic_ns':time.monotonic_ns()})
    observer=Observer();observer.instrument(module);observer.modules[sensor.MP]={'source_sha256':source,'code_sha256':'c'*64}
    observer.emit('MODULE',{'module':sensor.MP,'verified':True,**observer.modules[sensor.MP]})
    world=NS(observer=observer,module=module,base=base,created=[],terminated=[],mode=mode)
    def make_worker(**kw):
        rank=kw['rank'];reader,writer=multiprocessing.Pipe(duplex=False);death_reader,death_writer=multiprocessing.Pipe(duplex=False)
        handle=NS(rank=rank,ready_pipe=OwnedReadyConnection(reader),death_writer=death_writer,proc=NS(_popen=NS(pid=os.getpid())))
        world.created.append((handle,death_reader))
        if not (world.mode=='eof' and rank==1):
            writer.send({'status':'NOT_READY' if world.mode=='partial-failure' and rank==1 else 'READY',
                'handle':NS(local_reader_ranks=[0]),'peer_response_handles':[]})
        writer.close();return handle
    worker_cls.make_worker_process=staticmethod(make_worker)
    executor=executor_cls();executor.__dict__.update(world_size=2,local_world_size=2,monitor_workers=False,vllm_config=NS(),
        parallel_config=NS(data_parallel_size_local=1,node_rank_within_dp=0,node_rank=0,master_addr=None),
        shutdown=lambda:None,_get_parallel_sizes=lambda:(2,1,1),_is_driver_worker=lambda rank:rank==0,
        _post_init_executor=lambda:None,_get_output_rank=lambda:0,_ensure_worker_termination=lambda procs:world.terminated.extend(procs))
    world.executor=executor;return world


def invoke(world):
    try:return world.executor._init_executor()
    finally:
        finalizer=world.executor.__dict__.get('_finalizer')
        if finalizer:finalizer.detach()
        for handle,reader in world.created:
            handle.ready_pipe.close();reader.close()
            if handle.death_writer:handle.death_writer.close()


def packet(world,bound=True):
    rows=[{'event':'START','payload':{'context':CONTEXT}},*world.observer.recorded]
    rows=[{**row,'seq':index} for index,row in enumerate(rows)]
    return {'recordings':[{'session_owner_match':True,'listed_file_identity_match':True,
        'capture':{'records':rows,'process_context_verified':bound,'image_digest_verified':False}}]}


@pytest.mark.parametrize('mode',['normal','partial-failure','eof','recovered-normal'])
def test_exact_startup_static_descriptors_aggregate_and_cleanup(mode):
    world=make_world(mode=mode)
    assert type(vars(world.module.WorkerProc)['wait_for_ready']) is staticmethod
    if mode in {'partial-failure','eof'}:
        with pytest.raises(Exception,match='WorkerProc initialization failed'):invoke(world)
        assert len(world.terminated)==2
        assert all(h.death_writer is None for h,r in world.created)
    else:
        assert invoke(world) is None and len(world.executor.workers)==2 and world.executor.output_rank==0
        assert not world.terminated
    rows=[r['payload'] for r in world.observer.recorded if r['event']=='INITIALIZATION']
    assert rows and PRIVATE not in json.dumps(rows)
    for row in rows:metadata.validate_sample(row)
    projection=metadata.project(packet(world),{'init_expected_ranks':['0','1']})
    correspondence,=projection['correspondence'];assert correspondence['same_process_interval_observed']
    assert correspondence['ready_failure_propagation_observed']==(mode in {'partial-failure','eof'})
    assert correspondence['required_rank_ready_return_observed']==(mode not in {'partial-failure','eof'})
    assert not correspondence['confirmed_violation'] and not projection['whole_scope_complete']
    for flag in ('producer_authenticated','failure_activation_verified','cross_phase_lineage_verified','service_gate_verified'):
        assert projection[flag] is False
    if mode in {'partial-failure', 'eof'}:
        from guard.executors.kubernetes_initialization import _activation_observations

        capture = packet(world)
        capture['recordings'][0]['capture'].update(
            provenance={'owner_binding_verified': True, 'capture_sha256': 'd' * 64},
            summary={'recording_closed': True, 'discarded_tail_bytes': 0},
        )
        limits = {'init_expected_ranks': ['0', '1'], 'init_phase': 'partial-failure'}
        bounded = metadata.project(capture, limits)
        observations = _activation_observations(bounded, [], [], source_sha256='e' * 64, declared_phase='partial-failure')
        step, = observations['activation_steps']
        assert step['step'] == 'native-initialization-failure-propagation'
        proof = step['source_failure_recording']
        assert proof['sha256'] == 'd' * 64
        assert proof['image_digest_verified'] is False
        rows_by_sequence = {row['seq']: row for row in capture['recordings'][0]['capture']['records']}
        for key in ('aggregate_call_and_raise_seq', 'ready_call_and_raise_seq'):
            assert [rows_by_sequence[seq]['payload']['phase'] for seq in proof[key]] == ['CALL', 'RAISE']
        assert observations['activation_violations'] == [] and observations['activation_scope_complete'] is False

        capture['recordings'][0]['capture']['summary']['discarded_tail_bytes'] = 1
        partial = metadata.project(capture, limits)
        observations = _activation_observations(partial, [], [], source_sha256='e' * 64, declared_phase='partial-failure')
        assert observations['activation_steps'] == []
        assert 'INITIALIZATION_FAILURE_PROPAGATION_RECEIPT_UNAVAILABLE' in observations['activation_missing']


@pytest.mark.parametrize('declared_phase', ['normal', 'recovered-normal'])
def test_lif09_normal_correspondence_requires_closed_source_recording(declared_phase):
    from guard.executors.kubernetes_initialization import _activation_observations

    world = make_world(mode=declared_phase)
    assert invoke(world) is None
    native = packet(world)
    capture = native['recordings'][0]['capture']
    capture.update(provenance={'owner_binding_verified': True, 'capture_sha256': 'd' * 64},
                   summary={'recording_closed': True, 'discarded_tail_bytes': 0})
    limits = {'init_expected_ranks': ['0', '1'], 'init_phase': declared_phase}
    trials = [{'binding_verified': True, 'policy_window_verified': True, 'normal_shape_verified': True}]
    source = sensor.SOURCE_ADDITIONS[sensor.MP]
    options = {'source_sha256': source, 'declared_phase': declared_phase, 'require_normal_receipt': True}

    projection = metadata.project(native, limits, source_sha256=source)
    activation = _activation_observations(projection, trials, [], **options)
    normal, control = activation['activation_steps']
    assert normal['step'] == 'native-initialization-correspondence'
    receipt = normal['source_recording']
    assert receipt['sha256'] == capture['provenance']['capture_sha256']
    for field in ('aggregate_call_and_return_seq', 'ready_call_and_return_seq'):
        assert [capture['records'][seq]['payload']['phase'] for seq in receipt[field]] == ['CALL', 'RETURN']
    assert control['step'] == 'direct-initialization-normal-control'
    assert 'INITIALIZATION_NORMAL_SOURCE_RECORDING_UNAVAILABLE' not in activation['activation_missing']

    capture['summary']['recording_closed'] = False
    partial = metadata.project(native, limits, source_sha256=source)
    raw, = partial['correspondence']
    assert raw['same_process_interval_observed'] and raw['required_rank_ready_return_observed']
    assert 'source_recording' not in raw
    activation = _activation_observations(partial, trials, [], **options)
    assert activation['activation_steps'] == [control]
    assert 'INITIALIZATION_NORMAL_SOURCE_RECORDING_UNAVAILABLE' in activation['activation_missing']
    assert activation['activation_violations'] == [] and activation['activation_scope_complete'] is False


@pytest.mark.parametrize('profile', [sensor.PROFILE, init_release.PROFILE])
@pytest.mark.parametrize('declared_phase', ['normal', 'recovered-normal'])
def test_normal_ready_rank_does_not_match_when_reported_worker_pids_conflict(profile, declared_phase):
    world = make_world(mode=declared_phase, profile=profile)
    assert invoke(world) is None
    native = packet(world)
    capture = native['recordings'][0]['capture']
    capture.update(provenance={'owner_binding_verified': True, 'capture_sha256': 'd' * 64},
                   summary={'recording_closed': True, 'discarded_tail_bytes': 0})
    terminal = next(row['payload'] for row in capture['records'] if row['event'] == 'INITIALIZATION'
                    and row['payload']['point'] == 'WorkerProc.wait_for_ready' and row['payload']['phase'] == 'RETURN')
    returned = terminal['returned_handles'][0]
    expected_pid = next(row['pid'] for row in terminal['expected_handles'] if row['rank'] == returned['rank'])
    assert type(expected_pid) is int and returned['pid'] == expected_pid
    limits = {'init_expected_ranks': ['0', '1'], 'init_phase': declared_phase}
    source = (init_release if profile == init_release.PROFILE else sensor).SOURCE_ADDITIONS[sensor.MP]
    conflict = 'required_rank_ready_worker_pid_conflict'

    for reported_pid, expected_ready in ((expected_pid, True), (None, True), (expected_pid + 1, False)):
        returned['pid'] = reported_pid
        projected = metadata.project(native, limits, source_sha256=source)
        row, = projected['correspondence']
        assert row['same_process_interval_observed'] and row['source_recording']['sha256'] == 'd' * 64
        assert row['required_rank_ready_return_observed'] is expected_ready
        assert (conflict in projected['missing']) is (not expected_ready)
        assert row['all_model_loads_verified'] is row['service_gate_verified'] is False

    legacy = metadata.project(native, {'init_expected_ranks': ['0', '1']}, source_sha256=source)
    assert legacy['correspondence'][0]['required_rank_ready_return_observed'] and conflict not in legacy['missing']


def test_dead_process_claims_stay_unverified_and_changed_rank_declaration_is_not_normal():
    world=make_world();invoke(world)
    unbound=metadata.project(packet(world,False),{'init_expected_ranks':['0','1']})
    assert unbound['samples'] and all(r['safe_file_claim_retained'] and not r['process_binding_verified'] for r in unbound['samples'])
    assert all(not r['same_process_interval_observed'] for r in unbound['correspondence'])
    mismatch=metadata.project(packet(world),{'init_expected_ranks':['0']})
    assert not mismatch['correspondence'][0]['required_rank_ready_return_observed']
    assert not mismatch['correspondence'][0]['declared_world_rank_workers_match']


def test_descriptor_or_late_code_replacement_fails_closed_without_changing_original_call():
    world=make_world();fn=vars(world.module.WorkerProc)['wait_for_ready'].__func__.__wrapped__
    fn.__code__=(lambda *args,**kw:[]).__code__
    assert world.module.WorkerProc.wait_for_ready([])==[]
    assert sensor.MP not in world.observer.modules
    assert not [r for r in world.observer.recorded if r['event']=='INITIALIZATION']


@pytest.mark.parametrize('key,value',[('failure_activation_verified',True),('service_gate_verified',True),('response_status',PRIVATE),
    ('world_size',True),('returned_handles',[{'rank':0,'pid':0}]),('source_sha256','0'*64)])
def test_closed_metadata_rejects_unsafe_or_overclaimed_values(key,value):
    world=make_world();invoke(world);sample=deepcopy(next(r['payload'] for r in world.observer.recorded if r['event']=='INITIALIZATION' and r['payload']['phase']=='RETURN'))
    sample[key]=value
    with pytest.raises(ValueError,match='INITIALIZATION_SAMPLE_INVALID'):metadata.validate_sample(sample)
