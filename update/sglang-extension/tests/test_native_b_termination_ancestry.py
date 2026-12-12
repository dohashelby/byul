"""Genuine fixed observer methods on OWN source only, never actual SGLang."""
from copy import deepcopy
import json,os,time,types
from pathlib import Path
import pytest
from guard.models import sha256_hex
from guard_sglang.native_b import termination,termination_sensor,supply
from guard_sglang.native_b import termination_ancestry_observation as raw
from test_native_b_worker_log_entry import world,load_source,UTILITY

SOURCE=b'''class Scheduler:
    def init_tp_model_worker(self):raise ValueError('OWN-private-error')
    def init_model_worker(self):return self.init_tp_model_worker()
    def init_all_attention_backends(self):pass
    def init_all_cuda_graphs(self):pass
    def get_init_info(self):return {'status':'ready'}
    def handle_shutdown(self,obj):self.gracefully_exit=True
    def release_host_resources(self):
        if RELEASE_FAIL:raise SENTINEL
        return RESULT

def run_scheduler_process(server_args,port_args,gpu_id,tp_rank,pp_rank,dp_rank):
    try:Scheduler().init_model_worker()
    except ValueError:
        message=get_exception_traceback()
        logger.error('Scheduler hit an exception: '+message)
    finally:Scheduler().release_host_resources()
    return RESULT
'''


def setup(tmp_path,monkeypatch,version):
    assets,cause,cb,co,startup,params=world(tmp_path,monkeypatch,version)
    ta,_,receipt=termination.prepare_termination_session(version)
    def module(name,data):
        p=tmp_path/(name+'.py');p.write_bytes(data);m=types.ModuleType(name);m.__file__=str(p)
        exec(compile(data,str(p),'exec',dont_inherit=True,optimize=0),vars(m));return m
    term=module('_OWN_term_sensor',ta['guard_termination_sensor.py'])
    tb=module('_OWN_term_base',ta['guard_lifecycle_base.py']);release=termination.release(version)
    path=tmp_path/'scheduler.py';path.write_bytes(SOURCE)
    release['sources'][raw.SCHEDULER.replace('.','/')+'.py']={'size':len(SOURCE),'sha256':sha256_hex(SOURCE)}
    def read_file(path,sizes,limit):
        data=Path(path).read_bytes();assert len(data) in sizes and len(data)<=limit
        return data,{'sha256':sha256_hex(data),'bytes':len(data),'group_or_other_writable':False}
    fields=types.SimpleNamespace(_artifact=lambda path,pin: params['read_file'](path,[57586],57586)[0],
        _fields=__import__('guard_sglang.native_b.graph_sensor',fromlist=['_fields'])._fields)
    term.configure(tb,release,fields_reader=fields,file_reader=types.SimpleNamespace(read_file=read_file))
    to=tb.Observer({'session':receipt['session']},'c'*64);events=[]
    class Journal:
        def write(self,event,payload):events.append((event,deepcopy(payload),time.monotonic_ns()))
    to._writer=lambda:Journal();tb._OBSERVER=to;term._BASE=tb
    term.INSTALL_STATUS={'stage':'installed','installed':True}
    utility=load_source(tmp_path,monkeypatch,cb,co,'sglang.utils',UTILITY)
    sentinel=RuntimeError('OWN-never-exported');result=object()
    node=load_source(tmp_path,monkeypatch,cb,co,raw.SCHEDULER,SOURCE,
        get_exception_traceback=utility.get_exception_traceback,logger=types.SimpleNamespace(error=lambda message:None),
        RELEASE_FAIL=False,SENTINEL=sentinel,RESULT=result)
    # The OWN combined fixture already executed this exact source via the
    # genuine checked startup loader. Termination instruments only its own
    # disjoint methods; this typed source slot is not a live installation proof.
    to.instrument(node)
    info={'source_sha256':sha256_hex(SOURCE),'code_sha256':tb.code_digest(compile(SOURCE,node.__file__,'exec',dont_inherit=True,optimize=0))}
    to.modules[raw.SCHEDULER]=info;to.emit('MODULE',{'module':raw.SCHEDULER,'verified':True,**info})
    return cause,term,cb,tb,co,to,node,events,sentinel,result,assets,receipt,startup,params


def attach(values,on_record):
    cause,term,cb,tb,co,to,node,events,error,result,assets,*_=values
    return raw.attach_termination_ancestry(cause,term,cause_source=assets['guard_initialization_cause_sensor.py'],
        termination_source=Path(term.__file__).read_bytes(),base_source=assets['guard_lifecycle_base.py'],
        on_record_for_context=on_record)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('fail',[False,True])
def test_real_existing_observer_callbacks_keep_original_result_exception_and_actual_ancestry(version,fail,tmp_path,monkeypatch):
    values=setup(tmp_path,monkeypatch,version);node=values[6];out=[]
    before=type(values[5]).emit;hook=attach(values,lambda context,value:out.append((context,json.loads(value))))
    node.RELEASE_FAIL=fail
    if fail:
        with pytest.raises(RuntimeError) as caught:node.run_scheduler_process(None,None,0,0,0,None)
        assert caught.value is values[8]
    else:assert node.run_scheduler_process(None,None,0,0,0,None) is values[9]
    assert len(out)==2 and [p['termination_phase'] for _,p in out]==['CALL','RAISE' if fail else 'RETURN']
    for context,p in out:
        assert context==p['context'] and not p['resource_reclamation_verified']
        assert not p['actual_error_or_stop_cause_verified'] and not p['whole_check_verified']
        assert p['actual_same_native_invocation_on_stack_observed'] is (os.name=='posix')
        assert (p['source_process_operation'] is not None) is (os.name=='posix')
    assert 'OWN-private-error' not in repr(out) and 'OWN-never-exported' not in repr(out)
    assert type(values[5]).emit is before
    status=hook.close();assert status['returned_records']==2 and not status['owned_instance_callback_present']
    assert hook.close()==status
    assert 'emit' not in vars(values[5])


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_failed_export_and_outside_entry_are_diagnostics_without_changing_original_flow(version,tmp_path,monkeypatch):
    values=setup(tmp_path,monkeypatch,version);node=values[6];out=[]
    hook=attach(values,lambda context,value:out.append(json.loads(value)))
    assert node.Scheduler().release_host_resources() is values[9]
    assert all(not p['actual_same_native_invocation_on_stack_observed'] for p in out)
    hook.close()
    def fail(*args):raise OSError('OWN-not-exported')
    hook=attach(values,fail)
    assert node.run_scheduler_process(None,None,0,0,0,None) is values[9]
    status=hook.close();assert status['attempted_records']==2 and status['returned_records']==0
    assert status['last_gap']=='ancestry_observation_or_export_unconfirmed'


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_foreign_instance_callback_is_preserved_before_and_after_close(version,tmp_path,monkeypatch):
    values=setup(tmp_path,monkeypatch,version);owner=values[5];foreign=lambda *args:None
    owner.emit=foreign
    with pytest.raises(ValueError,match='FOREIGN_CALLBACK_PRESERVED'):attach(values,lambda *args:None)
    assert owner.emit is foreign;del owner.emit
    hook=attach(values,lambda *args:None);owner.emit=foreign
    assert hook.close()['last_gap']=='foreign_termination_callback_preserved' and owner.emit is foreign


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_owned_fork_resolves_child_generation_and_metadata_state_or_reports_actual_platform_limit(version,tmp_path,monkeypatch):
    values=setup(tmp_path,monkeypatch,version);out=[]
    handle=attach(values,lambda context,line:out.append((context,json.loads(line))))
    if not hasattr(os,'fork'):
        assert values[6].run_scheduler_process(None,None,0,0,0,None) is values[9]
        assert all(context is None and not packet['actual_same_native_invocation_on_stack_observed'] for context,packet in out)
        handle.close();return # Actual unsupported platform result, no skipped Linux claim.
    read,write=os.pipe();child=os.fork()
    if child==0:
        os.close(read)
        try:
            assert values[6].run_scheduler_process(None,None,0,0,0,None) is values[9]
            value={'pid':os.getpid(),'records':out,'status':handle.close()}
            content=json.dumps(value).encode();assert os.write(write,content)==len(content)
        except BaseException:
            os.close(write);os._exit(2)
        os.close(write);os._exit(0)
    os.close(write)
    with os.fdopen(read,'rb') as stream:content=stream.read(65537)
    waited,status=os.waitpid(child,0)
    assert waited==child and status==0 and len(content)<=65536
    value=json.loads(content)
    assert value['pid']==child and value['status']['returned_records']==2
    assert all(c['pid']==child and p['pid']==child and p['actual_same_native_invocation_on_stack_observed'] for c,p in value['records'])
    assert handle.status()['returned_records']==0 # Parent state/FD/key not reused as child state.
    assert values[6].run_scheduler_process(None,None,0,0,0,None) is values[9]
    assert all(c['pid']==os.getpid() for c,p in out)
    assert out[0][1]['source_native_frame_hmac_sha256']!=value['records'][0][1]['source_native_frame_hmac_sha256']
    handle.close()


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_detail_bound_preserves_original_calls_and_marks_missing_coverage(version,tmp_path,monkeypatch):
    values=setup(tmp_path,monkeypatch,version);out=[]
    handle=attach(values,lambda context,line:out.append(line))
    for _ in range(10):assert values[6].run_scheduler_process(None,None,0,0,0,None) is values[9]
    status=handle.close()
    assert status['attempted_records']==status['returned_records']==len(out)==raw.MAX_RECORDS
    assert status['detail_bound_reached'] and status['last_gap']=='ancestry_detail_bound_reached'
    assert not status['whole_check_verified']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_nearer_source_wrapper_before_native_entry_does_not_borrow_an_outer_same_code_frame(version,tmp_path,monkeypatch):
    values=setup(tmp_path,monkeypatch,version);co=values[4];node=values[6];out=[]
    original=co._writer;state={'nested':False,'entered':False,'injected':False}
    class Writer:
        def write(self,event,payload):
            original().write(event,payload)
            if event=='SG_INIT_PROCESS' and state['nested'] and not state['injected']:
                state['injected']=True
                assert node.Scheduler().release_host_resources() is values[9]
    co._writer=lambda:Writer()
    def logger(message):
        if not state['entered']:
            state.update(entered=True,nested=True)
            assert node.run_scheduler_process(None,None,0,0,0,None) is values[9]
            state['nested']=False
    node.logger=types.SimpleNamespace(error=logger)
    handle=attach(values,lambda context,line:out.append(json.loads(line)))
    assert node.run_scheduler_process(None,None,0,0,0,None) is values[9]
    handle.close();assert len(out)==6
    assert not any(p['actual_same_native_invocation_on_stack_observed'] for p in out[:2])
    assert all(p['actual_same_native_invocation_on_stack_observed'] is (os.name=='posix') for p in out[2:])
    if os.name=='posix':assert out[2]['source_process_operation']!=out[4]['source_process_operation']
