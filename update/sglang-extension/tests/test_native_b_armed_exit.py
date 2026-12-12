"""Own wire/platform/order calibration only; no Linux/engine termination claim."""
import base64
from copy import deepcopy
import json
import stat
import sys
import threading
import types
import pytest
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_b import armed_exit as consumer,armed_exit_observation as reader
from guard_sglang.native_b import process_observation as process,termination,startup_exit_observation as retained
from guard_sglang.native_b import termination_recording
from test_native_b_process import world_process


def frame(version='0.5.23'):
    _,env,watch=world_process();identity=deepcopy(env['packet']['observed_identity'])
    _,_,receipt=termination.prepare_termination_session(version)
    config=consumer.prepare_armed_exit_collection(identity,receipt,**{k:watch[k] for k in
        ('environment_sha256','target_sha256','binding_sha256','attempt_sha256','timeout_ms')},arm_validity_ms=80)
    actor=deepcopy(identity);actor.update(observed_started_ns=40,observed_finished_ns=50)
    observer=deepcopy(identity);observer['context']=deepcopy(env['observer_before']);observer['source_process_context']=deepcopy(env['observer_before'])
    observer.update(namespace_pid_chain=[observer['context']['pid']],observed_started_ns=10,observed_finished_ns=20)
    prefix=termination_recording.canonical({'seq':0,'event':'START','payload':config['expected_start'],
        'monotonic_ns':25,'previous_sha256':'0'*64})
    uid=identity['context']['uid'];directory=[1,2,uid,stat.S_IFDIR|0o700,2,0,1,1]
    file=[1,3,uid,stat.S_IFREG|0o600,1,len(prefix),1,1]
    arm={'schema':reader.ARM_SCHEMA,'input_sha256':sha256_hex(canonical_json(config)),
        'receipt_sha256':config['receipt_sha256'],'nonce':config['nonce'],
        **{k:config['watch'][k] for k in ('version','environment_sha256','target_sha256','binding_sha256','attempt_sha256')},
        'actor_after_pidfd':actor,'observer':observer,'pidfd_generation_bound':True,'first_check_not_exited':True,
        'first_check_started_ns':60,'first_check_finished_ns':70,'expires_ns':60+80000000,
        'directory_identity':directory,'file_identity':file,'prefix_sha256':sha256_hex(prefix),'prefix_bytes':len(prefix),
        'prefix_read_finished_ns':30,'execution_authorized':False,'producer_authenticated':False,'whole_scope_complete':False}
    now=deepcopy(actor);now.update(observed_started_ns=80,observed_finished_ns=90)
    observer_now=deepcopy(observer);observer_now.update(observed_started_ns=80,observed_finished_ns=90)
    recipe=consumer.armed_exit_contract(config,receipt)
    gate={'arm_raw':reader.canonical(arm)+b'\n','source_before_sha256':recipe['source_sha256'],
        'source_after_sha256':recipe['source_sha256'],'stdin_sha256':recipe['stdin_sha256'],
        'binding_now_sha256':watch['binding_sha256'],'actor_now':now,'observer_now':observer_now,'checked_at_ns':100,
        'stream_open':True,'arm_original_preserved':True,'transport_errors':[]}
    return config,receipt,arm,gate,prefix


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_arm_precedes_existing_control_and_gate_is_single_use(version):
    config,receipt,_,env,_=frame(version);calls=[]
    gate=consumer.ArmedControlGate(config,receipt)
    def fresh():calls.append('fresh');return env
    checked=gate.invoke(fresh,lambda:calls.append('approved'))
    assert calls==['fresh','approved'] and checked['preconditions_verified']
    assert not checked['execution_authorized'] and not checked['whole_scope_complete']
    with pytest.raises(ValueError,match='ALREADY_CONSUMED'):gate.invoke(fresh,lambda:calls.append('wrong'))
    assert calls==['fresh','approved']


def test_control_exception_consumes_gate_without_retry_or_recording_error_payload():
    config,receipt,_,env,_=frame();gate=consumer.ArmedControlGate(config,receipt)
    error=RuntimeError('EXAMPLE-private-not-recorded')
    def approved():raise error
    with pytest.raises(RuntimeError) as got:gate.invoke(lambda:env,approved)
    assert got.value is error
    with pytest.raises(ValueError,match='ALREADY_CONSUMED'):gate.invoke(lambda:env,lambda:None)


def test_same_gate_cannot_be_consumed_concurrently():
    config,receipt,_,env,_=frame();gate=consumer.ArmedControlGate(config,receipt);out=[]
    def invoke():
        try:gate.invoke(lambda:env,lambda:out.append('approved'))
        except ValueError as error:out.append(str(error))
    threads=[threading.Thread(target=invoke) for _ in range(2)]
    for thread in threads:thread.start()
    for thread in threads:thread.join()
    assert out.count('approved')==1 and out.count('SGLANG_ARMED_GATE_ALREADY_CONSUMED')==1


@pytest.mark.parametrize('damage',['pid','start','exe','namespace','reader','reader-exit','worker-exit','clock','expired',
    'future','source','input','binding','stream','original','transport','first-poll','opened','arm-mode','arm-uid',
    'arm-prefix','arm-nonce','arm-authority','arm-shape','arm-extra','arm-duplicate','arm-canonical'])
def test_stale_unbound_malformed_or_completed_stream_never_opens_control(damage):
    config,receipt,arm,env,_=frame();calls=[]
    if damage=='pid':env['actor_now']['context']['pid']+=1
    elif damage=='start':env['actor_now']['context']['start_ticks']+=1
    elif damage=='exe':env['actor_now']['executable_inode']+=1
    elif damage=='namespace':env['actor_now']['namespace_pid_chain']=[42]
    elif damage=='reader':env['observer_now']['context']['start_ticks']+=1
    elif damage=='reader-exit':env['observer_now']['process_state']='Z'
    elif damage=='worker-exit':env['actor_now']['process_state']='Z'
    elif damage=='clock':env['observer_now']['context']['time_offsets_sha256']='0'*64
    elif damage=='expired':env['checked_at_ns']=arm['expires_ns']
    elif damage=='future':env['actor_now']['observed_finished_ns']=env['checked_at_ns']+1
    elif damage=='source':env['source_after_sha256']='0'*64
    elif damage=='input':env['stdin_sha256']='0'*64
    elif damage=='binding':env['binding_now_sha256']='0'*64
    elif damage=='stream':env['stream_open']=False
    elif damage=='original':env['arm_original_preserved']=False
    elif damage=='transport':env['transport_errors']=['EXAMPLE-incomplete']
    elif damage=='first-poll':arm['first_check_not_exited']=False
    elif damage=='opened':arm['pidfd_generation_bound']=False
    elif damage=='arm-mode':arm['file_identity'][3]=stat.S_IFREG|0o644
    elif damage=='arm-uid':arm['file_identity'][2]+=1
    elif damage=='arm-prefix':arm['prefix_bytes']+=1
    elif damage=='arm-nonce':arm['nonce']='0'*32
    elif damage=='arm-authority':arm['execution_authorized']=True
    elif damage=='arm-shape':arm=[]
    elif damage=='arm-extra':arm['private_payload']='EXAMPLE-rejected'
    if damage.startswith('arm-') or damage in ('first-poll','opened'):
        env['arm_raw']=reader.canonical(arm)+b'\n'
    if damage=='arm-duplicate':env['arm_raw']=env['arm_raw'].replace(b'{',b'{"nonce":"extra",',1)
    elif damage=='arm-canonical':env['arm_raw']=json.dumps(arm).encode()+b'\n'
    with pytest.raises(ValueError):consumer.ArmedControlGate(config,receipt).invoke(lambda:env,lambda:calls.append(True))
    assert not calls


@pytest.mark.parametrize('damage',['path','filename','header','receipt','nonce','timeout','validity','shape','dependency'])
def test_preparation_preserves_exact_source_receipt_and_private_scope(damage):
    config,receipt,_,_,_=frame()
    if damage=='path':config['directory']+='/other'
    elif damage=='filename':config['filename']='../other'
    elif damage=='header':config['expected_start']['sensor_sha256']='0'*64
    elif damage=='receipt':config['receipt_sha256']='0'*64
    elif damage=='nonce':config['nonce']=[]
    elif damage=='timeout':config['watch']['timeout_ms']=True
    elif damage=='validity':config['arm_validity_ms']=101
    elif damage=='shape':config['watch']=[]
    else:config['dependency_sources']['process']=base64.b64encode(b'raise AssertionError').decode()
    with pytest.raises(ValueError):consumer.armed_exit_contract(config,receipt)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_actual_unsupported_producer_packet_is_consumed_without_arm_or_fake_exit(monkeypatch,version):
    config,receipt,_,gate,_=frame(version);lines=[]
    monkeypatch.setattr(reader,'sys',types.SimpleNamespace(platform='EXAMPLE-unsupported'))
    packet=reader.observe(config,lines.append)
    assert not lines and packet['gaps']==['linux_pidfd_support_unavailable']
    env={k:gate[k] for k in ('source_before_sha256','source_after_sha256','stdin_sha256')}
    env.update(binding_before_sha256=config['watch']['binding_sha256'],binding_after_sha256=config['watch']['binding_sha256'],
        arm_raw=None,packet=packet,transport_report={'capture_complete':True,'collection_gap':False,'cleanup_errors':[]},data_origin='EXAMPLE')
    result=consumer.project_armed_exit(env,config=config,receipt=receipt)
    assert not result['collection_usable'] and not result['facts']['actual_OS_exit_interval_observed']
    assert 'historical_arm_unobserved' in result['missing'] and not result['whole_scope_complete']


def final_frame(version='0.5.23',*,ended=False):
    config,receipt,arm,gate,prefix=frame(version)
    # Own START/END fixture only, not an engine termination recording.
    raw=prefix
    if ended:
        raw+=termination_recording.canonical({'seq':1,'event':'END','payload':{'reason':'PROCESS_EXIT'},
            'monotonic_ns':150,'previous_sha256':sha256_hex(prefix)})
    # Parser requires >=2 rows; retain a legitimate unverified source diagnostic
    # for the no-END case, rather than inventing a completed callback.
    else:
        module=next(iter(termination.release(version)['sources'])).removesuffix('.py').replace('/','.')
        raw+=termination_recording.canonical({'seq':1,'event':'MODULE','payload':{'module':module,'verified':False},
            'monotonic_ns':150,'previous_sha256':sha256_hex(prefix)})
    p={'schema':reader.RESULT_SCHEMA,'input_sha256':gate['stdin_sha256'],'receipt_sha256':config['receipt_sha256'],
        'started_ns':1,'finished_ns':300,'arm_sha256':sha256_hex(gate['arm_raw']),'exit_between_monotonic_ns':[60,200],
        'read_started_ns':210,'read_finished_ns':250,'directory_identity_after':deepcopy(arm['directory_identity']),
        'file_identity_after':[*arm['file_identity'][:5],len(raw),2,2],
        'recording_sha256':sha256_hex(raw),'recording_bytes':len(raw),'recording_base64':base64.b64encode(raw).decode(),
        'gaps':[],'current_actor_binding_after_exit_verified':False,'writer_of_all_bytes_authenticated':False,
        'exit_cause_verified':False,'cleanup_verified':False,'whole_scope_complete':False}
    env={k:gate[k] for k in ('source_before_sha256','source_after_sha256','stdin_sha256','arm_raw')}
    env.update(binding_before_sha256=config['watch']['binding_sha256'],binding_after_sha256=config['watch']['binding_sha256'],
        packet=p,transport_report={'capture_complete':True,'collection_gap':False,'cleanup_errors':[]},data_origin='EXAMPLE')
    return config,receipt,env,raw


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('ended',[False,True])
def test_historical_original_never_becomes_current_actor_or_cause_device_release(version,ended):
    config,receipt,env,raw=final_frame(version,ended=ended)
    result=consumer.armed_exit_contract(config,receipt)['project'](env)
    assert result['collection_usable'] and result['facts']['actual_OS_exit_interval_observed']
    assert result['facts']['original_recording_sha256']==sha256_hex(raw)
    assert result['facts']['historical_summary']['recording_closed']==ended
    assert not result['facts']['current_actor_binding_after_exit_verified'] and not result['facts']['cleanup_verified']
    assert not result['facts']['exit_cause_verified'] and not result['whole_scope_complete']
    assert result['observations']['activation_violations']=={'value':None,'collected':False}
    assert isinstance(result['observations']['activation_steps']['value'],list)


@pytest.mark.parametrize('damage',['timeout','transport','cleanup','binding','mode','inode','event-clock'])
def test_collection_failure_keeps_original_but_not_exit_qualification(damage):
    config,receipt,env,raw=final_frame();p=env['packet']
    if damage=='timeout':p['exit_between_monotonic_ns']=None;p['gaps']=['source_actor_exit_unobserved']
    elif damage=='transport':env['transport_report']['capture_complete']=False
    elif damage=='cleanup':env['transport_report']['cleanup_errors']=['EXAMPLE-unverified']
    elif damage=='binding':env['binding_after_sha256']='0'*64
    elif damage=='mode':p['file_identity_after'][3]=stat.S_IFREG|0o644
    elif damage=='inode':p['file_identity_after'][1]+=1
    else:p['exit_between_monotonic_ns'][1]=100
    result=consumer.project_armed_exit(env,config=config,receipt=receipt)
    assert not result['collection_usable'] and not result['facts']['actual_OS_exit_interval_observed']
    assert result['facts']['original_recording_sha256']==sha256_hex(raw)


def test_start_only_original_is_preserved_without_inventing_end_or_source_pairs():
    config,receipt,env,raw=final_frame();p=env['packet'];raw=raw.splitlines(keepends=True)[0]
    p.update(recording_sha256=sha256_hex(raw),recording_bytes=len(raw),recording_base64=base64.b64encode(raw).decode())
    p['file_identity_after'][5]=len(raw)
    result=consumer.project_armed_exit(env,config=config,receipt=receipt)
    assert result['facts']['original_recording_sha256']==sha256_hex(raw)
    assert result['facts']['historical_summary'] is None and not result['collection_usable']
    assert 'historical_termination_parser_rejected' in result['missing']


@pytest.mark.parametrize('damage',['source','arm-hash','input','wire','effect','unknown-gap','raw-hash','prefix','interval','read-clock','extra'])
def test_changed_source_wire_or_invented_effect_is_rejected(damage):
    config,receipt,env,raw=final_frame();p=env['packet']
    if damage=='source':env['source_after_sha256']='0'*64
    elif damage=='arm-hash':p['arm_sha256']='0'*64
    elif damage=='input':p['input_sha256']='0'*64
    elif damage=='wire':env['packet']=[]
    elif damage=='effect':p['cleanup_verified']=True
    elif damage=='unknown-gap':p['gaps']=[{}]
    elif damage=='raw-hash':p['recording_sha256']='0'*64
    elif damage=='prefix':
        arm=json.loads(env['arm_raw']);arm['prefix_sha256']='0'*64;env['arm_raw']=reader.canonical(arm)+b'\n';p['arm_sha256']=sha256_hex(env['arm_raw'])
    elif damage=='interval':p['exit_between_monotonic_ns']=[61,200]
    elif damage=='read-clock':p['read_finished_ns']=301
    else:p['raw_error']='EXAMPLE-not-allowed'
    with pytest.raises(ValueError):consumer.project_armed_exit(env,config=config,receipt=receipt)


@pytest.mark.parametrize('events,emit_fails',[(True,False),(False,False),(True,True)])
def test_reader_emits_arm_after_post_open_identity_and_empty_poll_before_bounded_watch(monkeypatch,events,emit_fails):
    config,receipt,arm,_,prefix=frame();log=[];opened=set();clock=[100];state={'watched':False}
    def tick():clock[0]+=1;return clock[0]
    def inspect(pid):
        row=deepcopy(arm['observer'] if pid==arm['observer']['context']['pid'] else arm['actor_after_pidfd'])
        row.update(observed_started_ns=tick(),observed_finished_ns=tick());log.append('inspect_'+str(pid));return row
    proc=types.SimpleNamespace(prepare_watch_input=process.prepare_watch_input,_hash=process._hash,inspect_process=inspect)
    def open_fd(*args,**kwargs):opened.add(2);log.append('journal_open');return 2
    def pidfd(*args):opened.add(3);log.append('pidfd_open');return 3
    def close(fd):opened.remove(fd);log.append('close_'+str(fd))
    def directory(path):
        fd=4 if 1 in opened else 1;opened.add(fd);return fd
    def identity(fd):
        stamp=deepcopy(arm['directory_identity'] if fd in (1,4) else arm['file_identity'])
        return types.SimpleNamespace(st_size=stamp[5],stamp=stamp)
    def stat_path(*args,**kwargs):return identity(2)
    io=types.SimpleNamespace(_directory=directory,_stamp=lambda value:value.stamp,_owned=lambda value,regular:True,
        _read_exact=lambda fd,size:prefix,_header=retained._header)
    native=types.SimpleNamespace(pidfd_open=pidfd,getpid=lambda:arm['observer']['context']['pid'],
        open=open_fd,close=close,fstat=identity,stat=stat_path,O_RDONLY=0,O_NOFOLLOW=0,O_NONBLOCK=0)
    class Poll:
        def register(self,fd,flags):assert fd==3 and flags==1
        def poll(self,timeout):
            log.append('first_poll' if timeout==0 else 'bounded_poll')
            if timeout==0:return []
            state['watched']=True;return [(3,1)] if events else []
    def emit(value):
        assert opened=={1,2,3} and log[-1]=='first_poll' and not state['watched']
        assert value['first_check_not_exited'] and value['pidfd_generation_bound'];log.append('arm')
        if emit_fails:raise OSError('EXAMPLE-private-emission-failed')
    monkeypatch.setattr(reader,'dependencies',lambda config:(proc,io))
    monkeypatch.setattr(reader,'os',native);monkeypatch.setattr(reader,'select',types.SimpleNamespace(poll=Poll,POLLIN=1))
    monkeypatch.setattr(reader,'time',types.SimpleNamespace(monotonic_ns=tick))
    monkeypatch.setattr(reader,'sys',types.SimpleNamespace(platform='linux',exc_info=sys.exc_info))
    result=reader.observe(config,emit)
    assert not opened and log.index('pidfd_open')<log.index('first_poll')<log.index('arm')
    assert 'inspect_'+str(arm['actor_after_pidfd']['context']['pid']) in log[log.index('pidfd_open')+1:log.index('first_poll')]
    if emit_fails:assert not state['watched'] and result['arm_sha256'] is None and result['gaps']
    else:
        assert log.index('arm')<log.index('bounded_poll') and result['recording_sha256']==sha256_hex(prefix)
        assert bool(result['exit_between_monotonic_ns']) is events
        assert bool('source_actor_exit_unobserved' in result['gaps']) is not events
