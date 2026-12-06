"""Selected Linux-only direct invocation; never selected by Windows runner.

Real protected file reads and private publication; engine globals remain the
explicit EXAMPLE fixture. No engine/network, fake Linux result or new skip.
"""
import json,os,stat,sys
from pathlib import Path
import pytest
from guard.models import sha256_hex
from guard_sglang.native_c.response_native import publish_native_response
from guard_sglang.native_c.response_native_review import review_native_response_recording
from test_native_c_response_native import prepared,fixture,dispatch,wire
from test_native_c_response_execution import example
from guard_sglang.native_c import response_native as native,response_native_mailbox as mailbox
from guard.adapters import vllm_lifecycle_sensor as base
from guard.runtime import bounded


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_actual_POSIX_source_reader_and_private_native_original_publication(version,tmp_path):
    assert sys.platform=='linux' and sys.version_info[:3]==(3,12,3)
    p=prepared(tmp_path,version);m,app,_=fixture(tmp_path,version,p,real_reader=True);m.start()
    directory=tmp_path/'private';directory.mkdir(mode=0o700)
    try:
        dispatch(app,p['endpoint'],{'model':'EXAMPLE','prompt':'EXAMPLE-private-POSIX','max_tokens':1,'return_token_ids':True})
        receipt=publish_native_response(m,directory)
    finally:m.abort()
    path=directory/receipt['name'];raw=path.read_bytes();packet=json.loads(raw)
    assert stat.S_IMODE(path.stat().st_mode)==0o600 and stat.S_IMODE(directory.stat().st_mode)==0o700
    assert receipt['sha256']==sha256_hex(raw) and receipt['bytes']==len(raw) and path.stat().st_uid==os.geteuid()
    review=review_native_response_recording(raw,prepared=p,wire_packet=wire(p,packet))
    assert review['cases'][0]['native_handler_conversion_builder_complete'] and review['input_kind']=='EXAMPLE'
    assert not review['producer_authenticated'] and not review['whole_check_verified']
    before=raw
    with pytest.raises(ValueError):publish_native_response(m,directory)
    assert path.read_bytes()==before and b'EXAMPLE-private-POSIX' not in raw


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_POSIX_private_arm_seal_and_current_process_original_use_real_file_permissions(version,tmp_path):
    assert sys.platform=='linux' and sys.version_info[:3]==(3,12,3)
    env,*_=example(tmp_path,version);p=prepared(tmp_path,version);old,app,table=fixture(tmp_path,version,p,real_reader=True)
    _,boot=native.prepare_native_response_bootstrap(env,endpoint=p['endpoint'],output_directory='/guard-lifecycle/data/'+'d'*32)
    directory=tmp_path/'control';directory.mkdir(mode=0o700)
    boot.update(input_kind='EXAMPLE',output_directory=str(directory))  # explicit local calibration, not field bootstrap
    def make(scope):return native.ResponseNativeMonitor(scope,module_table=table,context_reader=base._context,file_reader=old.reader)
    c=mailbox.DeferredController(boot,api=native._API,base=base,bounded=bounded,make_monitor=make)
    actual=mailbox.DeferredMiddleware(app.app,controller=c)
    def read(name,limit,*,timeout):
        c.poll_once();raw=mailbox.read_metadata(base,str(directory),name,limit=limit)
        assert raw is None or len(raw)<=limit
        return raw
    def write(name,raw,*,timeout):mailbox.write_metadata(base,str(directory),name,raw);c.poll_once()
    try:
        with native.open_native_session(p,bootstrap=boot,read=read,write=write) as collect:
            dispatch(actual,p['endpoint'],{'model':'EXAMPLE','prompt':'EXAMPLE-private-POSIX-control','max_tokens':1,'return_token_ids':True})
            raw=collect(p)
    finally:
        if c.monitor and not c.monitor.closed:c.monitor.abort()
    assert c.state=='DONE' and all(stat.S_IMODE(f.stat().st_mode)==0o600 for f in directory.iterdir())
    packet=json.loads(raw);assert review_native_response_recording(raw,prepared=p,wire_packet=wire(p,packet))['cases'][0]['native_handler_conversion_builder_complete']
    assert b'EXAMPLE-private-POSIX-control' not in b''.join(f.read_bytes() for f in directory.iterdir())


def test_POSIX_control_atomic_commit_is_pending_until_staging_link_removed_and_never_replaces_original(tmp_path,monkeypatch):
    import threading,types
    assert sys.platform=='linux' and sys.version_info[:3]==(3,12,3)
    directory=tmp_path/'publication';directory.mkdir(mode=0o700);linked=threading.Event();release=threading.Event();errors=[]
    real_os=mailbox.os
    def paused_link(*args,**kwargs):
        real_os.link(*args,**kwargs);linked.set()
        if not release.wait(10):raise RuntimeError('EXAMPLE-local-test-release-timeout')
    proxy=types.SimpleNamespace(**vars(real_os));proxy.link=paused_link
    monkeypatch.setattr(mailbox,'os',proxy)  # Only this module; real filesystem calls, not global os patch.
    raw=b'{"schema":"EXAMPLE-private-publication"}'
    def publish():
        try:mailbox.write_metadata(base,str(directory),mailbox.READY,raw)
        except Exception as error:errors.append(type(error).__name__)
    thread=threading.Thread(target=publish);thread.start()
    try:
        assert linked.wait(10)
        assert mailbox.read_metadata(base,str(directory),mailbox.READY) is None
    finally:release.set();thread.join(10)
    assert not thread.is_alive() and not errors
    assert mailbox.read_metadata(base,str(directory),mailbox.READY)==raw
    assert (directory/mailbox.READY).stat().st_nlink==1
    assert not (directory/('.'+mailbox.READY+'.pending')).exists()
    with pytest.raises(FileExistsError):mailbox.write_metadata(base,str(directory),mailbox.READY,b'{}')
    assert mailbox.read_metadata(base,str(directory),mailbox.READY)==raw
