"""Private real local monitoring + owned sink lifecycle only, not engine proof."""
import contextvars,os,sys
import pytest
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_a import sglang_reuse_a_input_path_sensor as sensor
from guard_sglang.native_a import sglang_reuse_a_code_feature as feature
from test_native_a_code_feature import unit,selected_bundle,POINT
from test_native_a_input_path import fixture


def setup(tmp_path,monkeypatch,version):
    physical=dict(pid=os.getpid(),start_ticks=3,uid=1000,boot_sha256='e'*64,
        pid_namespace=4,time_namespace=5,time_offsets_sha256='f'*64)
    assets,private,prepared,scope=selected_bundle(version,'sup08',physical)
    member=sensor.SglangReuseANativeMembershipCohort(str(tmp_path/'membership'),{'0-before':scope},prepared['session'])
    request=contextvars.ContextVar('OWNED-A83-request',default=None)
    _,_,_,base,_,observer,writer,_=fixture(tmp_path,monkeypatch,version,'sup08',bundle=(assets,private,prepared),
        configure_kwargs=dict(request_context=request,asgi_middleware=lambda app:app,native_membership=member))
    site,_,_,root,_,ns,owner=unit(tmp_path,version)
    monkeypatch.setattr(feature,'prepare_code_feature_site',lambda *a,**k:site)
    wrapped=observer.wrap(sensor.TOKENIZER,POINT,ns['TokenizerManager']._validate_one_request)
    ctx=dict(pid=os.getpid(),closed=False,scope_id=1,request='1'*64,invocation='2'*64,
        selection_scope_sha256=sha256_hex(canonical_json(scope)))
    return base,observer,writer,request,ctx,wrapped,owner,root,site


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('state',['closed','disabled','sealed'])
def test_closed_disabled_or_sealed_sink_never_reads_config_and_cannot_rearm(version,state,tmp_path,monkeypatch):
    base,observer,writer,request,ctx,wrapped,owner,root,site=setup(tmp_path,monkeypatch,version)
    token=request.set(ctx)
    try:
        assert wrapped(owner) is root
        monitor=observer.code_feature_monitor
        assert monitor is not None and len([1 for e,p in writer.events if e=='SG_CODE_FEATURE_SNAPSHOT'])==1
        if state=='closed':writer.closed=True
        elif state=='disabled':observer.disabled_pid=os.getpid()
        else:base.SESSION_SEALED=True
        reads=[]
        def forbidden(*args):reads.append('unexpected');return False
        monkeypatch.setattr(feature,'snapshot_effective_code_feature',forbidden)
        assert wrapped(owner) is root
        monitor.close()
        assert wrapped(owner) is root and observer.code_feature_monitor is monitor and monitor.closed
        assert reads==[]
        assert sys.monitoring.get_tool(monitor.tool_id) is None
    finally:
        request.reset(token)
        if observer.code_feature_monitor is not None:observer.code_feature_monitor.close()


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('reason',['SEALED','BOUND_REACHED','PROCESS_EXIT'])
@pytest.mark.parametrize('failure',[False,True])
def test_actual_writer_close_frees_only_owner_tool_and_preserves_parent_return_or_error(version,reason,failure,tmp_path,monkeypatch):
    base,observer,writer,request,ctx,wrapped,owner,root,site=setup(tmp_path,monkeypatch,version)
    token=request.set(ctx)
    try:assert wrapped(owner) is root
    finally:request.reset(token)
    monitor=observer.code_feature_monitor;foreign=4 if monitor.tool_id==3 else 3
    sys.monitoring.use_tool_id(foreign,'OWNED-foreign-A83')
    marker=RuntimeError('OWNED original sink failure');sentinel=object();calls=[]
    def original(self,why):
        calls.append(why)
        if failure:raise marker
        return sentinel
    monkeypatch.setattr(base.Writer.__mro__[1],'close',original)
    actual=object.__new__(base.Writer);observer.writer=actual
    try:
        if failure:
            with pytest.raises(RuntimeError) as caught:actual.close(reason)
            assert caught.value is marker
        else:assert actual.close(reason) is sentinel
        assert monitor.closed and sys.monitoring.get_tool(monitor.tool_id) is None
        assert sys.monitoring.get_tool(foreign)=='OWNED-foreign-A83' and calls==[reason]
    finally:
        monitor.close();sys.monitoring.free_tool_id(foreign)


def test_monitor_cleanup_error_cannot_skip_original_observer_or_writer_close(tmp_path,monkeypatch):
    from types import SimpleNamespace
    base,observer,writer,*_=setup(tmp_path,monkeypatch,'0.5.23')
    def broken():raise RuntimeError('OWNED observer cleanup error')
    observer.code_feature_monitor=SimpleNamespace(close=broken)
    closed=[];sentinel=object()
    monkeypatch.setattr(base.Observer.__mro__[1],'close',lambda self:(closed.append('observer'),sentinel)[1])
    assert observer.close() is sentinel
    actual=object.__new__(base.Writer);observer.writer=actual
    monkeypatch.setattr(base.Writer.__mro__[1],'close',lambda self,reason:(closed.append(reason),sentinel)[1])
    assert actual.close('SEALED') is sentinel and closed==['observer','SEALED']
