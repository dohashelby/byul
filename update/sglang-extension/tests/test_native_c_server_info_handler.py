"""Existing approved metadata path, exact official function-code projection.

No engine SDK or actual worker is imported. Projected globals stay explicitly
unqualified; return/body/exception contents never enter observer records.
"""
from pathlib import Path
import asyncio,json,uuid
import pytest
from guard_sglang.native_c.metadata_handler import prepare_metadata_handler,parse_metadata_handler
from guard_sglang.native_c import metadata_handler_sensor as sensor
from test_native_c_metadata_handler import fixture,invoke,SECRET


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_actual_server_alias_delegate_code_and_registered_route_return_are_observed_without_values(version,tmp_path):
    env,pol,base,observer,witness,http,prepared,module,source=fixture(tmp_path,version,kind='server')
    original=module.get_server_info;delegate=module.server_info
    observer._writer();observer.emit('MODULE',{'module':sensor.MODULE,'verified':False});observer.instrument(module)
    assert module.get_server_info.__wrapped__ is original and module.server_info is delegate
    run,sent=invoke(module,witness,path='/get_server_info');asyncio.run(run())
    assert sent[0]['status']==200 and SECRET.encode() in sent[-1]['body']
    observer._writer().close('SEALED');raw=next(Path(prepared['data_directory']).glob('pid-*.jsonl')).read_bytes()
    result=parse_metadata_handler(raw,prepared,http)
    assert result['bounded_accounting_consistent'] and result['pairs'][0]['point']=='http_server.get_server_info'
    assert result['pairs'][0]['phase']=='RETURN' and not result['pairs'][0]['source_pair_verified']
    assert not result['worker_effect_verified'] and SECRET.encode() not in raw
    # A server point cannot enter the original model-info profile by changing
    # a label; exact selected path/schema/source asset closure remains required.
    prepared['kind']='model'
    with pytest.raises(ValueError):parse_metadata_handler(raw,prepared,http)


def test_server_delegate_exception_is_the_original_object_without_message_recording(tmp_path):
    env,pol,base,observer,witness,http,prepared,module,source=fixture(tmp_path,'0.5.23',kind='server')
    observer._writer();observer.emit('MODULE',{'module':sensor.MODULE,'verified':False});observer.instrument(module)
    class Expected(Exception):pass
    failure=Expected(SECRET)
    async def broken():raise failure
    module._global_state.tokenizer_manager.get_internal_state=broken
    run,sent=invoke(module,witness,path='/get_server_info')
    with pytest.raises(Expected) as caught:asyncio.run(run())
    assert caught.value is failure
    observer._writer().close('SEALED');raw=next(Path(prepared['data_directory']).glob('pid-*.jsonl')).read_bytes()
    result=parse_metadata_handler(raw,prepared,http)
    assert result['pairs'][0]['phase']=='RAISE' and result['bounded_accounting_consistent']
    assert SECRET.encode() not in raw


def test_source_changed_delegate_is_not_wrapped_and_selected_paths_remain_closed(tmp_path):
    env,pol,base,observer,witness,http,prepared,module,source=fixture(tmp_path,'0.5.23',kind='server')
    original=module.get_server_info
    async def changed():return None
    module.server_info=changed
    with pytest.raises(ValueError):observer.instrument(module)
    assert module.get_server_info is original
    with pytest.raises(ValueError):prepare_metadata_handler('0.5.23',uuid.uuid4().hex,http,kind='model')


def test_generated_server_bootstrap_keeps_missing_SDK_unqualified(tmp_path):
    import runpy,sys,time
    env,pol,base,observer,witness,http,prepared,module,source=fixture(tmp_path,'0.5.23',kind='server')
    assets,prepared=prepare_metadata_handler('0.5.23',uuid.uuid4().hex,http,kind='server')
    directory=Path(prepared['data_directory']);directory.mkdir(parents=True,mode=0o700)
    for name,body in assets.items():Path('/guard-lifecycle',name).write_bytes(body)
    namespace=runpy.run_path('/guard-lifecycle/metadata-handler-bootstrap.py');installed=namespace['install'](witness)
    installed.seal('/guard-lifecycle/metadata-handler-settings.json');deadline=time.monotonic()+2
    while not installed._OBSERVER.writer.closed and time.monotonic()<deadline:time.sleep(.01)
    assert installed._OBSERVER.writer.closed
    raw=next(directory.glob('pid-*.jsonl')).read_bytes();result=parse_metadata_handler(raw,prepared,http)
    assert result['recording_closed'] and result['bounded_accounting_consistent']
    assert not result['source_module_verified'] and not result['handler_call_observed']
    sys.meta_path[:]=[f for f in sys.meta_path if not (type(f) is installed.Finder and f.observer is installed._OBSERVER)]
    assert sensor.MODULE not in sys.modules
