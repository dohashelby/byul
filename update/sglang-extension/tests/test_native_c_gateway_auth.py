"""Private Linux Writer -> strict reader; no server, GPU or real actor claim."""
from pathlib import Path
import json,os,sys,time,types,uuid
import pytest
from guard.models import canonical_json
from tests.builders import environment,policy
from guard_sglang.native_c.trial_scope import MODEL_ID,MODEL_REVISION
from guard_sglang.native_c.gateway_auth import prepare_gateway_auth,read_gateway_auth,join_gateway_auth_receipt
from guard_sglang.native_c import gateway_auth_monitor as sensor
from test_native_c_gateway_auth_monitor import setup,post,read,KEY,VIEW


def fixture(tmp_path,version):
    state,old,_,scope=setup(tmp_path,version)
    env=environment(engine={'name':'sglang','version':version},model={'id':MODEL_ID,'revision':MODEL_REVISION},
        runtime={'gpu_count':1,'gpu_model':'L4','tp_size':1,'pp_size':1,'dp_size':1})
    pol=policy(values={'REQ-03':{'general_allowed_kinds':['inference']}})
    # Actual context is read from unchanged private Writer helper on Linux.
    from guard_sglang.native_c.asset_sources import asset_bytes
    base=types.ModuleType('_owned_c_gateway_base');base.__file__=str(tmp_path/'base.py')
    raw=asset_bytes('vllm_lifecycle_sensor.py');Path(base.__file__).write_bytes(raw)
    exec(compile(raw,base.__file__,'exec'),vars(base));context=base._context()
    assets,prepared=prepare_gateway_auth(env=env,policy=pol,session=uuid.uuid4().hex,
        plan_sha256='e'*64,target_sha256='f'*64,attempt_sha256='1'*64,context=context,
        approved_auth_config_sha256=state.sha256,subjects=scope['subjects'],window_ns=scope['window_ns'])
    directory = Path(prepared['data_directory'])
    # mkdir(parents=True) uses the process umask for intermediate directories.
    directory.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    assert not directory.parent.is_symlink() and directory.parent.stat().st_mode & 0o777 == 0o700
    directory.mkdir(mode=0o700)
    for name,body in assets.items():(Path('/guard-lifecycle')/name).write_bytes(body)
    return state,base,env,pol,prepared


def record(tmp_path,version,mode='normal'):
    state,base,env,pol,prepared=fixture(tmp_path,version)
    # Exercise real generated bootstrap and hash-pinned private modules.
    import runpy
    namespace=runpy.run_path('/guard-lifecycle/gateway-auth-bootstrap.py')
    monitor,writer=namespace['monitor'],namespace['writer']
    try:
        assert post(state,KEY,'2'*32)[0] is not None
        if mode=='duplicate':assert post(state,KEY,'2'*32)[0] is not None
        assert post(state,VIEW,'3'*32)[2]==[403]
        assert read(state,VIEW,'4'*32)==[200]
        if mode=='lost':monitor.counts['metadata_failures']+=1
    finally:writer.close('SEALED')
    raw=next(Path(prepared['data_directory']).glob('pid-*.jsonl')).read_bytes()
    return env,pol,raw,prepared


def receipt(nonce='2'*32,status=200):
    return canonical_json({'gateway_request_ids':[nonce],'observed_at':'2026-12-05T00:00:00+09:00',
        'response_body_bytes':0,'response_body_sha256':'a'*64,'status':status})


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_real_private_Writer_bootstrap_reader_and_later_receipt_are_bound(version,tmp_path):
    env,pol,raw,prepared=record(tmp_path,version)
    result=read_gateway_auth(raw,prepared,env=env,policy=pol)
    assert result['bounded_accounting_consistent'] and len(result['decisions'])==3
    joined=join_gateway_auth_receipt(raw,prepared,receipt(),env=env,policy=pol)
    assert joined['single_source_decision_correlated'] and joined['approved_testbed_subject_and_config_observed']
    assert not joined['actual_socket_connection_observed'] and not joined['whole_check_verified']
    denied=join_gateway_auth_receipt(raw,prepared,receipt('3'*32,403),env=env,policy=pol)
    assert denied['denial_status_matches']
    assert not denied['independent_clock_verified']
    assert KEY.encode() not in raw and VIEW.encode() not in raw and b'token_sha256' not in raw
    assert os.stat(next(Path(prepared['data_directory']).glob('pid-*.jsonl'))).st_mode & 0o777==0o600


def rewrite(raw,mutate):
    from guard.models import sha256_hex
    from guard_sglang.native_c.sglang_response_recording import canonical
    rows=[json.loads(line) for line in raw.splitlines()];mutate(rows);previous='0'*64;out=b''
    for n,row in enumerate(rows):
        row['seq']=n;row['previous_sha256']=previous;line=canonical(row);previous=sha256_hex(line);out+=line
    return out


def test_scope_flags_extra_fields_and_secret_payload_fail_even_with_rehashed_chain(tmp_path):
    env,pol,raw,prepared=record(tmp_path,'0.5.23')
    for mutate in [lambda rows:rows[0]['payload'].__setitem__('scope_sha256','9'*64),
        lambda rows:rows[2]['payload'].__setitem__('producer_authenticated',True),
        lambda rows:rows[2]['payload'].__setitem__('credential','not-permitted'),
        lambda rows:rows[2]['payload'].__setitem__('approved_subject','admin')]:
        with pytest.raises(ValueError):read_gateway_auth(rewrite(raw,mutate),prepared,env=env,policy=pol)
    prepared['scope']['attempt_sha256']='8'*64
    with pytest.raises(ValueError,match='PREPARATION_CHANGED'):read_gateway_auth(raw,prepared,env=env,policy=pol)


@pytest.mark.parametrize('mode',['duplicate','lost'])
def test_ambiguous_request_or_observer_loss_cannot_become_same_event_proof(mode,tmp_path):
    env,pol,raw,prepared=record(tmp_path,'0.5.23',mode)
    result=join_gateway_auth_receipt(raw,prepared,receipt(),env=env,policy=pol)
    assert not result['single_source_decision_correlated']


def test_reserved_tool_and_missing_return_are_not_negative_authentication_evidence(tmp_path):
    state,base,env,pol,prepared=fixture(tmp_path,'0.5.23')
    sys.monitoring.use_tool_id(4,'EXAMPLE-other-owner')
    try:
        monitor,writer=sensor.open_recording(base,prepared['scope'],'/guard-lifecycle/gateway-auth-settings.json')
        assert writer.closed
    finally:sys.monitoring.free_tool_id(4)
    raw=next(Path(prepared['data_directory']).glob('pid-*.jsonl')).read_bytes()
    result=read_gateway_auth(raw,prepared,env=env,policy=pol)
    assert result['unavailable'] and not result['bounded_accounting_consistent'] and result['decisions']==[]


def test_missing_return_or_source_change_remains_incomplete_and_sealed_session_is_not_reused(tmp_path):
    env,pol,raw,prepared=record(tmp_path,'0.5.23')
    def remove_return(rows):
        del rows[3]
        rows[-2]['payload']['returns']-=1;rows[-2]['payload']['open_calls']+=1
    result=read_gateway_auth(rewrite(raw,remove_return),prepared,env=env,policy=pol)
    assert not result['bounded_accounting_consistent']
    result=read_gateway_auth(rewrite(raw,lambda rows:rows[-2]['payload'].__setitem__('source_code_unchanged',False)),prepared,env=env,policy=pol)
    assert not result['bounded_accounting_consistent']
    Path(prepared['data_directory'],'SEALED').touch()
    from guard_sglang.native_c.asset_sources import asset_bytes
    base=types.ModuleType('_own_sealed');base.__file__=str(tmp_path/'another-base.py')
    b=asset_bytes('vllm_lifecycle_sensor.py');Path(base.__file__).write_bytes(b);exec(compile(b,base.__file__,'exec'),vars(base))
    with pytest.raises(ValueError,match='ALREADY_SEALED'):
        sensor.open_recording(base,prepared['scope'],'/guard-lifecycle/gateway-auth-settings.json')
