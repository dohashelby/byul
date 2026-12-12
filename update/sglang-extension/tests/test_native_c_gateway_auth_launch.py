"""Private process startup contract; never starts a Gateway or sends a request."""
from pathlib import Path
from copy import deepcopy
import json,os,sys,uuid
import pytest
from guard.models import canonical_json,sha256_hex
from guard.core.select import select
from guard_sglang.native_c.gateway_auth_launch import prepare_launch,begin_launch,REQUEST,PREPARED,recipe_files
from guard_sglang.native_c.gateway_auth import read_gateway_auth
from test_native_c_role_execution import example
from test_native_c_role_authorization import private_pack
from test_native_c_gateway_auth_monitor import setup,post,KEY
from tests.builders import policy


def inputs(tmp_path,version):
    root=tmp_path/'selected';root.mkdir()
    env,old,pack,world,keys,cfg=example(root,version)
    pack=private_pack(pack,env);pol=policy(pack.ref(),scope={'include':['REQ-03']},values={'REQ-03':old.values['REQ-03']})
    plan=select(pack,[env],pol);state,_,_,scope=setup(tmp_path,version)
    kw={'env':env,'policy':pol,'plan':plan,'check':pack.checks['REQ-03'],
        'target':json.loads(Path(cfg['upstream']['target']).read_bytes()),'session':uuid.uuid4().hex,
        'attempt_id':'EXAMPLE-no-network-launch','approved_auth_config_sha256':state.sha256,
        'subjects':scope['subjects'],'window_duration_ns':30*10**9,'max_calls':16}
    return kw,state,world,keys


@pytest.fixture
def owned_launch_files():
    root=Path('/guard-lifecycle')
    names=['gateway-auth-base.py','gateway-auth-monitor.py','gateway-auth-scope.json','gateway-auth-settings.json',
        'gateway-auth-bootstrap.py',PREPARED,REQUEST,'gateway-auth-launch-base.py','gateway-auth-launch-monitor.py',
        'gateway-auth-launch-agent.py','gateway-auth-launch-wire.py','gateway-auth-launch-bootstrap.py']
    assert all(not (root/name).exists() for name in names)
    yield root
    # Only this fixture's fixed known files; private namespace and journals are
    # retained until the enclosing unprivileged mount namespace exits.
    for name in names:
        path=root/name
        if path.exists():path.unlink()


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_prepared_request_binds_actual_process_and_source_before_existing_entrypoint(version,tmp_path,owned_launch_files):
    kw,state,world,keys=inputs(tmp_path,version);assets,prep=prepare_launch(**kw);raw=assets[REQUEST]
    assert not world.calls and not prep['entrypoint_dispatched'] and not prep['target_generation_verified']
    assert 'context' not in json.loads(raw) and all(v.encode() not in raw for v in keys.values())
    with begin_launch(raw,expected_sha256=prep['request_sha256']) as session:
        original=session.prepared
        assert original['scope']['context']['pid']==os.getpid()
        assert original['scope']['plan_sha256']==kw['plan'].content_sha256
        assert original['scope']['attempt_sha256']==sha256_hex(kw['attempt_id'].encode())
        assert original['scope']['window_ns']['end_ns']-original['scope']['window_ns']['start_ns']==kw['window_duration_ns']
        assert (owned_launch_files/PREPARED).read_bytes()==session.prepared_raw==canonical_json(original)
        assert post(state,KEY,'2'*32)[0] is not None # unchanged library facade; no actual socket/HTTP
        with pytest.raises(FileExistsError):begin_launch(raw,expected_sha256=prep['request_sha256'])
    body=next(Path(original['data_directory']).glob('pid-*.jsonl')).read_bytes()
    parsed=read_gateway_auth(body,original,env=kw['env'],policy=kw['policy'])
    assert parsed['bounded_accounting_consistent'] and len(parsed['decisions'])==1
    assert not parsed['decisions'][0]['request_connection_observed']
    assert not parsed['whole_check_verified'] and not original['producer_authenticated']
    assert all(v.encode() not in body for v in keys.values()) and KEY.encode() not in body
    assert all(Path('/guard-lifecycle',n).stat().st_mode&0o777==0o600 for n in original['assets'])
    assert not world.calls and all(p.is_file() for p in recipe_files())


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_changed_or_partial_scope_is_rejected_before_source_or_filesystem_dispatch(version,tmp_path):
    kw,_,world,_=inputs(tmp_path,version);assets,prepared=prepare_launch(**kw);raw=assets[REQUEST]
    with pytest.raises(ValueError,match='REQUEST_CHANGED'):begin_launch(raw,expected_sha256='0'*64)
    changed=json.loads(raw);changed['context']={'pid':os.getpid()}
    bad=canonical_json(changed)
    with pytest.raises(ValueError,match='REQUEST_REQUIRED'):begin_launch(bad,expected_sha256=sha256_hex(bad))
    changed=deepcopy(kw);changed['target']['environment_ref']['sha256']='0'*64
    with pytest.raises(ValueError,match='APPROVED_INPUT'):prepare_launch(**changed)
    changed=deepcopy(kw);changed['check'].challenge_steps=[]
    with pytest.raises(ValueError,match='ORIGINAL_DEFINITION_CHANGED'):prepare_launch(**changed)
    changed=deepcopy(kw);changed['subjects']['general']['roles']=[{}]
    with pytest.raises(ValueError,match='APPROVED_SUBJECTS'):prepare_launch(**changed)
    assert not world.calls


def test_monitor_unavailable_keeps_failed_ledger_and_never_dispatches_original_entrypoint(tmp_path,owned_launch_files):
    kw,_,world,_=inputs(tmp_path,'0.5.23');assets,prepared=prepare_launch(**kw);raw=assets[REQUEST]
    sys.monitoring.use_tool_id(4,'EXAMPLE-other-owner')
    try:
        with pytest.raises(ValueError,match='MONITOR_UNAVAILABLE'):begin_launch(raw,expected_sha256=prepared['request_sha256'])
        assert sys.monitoring.get_tool(4)=='EXAMPLE-other-owner'
        with pytest.raises(FileExistsError):begin_launch(raw,expected_sha256=prepared['request_sha256'])
    finally:sys.monitoring.free_tool_id(4)
    assert (owned_launch_files/('gateway-auth-launch-'+kw['session']+'.json')).read_bytes()==raw
    assert not (owned_launch_files/PREPARED).exists() and not world.calls


def test_collection_cleanup_failure_does_not_replace_original_entrypoint_exception():
    from guard_sglang.native_c.gateway_auth_launch import GatewayLaunch
    class BrokenWriter:
        def close(self,reason):raise OSError('EXAMPLE-private-cleanup-detail')
    original=RuntimeError('EXAMPLE-private-entrypoint-detail')
    session=GatewayLaunch(None,BrokenWriter(),{},b'')
    with pytest.raises(RuntimeError) as caught:
        with session:raise original
    assert caught.value is original and session.cleanup_failed


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_stdlib_only_runtime_bootstrap_needs_no_guard_or_pydantic(version,tmp_path,owned_launch_files):
    import subprocess
    kw,_,world,_=inputs(tmp_path,version);assets,launch=prepare_launch(**kw)
    for name,body in assets.items():
        fd=os.open(owned_launch_files/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        with os.fdopen(fd,'wb') as stream:stream.write(body)
    source="""import sys,runpy,json,os
assert 'guard' not in sys.modules and 'pydantic' not in sys.modules
ns=runpy.run_path('/guard-lifecycle/gateway-auth-launch-bootstrap.py')
session=ns['session']
assert session.prepared['scope']['context']['pid']==os.getpid()
session.close()
assert not any(n=='guard' or n.startswith('guard.') or n=='pydantic' or n.startswith('guard_sglang') or n=='sglang' or n.startswith('sglang.') for n in sys.modules)
print(json.dumps({'stdlib_bootstrap':True,'pid':os.getpid()}))
"""
    completed=subprocess.run([sys.executable,'-S','-c',source],env={**os.environ,'PYTHONPATH':'/runtime/src'},capture_output=True,timeout=15)
    assert completed.returncode==0,completed.stderr.decode()
    result=json.loads(completed.stdout);assert result['stdlib_bootstrap'] and result['pid']!=os.getpid()
    prepared=json.loads((owned_launch_files/PREPARED).read_bytes())
    assert prepared['scope']['context']['pid']==result['pid']
    raw=next(Path(prepared['data_directory']).glob('pid-*.jsonl')).read_bytes()
    parsed=read_gateway_auth(raw,prepared,env=kw['env'],policy=kw['policy'])
    assert parsed['decisions']==[] and not parsed['whole_check_verified'] and not world.calls


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_factored_wire_is_byte_identical_to_previous_published_preparation(version):
    from guard_sglang.native_c.gateway_auth_wire import materialize
    from guard_sglang.native_c.asset_sources import asset_bytes
    from guard_sglang.native_c import gateway_auth_monitor as monitor
    golden=json.loads(Path(__file__).with_name('fixtures').joinpath('native_c_gateway_wire_golden.json').read_bytes())
    row,=[r for r in golden['rows'] if r['version']==version]
    prepared=row['prepared']
    assets,new=materialize(prepared['scope'],prepared['session'],asset_bytes('vllm_lifecycle_sensor.py'),Path(monitor.__file__).read_bytes(),monitor.RUNTIME_SOURCE)
    assert new==prepared and {name:sha256_hex(body) for name,body in assets.items()}==row['asset_hashes']


def test_standalone_agent_rejects_partial_request_before_local_install(tmp_path):
    from guard_sglang.native_c.gateway_auth_launch_agent import begin
    kw,_,world,_=inputs(tmp_path,'0.5.23');assets,_=prepare_launch(**kw)
    for key in ('session','max_calls'):
        value=json.loads(assets[REQUEST]);value.pop(key);raw=canonical_json(value)
        with pytest.raises(ValueError,match='REQUEST_REQUIRED'):
            begin(raw,expected_sha256=sha256_hex(raw),base_raw=b'',monitor_raw=b'',wire_raw=b'',runtime_source={})
    assert not world.calls
