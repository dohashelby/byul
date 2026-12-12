"""Private bootstrap/Writer/reader, unchanged library methods, no HTTP server."""
import json,os,runpy,subprocess,sys,uuid
from pathlib import Path
from copy import deepcopy
import pytest
from serving_runtime.gateway.app import GatewayApp
from serving_runtime.gateway.http_handler import Handler
from types import SimpleNamespace
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_c.gateway_auth_launch import prepare_launch,begin_launch,REQUEST
from guard_sglang.native_c.gateway_read_effects import prepare_read_effects,parse_read_effects,read_effect_reader,project_read_effect_packet
from test_native_c_gateway_auth_launch import inputs,owned_launch_files
from test_native_c_gateway_read_effects import handler
from test_native_c_gateway_auth_monitor import KEY,VIEW
from test_native_c_gateway_auth import rewrite


@pytest.fixture
def installed(tmp_path,owned_launch_files):
    extra=[]
    def prepare(version):
        kw,state,world,keys=inputs(tmp_path,version);pa,pp=prepare_launch(**kw)
        assets,config=prepare_read_effects(parent_request_sha256=pp['request_sha256'],session=uuid.uuid4().hex,paths=['/api/collectors'])
        for name,raw in assets.items():
            path=owned_launch_files/name;fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
            with os.fdopen(fd,'wb') as stream:stream.write(raw)
            extra.append(path)
        return kw,state,world,keys,pa,pp,assets,config
    yield prepare
    for p in extra+[owned_launch_files/'gateway-read-effects-live-preparation.json']:
        if p.exists():p.unlink()


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_generated_producer_existing_native_callbacks_strict_reader_and_actual_independent_file_capture(version,tmp_path,installed):
    kw,state,world,keys,pa,pp,assets,cfg=installed(version)
    parent=begin_launch(pa[REQUEST],expected_sha256=pp['request_sha256'])
    namespace=runpy.run_path('/guard-lifecycle/gateway-read-effects-bootstrap.py')
    effect=namespace['install'](parent)
    app=GatewayApp.__new__(GatewayApp);app._collectors=SimpleNamespace(snapshots=lambda:[{'EXAMPLE-private-state':True}])
    try:
        Handler.do_GET(handler(state,VIEW,'1'*32,app));Handler.do_GET(handler(state,KEY,'2'*32,app))
    finally:effect.close();parent.close()
    assert Path('/guard-lifecycle/gateway-read-effects-live-preparation.json').read_bytes()==canonical_json(effect.prepared)
    raw=next(Path(effect.prepared['data_directory']).glob('pid-*.jsonl')).read_bytes()
    report=parse_read_effects(raw,effect.prepared,parent.prepared,env=kw['env'],policy=kw['policy'])
    assert report['source_and_accounting_complete'] and len(report['invocations'])==2
    assert report['invocations'][0]['callback_returns']==1 and report['invocations'][1]['callback_calls']==0
    assert all(not r['actual_transport'] for r in report['invocations']) and not report['whole_check_verified']
    assert all(v.encode() not in raw for v in (*keys.values(),KEY,VIEW,'EXAMPLE-private-state'))
    reader=read_effect_reader(effect.prepared,parent.prepared,env=kw['env'],policy=kw['policy'])
    child=subprocess.run([sys.executable,'-c',reader],capture_output=True,timeout=10)
    assert child.returncode==0,child.stderr.decode();packet=json.loads(child.stdout)
    captured,originals=project_read_effect_packet(packet,effect.prepared,parent.prepared,env=kw['env'],policy=kw['policy'])
    assert captured['all_current_process_contexts_verified'] and captured['all_source_recordings_complete']
    assert next(iter(originals.values()))==raw and not world.calls
    bad=rewrite(raw,lambda rows:rows[2]['payload'].update(extra_credential='EXAMPLE-not-allowed'))
    with pytest.raises(ValueError,match='INVOCATION_INVALID'):parse_read_effects(bad,effect.prepared,parent.prepared,env=kw['env'],policy=kw['policy'])
    changed=deepcopy(effect.prepared);changed['scope']['parent_scope_sha256']='0'*64
    with pytest.raises(ValueError,match='PREPARATION_CHANGED'):parse_read_effects(raw,changed,parent.prepared,env=kw['env'],policy=kw['policy'])


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_stdlib_only_auxiliary_bootstrap_never_loads_guard_or_engine_packages(version,tmp_path,installed):
    kw,_,world,_,pa,pp,assets,cfg=installed(version)
    # The private parent target assets are installed exactly as in C113.
    for name,raw in pa.items():
        fd=os.open('/guard-lifecycle/'+name,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        with os.fdopen(fd,'wb') as stream:stream.write(raw)
    source="""import runpy,sys,json
p=runpy.run_path('/guard-lifecycle/gateway-auth-launch-bootstrap.py')['session']
e=runpy.run_path('/guard-lifecycle/gateway-read-effects-bootstrap.py')['install'](p)
e.close();p.close()
assert not any(n=='guard' or n.startswith('guard.') or n=='guard_sglang' or n.startswith('guard_sglang.') or n=='pydantic' or n=='sglang' or n.startswith('sglang.') for n in sys.modules)
print(json.dumps({'stdlib_only':True}))
"""
    result=subprocess.run([sys.executable,'-S','-c',source],env={**os.environ,'PYTHONPATH':'/runtime/src'},capture_output=True,timeout=15)
    assert result.returncode==0,result.stderr.decode();assert json.loads(result.stdout)['stdlib_only']
    assert not world.calls


def test_explicit_existing_paths_parent_identity_and_tool_ownership_are_required(tmp_path,installed):
    kw,state,world,_,pa,pp,assets,cfg=installed('0.5.23')
    with pytest.raises(ValueError,match='EXPLICIT_SCOPE'):
        prepare_read_effects(parent_request_sha256=pp['request_sha256'],session=uuid.uuid4().hex,paths=['/EXAMPLE-not-selected'])
    parent=begin_launch(pa[REQUEST],expected_sha256=pp['request_sha256'])
    ns=runpy.run_path('/guard-lifecycle/gateway-read-effects-bootstrap.py')
    wrong=parent.launch_request_sha256;parent.launch_request_sha256='0'*64
    try:
        with pytest.raises(ValueError,match='PARENT_LAUNCH_CHANGED'):ns['install'](parent)
    finally:parent.launch_request_sha256=wrong
    sys.monitoring.use_tool_id(5,'EXAMPLE-owned-other-tool')
    try:
        with pytest.raises(ValueError,match='MONITOR_UNAVAILABLE'):ns['install'](parent)
        assert sys.monitoring.get_tool(5)=='EXAMPLE-owned-other-tool'
    finally:sys.monitoring.free_tool_id(5);parent.close()
    assert not world.calls
