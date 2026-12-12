"""OWN CPU initialization only; original Runtime, no server/engine/network."""
import json,subprocess,sys,shutil
from pathlib import Path
import pytest
from guard.adapters.vllm_file_read_sensor import dependency
from guard_sglang.native_a.sglang_reuse_a_gateway_image_sources import IMAGE_REFERENCE,gateway_flow_source_sha256,gateway_image_source_bundle
from guard_sglang.native_a.sglang_reuse_a_gateway_case_binding import SglangOwnedGatewayCaseBinding,FLOW_SHA256
from test_native_a_exact_asgi import fixture


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_constructor_selects_exact_catalog_flow_pin_for_matching_scope_only(version):
    scope=fixture(version)[0].scope
    binder=SglangOwnedGatewayCaseBinding({'0-before':scope},key=b'a'*32,gateway_image=IMAGE_REFERENCE,version=version)
    assert binder.gateway_image==IMAGE_REFERENCE and binder.version==version
    assert gateway_flow_source_sha256(gateway_image=IMAGE_REFERENCE,version=version,read=dependency)=='2a708a5e88e9a6f61966694336fb4bb81c80c6aa82a52599348b9cb1cbe6a0d0'
    assert gateway_flow_source_sha256()==FLOW_SHA256


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('damage',['scope-version','unknown-image','missing-version'])
def test_constructor_cannot_fall_back_for_missing_or_other_image_context(version,damage):
    selected=version;image=IMAGE_REFERENCE
    if damage=='scope-version':selected='0.5.22' if version=='0.5.23' else '0.5.23'
    elif damage=='unknown-image':image=image+':other'
    else:selected=None
    with pytest.raises(ValueError):
        SglangOwnedGatewayCaseBinding({'0-before':fixture(version)[0].scope},key=b'a'*32,gateway_image=image,version=selected)


def target_assets(root):
    from guard_sglang.native_a.sglang_reuse_a_source_bundle import identity_source_bundle
    from guard_sglang.native_a import sglang_reuse_a_gateway_permits as permits
    assets=dict(identity_source_bundle(include_sealed=False)['assets']);native=Path(permits.__file__).parent
    for name in ('sglang_reuse_a_gateway_case_binding.py','sglang_reuse_a_gateway_permits.py','sglang_reuse_a_live_target.py'):
        assets['owned_a/'+name]=(native/name).read_bytes()
    for name,raw in assets.items():
        p=root/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(raw)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('damage',['none','changed-flow','LF-flow','loaded-method'])
def test_Guard_free_actual_GatewayApp_creation_and_init_keep_publisher_and_original_flow_checks(version,damage,tmp_path):
    import serving_runtime
    target_assets(tmp_path)
    for name,raw in gateway_image_source_bundle()['assets'].items():
        p=tmp_path/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(raw)
    shutil.copytree(Path(serving_runtime.__file__).parent,tmp_path/'serving_runtime',ignore=shutil.ignore_patterns('__pycache__'))
    flow=tmp_path/'serving_runtime/gateway/request_flow.py'
    if damage=='changed-flow':flow.write_bytes(flow.read_bytes()+b'\n')
    elif damage=='LF-flow':
        import os
        flow.write_bytes((Path(os.environ['BYUL_A_GATEWAY_LF_ROOT'])/'serving_runtime/gateway/request_flow.py').read_bytes())
    (tmp_path/'scope.json').write_text(json.dumps(fixture(version)[0].scope),encoding='utf-8')
    script='''import sys,json,pathlib,importlib.util
from dataclasses import replace
sys.path.insert(0,sys.argv[1])
assert importlib.util.find_spec('guard') is None
from serving_runtime.config.config import MVPConfig
from serving_runtime.gateway.app import GatewayApp
from serving_runtime.gateway.backend import BackendConfig
from serving_runtime.policy.policy import load_policy
from serving_runtime.gateway.request_flow import RequestFlow
from owned_a.sglang_reuse_a_gateway_case_binding import SglangOwnedGatewayCaseBinding
from owned_a.sglang_reuse_a_gateway_permits import make_gateway_app_class,SglangOwnedPermitRecords
from owned_a.sglang_reuse_a_gateway_image_sources import IMAGE_REFERENCE
root=pathlib.Path(sys.argv[1]);version=sys.argv[2];damage=sys.argv[3]
scope=json.loads((root/'scope.json').read_bytes());scopes={'0-before':scope};key=b'a'*32
binding=SglangOwnedGatewayCaseBinding(scopes,key=key,gateway_image=IMAGE_REFERENCE,version=version)
opened=[]
expected=dict(environment='OWNED-EXAMPLE',run_id='OWNED-EXAMPLE',target_id='OWNED-EXAMPLE',target_sha256='a'*64,
 runtime_policy_sha256='b'*64,principal_sha256='c'*64,model_alias='OWNED-MODEL')
def wrap_records(original):
 opened.append('publisher installed before flow')
 return SglangOwnedPermitRecords(original,scopes=scopes,key=key,
  expected={**expected,'observation_session_id':original._observation_session_id},publish=lambda *a:None,
  source_receipt_sha256='d'*64,case_binding=binding)
def audit(event,args):
 if event in {'socket.bind','socket.connect','subprocess.Popen'}:raise AssertionError('network/process operation attempted')
sys.addaudithook(audit)
selected=make_gateway_app_class(GatewayApp,wrap_records=wrap_records,
 expected_source_sha256='25e50727da6a96c062bce5c4ddc3a8eedb6e7bb4515acc23468c917d2a161700',
 case_binding=binding,gateway_image=IMAGE_REFERENCE,version=version)
if damage=='loaded-method':RequestFlow.chat=lambda *a:None
config=MVPConfig(backend='sglang',backend_config_path=str(root/'not-used'),data_dir=str(root/'data'),gateway_port=8765,
 environment='OWNED-EXAMPLE',run_id='OWNED-EXAMPLE')
backend=replace(BackendConfig.mock(('127.0.0.1',1)),kind='sglang')
try:app=selected(config,load_policy(root/'missing-policy'),backend_config=backend)
except ValueError as error:
 if damage=='none':raise
 expected_error='SGLANG_GATEWAY_CASE_FLOW_CODE_INVALID' if damage=='loaded-method' else 'SGLANG_GATEWAY_APP_SOURCE_INVALID'
 assert str(error)==expected_error,str(error)
else:
 assert damage=='none','changed flow accepted'
 assert opened==['publisher installed before flow']
 assert app._server is None and app._thread is None
 assert app._request_flow.binding is binding and type(app._request_flow.original) is RequestFlow
 assert app._records.case_binding is binding
assert not any(n in sys.modules for n in ('guard','torch','sglang','vllm'))
print(json.dumps(dict(version=version,initialization_verified=damage=='none',expected_mismatch_rejected=damage!='none',server_started=False)))
'''
    p=subprocess.run([sys.executable,'-I','-S','-X','utf8','-c',script,str(tmp_path),version,damage],capture_output=True)
    assert p.returncode==0,p.stderr.decode()
    assert json.loads(p.stdout)['server_started'] is False


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_legacy_constructor_has_no_new_image_module_dependency(version,tmp_path):
    target_assets(tmp_path);(tmp_path/'scope.json').write_text(json.dumps(fixture(version)[0].scope),encoding='utf-8')
    script='''import sys,json,pathlib,importlib.util
sys.path.insert(0,sys.argv[1])
from owned_a.sglang_reuse_a_gateway_case_binding import SglangOwnedGatewayCaseBinding
assert importlib.util.find_spec('owned_a.sglang_reuse_a_gateway_image_sources') is None
scope=json.loads((pathlib.Path(sys.argv[1])/'scope.json').read_bytes())
binding=SglangOwnedGatewayCaseBinding({'0-before':scope},key=b'a'*32)
assert binding.gateway_image is None and binding.version is None
assert 'owned_a.sglang_reuse_a_gateway_image_sources' not in sys.modules
assert not any(n in sys.modules for n in ('guard','torch','sglang','vllm'))
'''
    p=subprocess.run([sys.executable,'-I','-S','-X','utf8','-c',script,str(tmp_path)],capture_output=True)
    assert p.returncode==0,p.stderr.decode()
