"""Exact preserved fixed-image bytes versus legacy LF, no deployment/normalization."""
import os,sys,subprocess
from pathlib import Path
import pytest
from guard_sglang.native_a.sglang_reuse_a_field_review import gateway_source_candidates,gateway_source_preflight,GATEWAY_CATALOG_SHA256
from guard_sglang.native_a.sglang_reuse_a_gateway_image_sources import IMAGE_REFERENCE,IMAGE_CATALOG_SHA256,gateway_app_source_sha256
from guard_sglang.native_a.sglang_reuse_a_gateway_permits import make_gateway_app_class,UPSTREAM_APP_SHA256
from guard.adapters.vllm_file_read_sensor import dependency


def files(root):return {r['path']:(Path(root)/r['path']).read_bytes() for r in gateway_source_candidates()['sources']}


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_explicit_fixed_image_matches_all_nine_raw_sources_and_legacy_LF_remains_separate(version):
    raw=files(os.environ['BYUL_A_GATEWAY_IMAGE_RAW_ROOT']);legacy=files(os.environ['BYUL_A_GATEWAY_LF_ROOT'])
    selected=gateway_source_preflight(raw,gateway_image=IMAGE_REFERENCE,version=version)
    assert selected['catalog_sha256']==IMAGE_CATALOG_SHA256 and selected['selected_gateway_image']==IMAGE_REFERENCE
    assert selected['selected_engine_version']==version and not selected['installed_target_qualified'] and not selected['producer_authenticated']
    old=gateway_source_preflight(legacy);assert old['catalog_sha256']==GATEWAY_CATALOG_SHA256
    assert 'selected_gateway_image' not in old
    assert gateway_app_source_sha256(gateway_image=IMAGE_REFERENCE,version=version,read=dependency)=='25e50727da6a96c062bce5c4ddc3a8eedb6e7bb4515acc23468c917d2a161700'
    assert gateway_app_source_sha256()==UPSTREAM_APP_SHA256
    assert all(b'\r\n' in value for value in raw.values()) and all(b'\r\n' not in value for value in legacy.values())
    with pytest.raises(ValueError,match='BYTES_MISMATCH'):gateway_source_preflight(raw)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('damage',['LF','changed','missing','extra'])
def test_image_selected_reader_never_normalizes_or_accepts_changed_source_set(version,damage):
    raw=files(os.environ['BYUL_A_GATEWAY_IMAGE_RAW_ROOT'])
    if damage=='LF':raw=files(os.environ['BYUL_A_GATEWAY_LF_ROOT'])
    elif damage=='changed':raw[next(iter(raw))]+=b'\n'
    elif damage=='missing':raw.pop(next(iter(raw)))
    else:raw['serving_runtime/OWN_unknown.py']=b''
    with pytest.raises(ValueError):gateway_source_preflight(raw,gateway_image=IMAGE_REFERENCE,version=version)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('damage',['alias','unknown','missing-version','wrong-version'])
def test_fixed_image_catalog_does_not_fall_back_for_other_image_or_missing_version(version,damage):
    image=IMAGE_REFERENCE
    if damage=='alias':image=image.removeprefix('docker.io/library/')
    elif damage=='unknown':image=image[:-1]+('0' if image[-1]!='0' else '1')
    elif damage=='missing-version':version=None
    else:version='0.5.24'
    with pytest.raises(ValueError,match='IMAGE_SELECTION_INVALID'):gateway_source_candidates(gateway_image=image,version=version)
    with pytest.raises(ValueError,match='IMAGE_SELECTION_INVALID'):gateway_app_source_sha256(gateway_image=image,version=version,read=dependency)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_real_installed_GatewayApp_uses_only_explicit_image_raw_app_pin_without_changing_default_class(version):
    from serving_runtime.gateway.app import GatewayApp
    original=GatewayApp._init_request_flow_and_retention
    raw=Path(sys.modules['serving_runtime.gateway.app'].__file__).read_bytes()
    assert raw==files(os.environ['BYUL_A_GATEWAY_IMAGE_RAW_ROOT'])['serving_runtime/gateway/app.py']
    derived=make_gateway_app_class(GatewayApp,wrap_records=lambda original:None,
        expected_source_sha256=gateway_app_source_sha256(gateway_image=IMAGE_REFERENCE,version=version,read=dependency),gateway_image=IMAGE_REFERENCE,version=version)
    assert derived is not GatewayApp and derived.__bases__==(GatewayApp,) and GatewayApp._init_request_flow_and_retention is original
    with pytest.raises(ValueError,match='SOURCE_INVALID'):
        make_gateway_app_class(GatewayApp,wrap_records=lambda original:None,expected_source_sha256=UPSTREAM_APP_SHA256)
    with pytest.raises(ValueError,match='SOURCE_INVALID'):
        make_gateway_app_class(GatewayApp,wrap_records=lambda original:None,expected_source_sha256=UPSTREAM_APP_SHA256,gateway_image=IMAGE_REFERENCE,version=version)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('damage',['none','missing','changed'])
def test_target_bundle_image_selector_uses_existing_protected_reader_without_Guard(version,damage,tmp_path):
    from guard_sglang.native_a.sglang_reuse_a_source_bundle import identity_source_bundle
    from guard_sglang.native_a.sglang_reuse_a_gateway_image_sources import gateway_image_source_bundle
    from guard_sglang.native_a import sglang_reuse_a_gateway_permits as permits
    assets=dict(identity_source_bundle(include_sealed=False)['assets'])
    root=Path(permits.__file__).parent
    for n in ('sglang_reuse_a_gateway_case_binding.py','sglang_reuse_a_gateway_permits.py','sglang_reuse_a_live_target.py'):
        assets['owned_a/'+n]=(root/n).read_bytes()
    addition=gateway_image_source_bundle();assets.update(addition['assets'])
    for name,raw in assets.items():
        p=tmp_path/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(raw)
    catalog=tmp_path/'owned_a/assets/sglang_reuse_a_strict_gateway_fb20705b_sources.json'
    if damage=='missing':catalog.unlink()
    elif damage=='changed':catalog.write_bytes(catalog.read_bytes()+b'\n')
    script='''import sys,importlib.util
sys.path.insert(0,sys.argv[1])
assert importlib.util.find_spec('guard') is None
from owned_a.sglang_reuse_a_gateway_permits import _checked_source_file
from owned_a.sglang_reuse_a_gateway_image_sources import gateway_app_source_sha256,IMAGE_REFERENCE
if sys.argv[3]=='none':
 assert gateway_app_source_sha256(gateway_image=IMAGE_REFERENCE,version=sys.argv[2],read=_checked_source_file)=='25e50727da6a96c062bce5c4ddc3a8eedb6e7bb4515acc23468c917d2a161700'
else:
 try:gateway_app_source_sha256(gateway_image=IMAGE_REFERENCE,version=sys.argv[2],read=_checked_source_file)
 except (OSError,ValueError):pass
 else:raise AssertionError('changed/missing catalog accepted')
assert not any(n in sys.modules for n in ('guard','torch','sglang','vllm'))
'''
    p=subprocess.run([sys.executable,'-I','-S','-X','utf8','-c',script,str(tmp_path),version,damage],capture_output=True)
    assert p.returncode==0,p.stderr.decode()
    assert set(addition['assets'])=={'owned_a/sglang_reuse_a_gateway_image_sources.py','owned_a/assets/sglang_reuse_a_strict_gateway_fb20705b_sources.json'}


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_legacy_default_keeps_its_old_target_closure_without_any_image_selector_module(version,tmp_path):
    from guard_sglang.native_a.sglang_reuse_a_source_bundle import identity_source_bundle
    from guard_sglang.native_a import sglang_reuse_a_gateway_permits as permits
    assets=dict(identity_source_bundle(include_sealed=False)['assets']);root=Path(permits.__file__).parent
    for name in ('sglang_reuse_a_gateway_case_binding.py','sglang_reuse_a_gateway_permits.py','sglang_reuse_a_live_target.py'):
        assets['owned_a/'+name]=(root/name).read_bytes()
    for name,raw in assets.items():
        p=tmp_path/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(raw)
    script='''import sys,importlib.util
sys.path.insert(0,sys.argv[1])
assert importlib.util.find_spec('guard') is None
from owned_a.sglang_reuse_a_gateway_permits import make_gateway_app_class,UPSTREAM_APP_SHA256
assert importlib.util.find_spec('owned_a.sglang_reuse_a_gateway_image_sources') is None
try:make_gateway_app_class(None,wrap_records=lambda x:x,expected_source_sha256=UPSTREAM_APP_SHA256)
except ValueError as error:assert str(error)=='SGLANG_GATEWAY_APP_SOURCE_INVALID'
else:raise AssertionError('invalid base accepted')
assert 'owned_a.sglang_reuse_a_gateway_image_sources' not in sys.modules
assert not any(n in sys.modules for n in ('guard','torch','sglang','vllm'))
'''
    process=subprocess.run([sys.executable,'-I','-S','-X','utf8','-c',script,str(tmp_path)],capture_output=True)
    assert process.returncode==0,process.stderr.decode()
