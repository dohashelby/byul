"""Protected cold-install fixtures, never installed engine/GPU qualification."""
import contextvars,inspect,json,os,subprocess,sys,types
from pathlib import Path
import pytest
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_a import sglang_reuse_a_input_path_sensor as sensor
from guard_sglang.native_a import sglang_reuse_a_buffer_install as install
from guard_sglang.native_a.sglang_reuse_a_buffer_capture import buffer_install_bootstrap
from guard_sglang.native_a.sglang_reuse_a_factory import evidence_contract
from test_native_a_buffer_loader import setup
from test_native_a_buffer_sensor import source


def configured(tmp_path,version,monkeypatch):
    base,kw,plan,root,directory,sites=setup(tmp_path,version)
    recipe=buffer_install_bootstrap(kw['receipt'],plan.prepared)
    for name,raw in recipe['assets'].items():
        p=root/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(raw)
        if name.endswith('.json') and name.startswith('buffer-'):p.chmod(0o600)
    class Dist:
        version='0.54.0'
        def locate_file(self,relative):return Path(kw['source_filenames'][relative.removesuffix('.py').replace('/','.')])
    dist=Dist();monkeypatch.setattr(install.importlib.metadata,'distribution',lambda name:dist)
    return base,kw,plan,root,directory,recipe,dist


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('profile',['034','054'])
def test_source_probe_reads_only_exact_installed_files_and_never_imports_protocol_or_engine(version,profile,tmp_path,monkeypatch):
    _,kw,_,root,_,recipe,dist=configured(tmp_path,version,monkeypatch)
    expected=source(version,profile)[0];dist.version='0.34.0' if profile=='034' else '0.54.0'
    for name,raw in expected.items():Path(kw['source_filenames'][name]).write_bytes(raw)
    result=install.probe_installed_buffer_sources(root)
    assert result['source_originals']==expected
    assert result['source_filenames']==kw['source_filenames'] and result['metadata']['source_profile']==dist.version
    assert not result['metadata']['engine_imported'] and not result['metadata']['imported_protocol_verified']
    assert not any(n in sys.modules for n in ('uvicorn','sglang','torch','vllm'))
    assert inspect.signature(sensor.install).parameters['buffer_observer'].default is None
    assert sensor.BUFFER_INSTALL_SHA256==sha256_hex(Path(install.__file__).read_bytes())


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('damage',['source','missing','symlink','catalog','declared-version','relative'])
def test_source_probe_never_normalizes_changed_or_declared_only_source_into_support(version,damage,tmp_path,monkeypatch):
    _,kw,_,root,_,_,dist=configured(tmp_path,version,monkeypatch)
    name='uvicorn.protocols.http.h11_impl';path=Path(kw['source_filenames'][name])
    if damage=='source':path.write_bytes(path.read_bytes()+b'\n')
    elif damage=='missing':path.unlink()
    elif damage=='symlink':
        original=path.with_name('own-original.py');path.rename(original);path.symlink_to(original)
    elif damage=='catalog':
        p=root/'owned_a/assets/sglang_reuse_a_buffer_uvicorn_sources.json';p.write_bytes(p.read_bytes()+b'\n')
    elif damage=='declared-version':dist.version='0.34.0'
    else:dist.locate_file=lambda relative:Path('relative-source.py')
    with pytest.raises((ValueError,OSError)):install.probe_installed_buffer_sources(root)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_install_recipe_preserves_parent_and_only_uses_new_explicit_API(version,tmp_path,monkeypatch):
    _,kw,plan,_,_,recipe,_=configured(tmp_path,version,monkeypatch)
    assert recipe['parent_receipt_sha256']==sha256_hex(canonical_json(kw['receipt']))
    assert recipe['spec']['check_id']=='LIF-04' and recipe['spec']['receipt']==kw['receipt']
    assert 'input-path-req08-settings.json' in recipe['assets']
    assert recipe['required_assets']['input-path-req08-settings.json']==plan.prepared['assets']['input-path-req08-settings.json']
    assert not recipe['installed'] and not recipe['whole_scope_complete']
    assert evidence_contract('sglang_owned_buffer_install_bootstrap',kw['receipt'],plan.prepared)==recipe
    assert all(sha256_hex(raw)==recipe['required_assets'][name]['sha256'] for name,raw in recipe['assets'].items())


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('selected',[False,True])
def test_actual_input_install_entry_is_lazy_and_configures_buffer_before_its_original_Finder(version,selected,tmp_path,monkeypatch):
    _,kw,plan,root,_,recipe,_=configured(tmp_path,version,monkeypatch)
    (root/'input-path-req08-key.json').write_bytes(kw['private_key']);(root/'input-path-req08-key.json').chmod(0o600)
    for session in (plan.prepared['session'],kw['receipt']['session']):
        p=root/'data'/session;p.mkdir(mode=0o700,parents=True,exist_ok=True);p.chmod(0o700)
    for name,value in dict(spec=recipe['spec'],scopes=plan.prepared['cohort_selection_scopes'],
                           filenames=kw['source_filenames']).items():
        (root/(name+'.json')).write_bytes(canonical_json(value))
    code=r'''import sys,json,contextvars,importlib.metadata,types
from pathlib import Path
root=Path(sys.argv[1]);version=sys.argv[2];selected=sys.argv[3]=='True';sys.path.insert(0,str(root))
from owned_a import sglang_reuse_a_input_path_sensor as sensor
from owned_a import sglang_reuse_a_identity_sensor as helper
from owned_a.sglang_reuse_a_send_wait import canonical_json,sha256_hex
sensor.ROOT=root;helper.ROOT=root
sensor.session_paths=lambda slot:(str(root/'input-path-req08-settings.json'),'input-path-req08-key.json')
old_key=helper._read_key
def read_key(base,filename):
    native=base._open_directory
    def mapped(path):
        path=str(path)
        if path.startswith('/guard-lifecycle/'):path=str(root/path.removeprefix('/guard-lifecycle/'))
        return native(path)
    base._open_directory=mapped
    return old_key(base,filename)
helper._read_key=read_key
original_version=importlib.metadata.version
importlib.metadata.version=lambda name:version if name=='sglang' else original_version(name)
filenames=json.loads((root/'filenames.json').read_bytes())
class Dist:
    version='0.54.0'
    def locate_file(self,relative):return Path(filenames[relative.removesuffix('.py').replace('/','.')])
importlib.metadata.distribution=lambda name:Dist()
import types
base=types.ModuleType('_EXAMPLE_context_only');base.__file__=str(root/'guard_lifecycle_base.py')
exec(compile(Path(base.__file__).read_bytes(),base.__file__,'exec',dont_inherit=True,optimize=0),vars(base))
scopes=json.loads((root/'scopes.json').read_bytes());spec=json.loads((root/'spec.json').read_bytes())
for scope in scopes.values():scope['context_sha256']=sha256_hex(canonical_json(base._context()))
spec['receipt']['cohort_sha256']=sha256_hex(canonical_json(scopes))
members=sensor.SglangReuseANativeMembershipCohort(root/'members',scopes,spec['receipt']['input_session'])
ctx=contextvars.ContextVar('EXAMPLE_cold_install',default=None)
def middleware(app):return app
finders=list(sys.meta_path)
kwargs=dict(slot='req08',expected_key_sha256=sha256_hex((root/'input-path-req08-key.json').read_bytes()),
            helper=helper,request_context=ctx,asgi_middleware=middleware,native_membership=members)
if selected:kwargs['buffer_observer']=spec
assert sensor.install(**kwargs) is True
assert sensor._BASE is helper._BASE and len(sys.meta_path)==len(finders)+1
assert getattr(sensor._BASE,'_SGLANG_BUFFER_LOADER_CONFIGURED',False) is selected
assert ('uvicorn.protocols.http.h11_impl' in sensor._BASE.SOURCE_SHA) is selected
assert ('owned_a.sglang_reuse_a_buffer_install' in sys.modules) is selected
assert not any(name in sys.modules for name in ('guard','guard_sglang','uvicorn','sglang','torch','vllm'))
assert sensor.install(**kwargs) is False
sensor._BASE._OBSERVER.close()
'''
    result=subprocess.run([sys.executable,'-I','-S','-c',code,str(root),version,str(selected)],capture_output=True,text=True)
    assert result.returncode==0,result.stderr
