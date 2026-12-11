"""Actual cold install in an isolated EXAMPLE process; no engine is installed."""
import json,subprocess,sys
from pathlib import Path
import pytest
from guard.models import canonical_json
from guard_sglang.native_a.sglang_reuse_a_identity_preparation import candidate_session,bind_exact_selection
from guard_sglang.native_a.sglang_reuse_a_identity_cohort import bind_identity_cohort,identity_cohort_bootstrap
from guard_sglang.native_a.sglang_reuse_a_identity_sensor import session_paths
from test_native_a_exact_asgi import fixture


def run_original_cold_install(version,slot,flow,tmp_path,terminal='unsealed'):
    _,private,parent=candidate_session(version,slot=slot,include_flow=flow,include_scheduler=flow)
    keyfile=session_paths(slot)[1];scope=fixture(version)[0].scope
    scope['identity_session_sha256']=parent['private_files'][keyfile]['sha256']
    scopes={f'{i}-before':{**scope,'attempt_id':scope['attempt_id']+f'/{i}'} for i in range(2)}
    prepared=bind_identity_cohort(bind_exact_selection(parent,scopes['0-before']),scopes)
    guarded=terminal.startswith('context-') or terminal=='foreign-pid'
    if guarded:
        from guard_sglang.native_a.sglang_reuse_a_identity_context import identity_context_bootstrap
        from guard_sglang.native_a.sglang_reuse_a_factory import evidence_contract
        bundle=identity_context_bootstrap(prepared)
        parent=identity_cohort_bootstrap(prepared)
        assert evidence_contract('sglang_owned_identity_context_bootstrap',prepared)==bundle
        assert prepared['assets']==parent['recipe']['required_assets']
        assert bundle['prepared_sha256']==parent['recipe']['prepared_sha256']
        assert len(bundle['assets'])==len(parent['assets'])+1
        assert all(bundle['assets'][name]==raw for name,raw in parent['assets'].items())
    else:bundle=identity_cohort_bootstrap(prepared)
    for name,raw in {**bundle['assets'],**private}.items():
        path=tmp_path/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(raw)
        if name in private or name.endswith('-settings.json'):path.chmod(0o600)
    directory=tmp_path/'data'/prepared['session'];directory.mkdir(parents=True,mode=0o700);directory.chmod(0o700)
    if terminal in {'sealed','invalid'}:
        marker=directory/'SEALED';marker.write_bytes(b'' if terminal=='sealed' else b'OWN-invalid-marker');marker.chmod(0o600)
    (tmp_path/'recipe.json').write_bytes(canonical_json(bundle['recipe']))
    code=r'''import sys,json,types,importlib.metadata
from pathlib import Path
root=Path(sys.argv[1]);version=sys.argv[2];slot=sys.argv[3];flow=sys.argv[4]=='True';terminal=sys.argv[5];sys.path.insert(0,str(root))
from owned_a.sglang_reuse_a_identity_cohort_target import IdentityCohortBootstrap,source
if terminal.startswith('context-') or terminal=='foreign-pid':
    from owned_a.sglang_reuse_a_identity_context_target import ContextBoundIdentityCohortBootstrap as IdentityCohortBootstrap
from owned_a.sglang_reuse_a_send_wait import canonical_json,sha256_hex
base=types.ModuleType('_EXAMPLE_context_only');base.__file__=str(root/'guard_lifecycle_base.py')
exec(compile(Path(base.__file__).read_bytes(),base.__file__,'exec',dont_inherit=True,optimize=0),vars(base))
ctx=base._context();recipe=json.loads((root/'recipe.json').read_bytes());source.ROOT=root
for scope in recipe['scopes'].values():scope['context_sha256']=sha256_hex(canonical_json(ctx))
settings,keyfile=source.session_paths(slot)
obj=IdentityCohortBootstrap(recipe,private_key=(root/keyfile).read_bytes(),context_provider=lambda:ctx)
if terminal.startswith('context-') or terminal=='foreign-pid':
    legacy=json.loads(json.dumps(recipe));legacy['required_assets'].pop('owned_a/sglang_reuse_a_identity_context_target.py')
    try:IdentityCohortBootstrap(legacy,private_key=(root/keyfile).read_bytes(),context_provider=lambda:ctx)
    except ValueError as error:assert str(error)=='SGLANG_IDENTITY_CONTEXT_ASSET_UNPROVIDED'
    else:raise AssertionError('missing selected entry asset accepted')
original_module=obj._module
def fixture_module(filename,digest,label):
    module=original_module(filename,digest,label)
    if label=='identity':
        module.ROOT=root;module.session_paths=lambda selected:(str(root/Path(settings).name),keyfile)
        original_key=module._read_key
        def fixture_key(private_base,name):
            original_open=private_base._open_directory
            def mapped(path):
                path=str(path)
                if path.startswith('/guard-lifecycle/'):path=str(root/path.removeprefix('/guard-lifecycle/'))
                return original_open(path)
            private_base._open_directory=mapped
            return original_key(private_base,name)
        module._read_key=fixture_key
    return module
obj._module=fixture_module
original_version=importlib.metadata.version
importlib.metadata.version=lambda name:version if name=='sglang' else original_version(name)
finders=list(sys.meta_path);public=source._BASE
if terminal=='context-changed':ctx['start_ticks']+=1
elif terminal=='foreign-pid':ctx['pid']+=100
elif terminal=='context-error':
    def missing_context():raise OSError('OWN context unavailable')
    obj.context_provider=missing_context
installed=obj.install(allow_sealed=terminal in {'sealed','invalid'})
if terminal in {'context-changed','foreign-pid','context-error'}:
    assert installed is False and obj.identity is None and source._BASE is public
    assert len(sys.meta_path)==len(finders) and obj.install() is False
    assert not list((root/'data'/recipe['session']).glob('pid-*.jsonl'))
    raise SystemExit(0)
if terminal=='invalid':
    assert installed is False and source._BASE is public
    assert len(sys.meta_path)==len(finders) and obj.install(allow_sealed=True) is False
    assert not list((root/'data'/recipe['session']).glob('pid-*.jsonl'))
    raise SystemExit(0)
assert installed is True
assert obj.installed and obj.identity._BASE is not None
assert len(sys.meta_path)==len(finders)+1 and source._BASE is public
assert obj.identity._REQUEST is not obj.registry.request_context
assert obj.install() is False
assert len(sys.meta_path)==len(finders)+1
assert ('sglang.srt.managers.scheduler' in obj.identity._BASE.SOURCE_SHA) is flow
assert not any(name in sys.modules for name in ('guard','guard_sglang','sglang','torch','vllm'))
assert not any(name.startswith('_guard_owned_a_') for name in sys.modules)
assert obj.snapshot()['registry']['cases']=={'0-before':None,'1-before':None}
assert not obj.snapshot()['automatic_retry_verified'] and not obj.snapshot()['whole_scope_complete']
assert obj.identity._BASE.SESSION_SEALED is (terminal=='sealed')
if terminal=='sealed':
    original=lambda:None
    assert obj.identity._BASE._OBSERVER.wrap('OWN','OWN',original) is original
    obj.identity._BASE._OBSERVER.emit('OWN',{})
    assert not list((root/'data'/recipe['session']).glob('pid-*.jsonl'))
obj.identity._BASE._OBSERVER.close()
'''
    result=subprocess.run([sys.executable,'-I','-S','-c',code,str(tmp_path),version,slot,str(flow),terminal],capture_output=True,text=True)
    assert result.returncode==0,result.stderr


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('slot',['lif12','req12'])
@pytest.mark.parametrize('flow',[False,True])
def test_original_private_cold_install_is_called_once_without_guard_or_engine(version,slot,flow,tmp_path):
    run_original_cold_install(version,slot,flow,tmp_path)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('slot',['lif12','req12'])
def test_existing_sealed_cold_install_keeps_source_checks_without_reopening_a_request_sink(version,slot,tmp_path):
    run_original_cold_install(version,slot,True,tmp_path,'sealed')


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_invalid_existing_seal_is_not_treated_as_absence_or_a_new_installation(version,tmp_path):
    run_original_cold_install(version,'lif12',True,tmp_path,'invalid')


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('damage',['context-changed','foreign-pid','context-error'])
def test_cold_install_rechecks_constructor_context_before_loading_any_private_helper(version,damage,tmp_path):
    run_original_cold_install(version,'lif12',True,tmp_path,damage)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_selected_current_context_install_has_no_Guard_dependency_and_retains_original_single_Finder(version,tmp_path):
    run_original_cold_install(version,'lif12',True,tmp_path,'context-current')
