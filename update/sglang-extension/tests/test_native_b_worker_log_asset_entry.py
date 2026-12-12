"""Existing source/actor pre-entry hook, now wired from exact raw assets.

Owned scheduler functions/logging fixtures only; no real SGLang or GPU starts.
"""
import builtins
import pytest
from guard_sglang.native_b import worker_log_entry_observation as entry,worker_log_entry as recipe
from test_native_b_worker_log_entry import world
import test_native_b_worker_log_entry as prior


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('native_raise',[False,True])
def test_exact_dependency_assets_reach_existing_pre_entry_worker_and_original_sink(version,native_raise,tmp_path,monkeypatch):
    original=entry.attach_worker_log_entry
    def fixture_exec(code,namespace):
        builtins.exec(code,namespace)
        # The existing scheduler stub has its own explicit fixture source map.
        # Share that map with the freshly executed observer only in this test;
        # production still uses the exact two installed-release source pins.
        if namespace.get('__name__')=='_guard_sglang_worker_entry_worker_error_log_observation':
            namespace['SOURCES']=prior.logs.SOURCES
    monkeypatch.setattr(entry,'exec',fixture_exec,raising=False)
    def install(cause,base,**params):
        assets={name:params.pop(source) for name,source in (
            ('worker_log_session_observation.py','session_source'),
            ('worker_error_log_observation.py','observer_source'),('startup_exit_observation.py','files_source'))}
        for name in ('session_module','observer_module','files_module'):params.pop(name)
        # The new entry delegates to exactly this existing installer. Restore
        # the reference while invoking it, leaving no unknown callback chain.
        monkeypatch.setattr(entry,'attach_worker_log_entry',original)
        return entry.attach_worker_log_entry_from_assets(cause,base,assets=assets,**params)
    monkeypatch.setattr(entry,'attach_worker_log_entry',install)
    prior.test_source_checked_loader_installs_before_actual_entry_and_borrows_genuine_cause_owner(version,native_raise,tmp_path,monkeypatch)


@pytest.mark.parametrize('damage',['missing','extra','wrong-bytes','wrong-type'])
def test_unverified_dependency_never_executes_or_changes_the_private_observer(damage,tmp_path,monkeypatch):
    _,cause,base,owner,_,params=world(tmp_path,monkeypatch)
    assets={name:params.pop(source) for name,source in (
        ('worker_log_session_observation.py','session_source'),
        ('worker_error_log_observation.py','observer_source'),('startup_exit_observation.py','files_source'))}
    for name in ('session_module','observer_module','files_module'):params.pop(name)
    if damage=='missing':assets.pop('startup_exit_observation.py')
    elif damage=='extra':assets['unselected.py']=b'raise AssertionError("must not execute")'
    elif damage=='wrong-bytes':assets['worker_log_session_observation.py']=b'raise AssertionError("must not execute")'
    else:assets['startup_exit_observation.py']=[]
    before=dict(vars(owner));called=[]
    with pytest.raises(ValueError,match='ASSET_UNVERIFIED'):
        entry.attach_worker_log_entry_from_assets(cause,base,assets=assets,**params,
            directory_for_context=lambda context:called.append(context),on_session_status=called.append)
    assert dict(vars(owner))==before and not called


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_recipe_exposes_the_actual_pinned_asset_entry_without_importing_an_engine(version,tmp_path,monkeypatch):
    _,_,_,_,_,params=world(tmp_path,monkeypatch,version)
    result=recipe.worker_log_entry_contract(params['template'],directory='/owned-selected-private-root')
    assert result['entry']=='attach_worker_log_entry' and result['asset_entry']=='attach_worker_log_entry_from_assets'
    assert set(result['asset_entry_dependencies'])=={'worker_log_session_observation.py','worker_error_log_observation.py','startup_exit_observation.py'}
    assert not result['whole_scope_complete']
