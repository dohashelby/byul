"""Reuse B45 actual owned producer path, no plugin import/engine or new hook."""
import contextlib
import io
import json
import pytest
from guard.models import sha256_hex
from guard_sglang.native_b import plugin_selection as subject, startup_inputs, parser_support_probe
from test_native_b_parser_support import world,envelope,ARGS


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('case',['normal_start','configuration_parse_rejection'])
def test_natural_fixture_group_return_reaches_supply_evd_but_not_policy_or_hook_success(tmp_path,monkeypatch,version,case):
    p,r,probe,server,_,actor,_,sentinel,_,_=world(tmp_path,monkeypatch,version,case)
    arguments=startup_inputs.startup_trial_arguments(p,case,ARGS)
    if case=='normal_start':assert server.prepare_server_args(arguments) is sentinel
    else:
        with contextlib.redirect_stderr(io.StringIO()),pytest.raises(SystemExit):server.prepare_server_args(arguments)
    result=subject.plugin_selection_evidence_inputs(envelope(r,probe,actor,p),preparation=p,case=case)
    fact,=result['review']['group_returns']
    assert fact['eligible_source_group_return_observed'] and fact['returned_selection_details_complete']
    assert fact['same_source_root_call_encloses_group'] and fact['source_root_returned']
    assert fact['selected_total']==1 and fact['selected_details_omitted']==0
    assert fact['selected_entries'][0]['name_sha256']==sha256_hex(b'EXAMPLE-entry')
    assert not fact['entrypoint_value_or_installed_version_identity_verified']
    assert not fact['source_worker_role_verified'] and not fact['inherited_fork_worker_coverage_inferred']
    assert not fact['actual_plugin_hook_invocation_verified'] and not fact['plugin_approval_or_refusal_effect_verified']
    assert not result['new_plugin_execution'] and not result['whole_check_verified']
    assert result['observations']['supply_boot_complete']['value'] is False
    assert not result['observations']['supply_boot_violations']['collected']
    assert not result['observations']['supply_boot_normal_verified']['collected']


def test_total_detail_bound_and_root_return_are_not_discovery_or_success_counts(tmp_path,monkeypatch):
    p,r,probe,server,plugin,actor,_,sentinel,_,_=world(tmp_path,monkeypatch,case='normal_start')
    plugin._plugins_loaded=False;plugin.CHOICES={f'EXAMPLE-{i}':(object(),'EXAMPLE-dist') for i in range(100)}
    plugin.load_plugins();assert server.prepare_server_args(ARGS) is sentinel
    result=subject.plugin_selection_evidence_inputs(envelope(r,probe,actor,p),preparation=p)
    selected=result['review']['group_returns'][-1]
    assert selected['selected_total']==100 and selected['selected_details_omitted']==68
    assert not selected['returned_selection_details_complete']
    assert 'plugin_returned_selection_details_omitted' in result['review']['missing']
    assert result['review']['selected_group_call_count']==2 # calls, not plugin/GPU/request count
    assert selected['root_return_is_not_each_plugin_success']


def test_idempotent_empty_loader_return_does_not_prove_no_plugins_installed(tmp_path,monkeypatch):
    p,r,probe,server,plugin,actor,_,_,_,_=world(tmp_path,monkeypatch,case='normal_start')
    plugin._plugins_loaded=False;plugin.CHOICES={};plugin.load_plugins();server.prepare_server_args(ARGS)
    result=subject.plugin_selection_evidence_inputs(envelope(r,probe,actor,p),preparation=p)
    selected=result['review']['group_returns'][-1]
    assert selected['eligible_source_group_return_observed'] and selected['selected_total']==0
    assert selected['returned_selection_is_not_complete_discovery_inventory']
    assert 'complete_current_discovered_entrypoint_inventory' in result['review']['missing']


def test_transport_gap_retains_source_return_without_eligible_fact(tmp_path,monkeypatch):
    p,r,probe,server,_,actor,_,_,_,_=world(tmp_path,monkeypatch,case='normal_start');server.prepare_server_args(ARGS)
    env=envelope(r,probe,actor,p);env['transport_report']['capture_complete']=False
    result=subject.plugin_selection_evidence_inputs(env,preparation=p)
    selected,=result['review']['group_returns']
    assert selected['selected_total']==1 and not selected['eligible_source_group_return_observed']
    assert 'plugin_group_return_source_or_collection_unverified' in result['review']['missing']


def test_unknown_native_group_is_preserved_but_not_assigned_vllm_group_semantics(tmp_path,monkeypatch):
    p,r,probe,server,plugin,actor,_,_,_,_=world(tmp_path,monkeypatch,case='normal_start')
    plugin.load_plugins_by_group('EXAMPLE-other-group');server.prepare_server_args(ARGS)
    result=subject.plugin_selection_evidence_inputs(envelope(r,probe,actor,p),preparation=p)
    selected=result['review']['group_returns'][-1]
    assert selected['group'] is None and selected['selected_total']==1
    assert not selected['eligible_source_group_return_observed']
    assert 'actual_plugin_group_not_identified' in result['review']['missing']


@pytest.mark.parametrize('damage',['source','binding','actor','scope'])
def test_existing_actual_source_and_current_generation_gates_not_bypassed(tmp_path,monkeypatch,damage):
    p,r,probe,server,_,actor,_,_,_,_=world(tmp_path,monkeypatch,case='normal_start');server.prepare_server_args(ARGS)
    env=envelope(r,probe,actor,p)
    if damage=='source':env['source_after_sha256']='0'*64
    elif damage=='actor':env['actor_after']['context']['start_ticks']+=1
    elif damage=='scope':p['attempt_sha256']='0'*64
    else:env['binding_after_sha256']='0'*64
    if damage=='binding':
        result=subject.plugin_selection_evidence_inputs(env,preparation=p)
        assert not any(x['eligible_source_group_return_observed'] for x in result['review']['group_returns'])
    else:
        with pytest.raises(ValueError):subject.plugin_selection_evidence_inputs(env,preparation=p)


@pytest.mark.parametrize('kind',['raise','nonmapping','platform-outside-root'])
def test_plugin_error_unknown_result_and_parent_scope_remain_explicit(tmp_path,monkeypatch,kind):
    p,r,probe,server,plugin,actor,_,_,_,_=world(tmp_path,monkeypatch,case='normal_start')
    if kind=='raise':
        del plugin.CHOICES
        with pytest.raises(NameError):plugin.load_plugins_by_group('sglang.srt.plugins')
    elif kind=='nonmapping':
        plugin.CHOICES=[];assert plugin.load_plugins_by_group('sglang.srt.plugins')==[]
    else:plugin.load_plugins_by_group('sglang.srt.platforms')
    server.prepare_server_args(ARGS)
    result=subject.plugin_selection_evidence_inputs(envelope(r,probe,actor,p),preparation=p)
    fact=result['review']['group_returns'][-1]
    assert not fact['same_source_root_call_encloses_group'] and not fact['source_root_returned']
    if kind=='platform-outside-root':
        assert fact['eligible_source_group_return_observed'] and fact['group']=='sglang.srt.platforms'
    else:
        assert fact['selected_total'] is None and not fact['eligible_source_group_return_observed']
        assert (fact['phase']=='RAISE')==(kind=='raise')
    assert not result['observations']['supply_boot_violations']['collected']
    assert not result['whole_check_verified']
