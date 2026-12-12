"""Worker-like fresh owned producer without CLI prepare, never a real worker."""
import json
import multiprocessing
import subprocess
import sys
import pytest
from guard.models import sha256_hex
from guard_sglang.native_b import plugin_actor,plugin_selection,parser_support
from test_native_b_parser_support import world,envelope


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_natural_plugin_calls_without_cli_are_separate_from_required_cli_support(tmp_path,monkeypatch,version):
    p,r,probe,_,_,actor,*_=world(tmp_path,monkeypatch,version,case='normal_start')
    env=envelope(r,probe,actor,p)
    assert not any(json.loads(line)['event']=='PREPARE' for line in env['records_raw'].splitlines())
    cli=parser_support.project_parser_support(env,preparation=p,case='normal_start')
    assert not cli['collection_usable']
    assert 'cli_same_actor_active_parser_and_plugin_support_unobserved' in cli['collection_gaps']
    result=plugin_selection.plugin_selection_evidence_inputs(env,preparation=p,collection_kind='source_actor')
    fact,=result['review']['group_returns']
    assert fact['eligible_source_group_return_observed']
    assert result['review']['original_cli_support_review'] is None
    assert result['review']['original_actor_collection_review']['facts']['CLI_support_required_or_verified'] is False
    assert not fact['source_worker_role_verified'] and not fact['inherited_fork_worker_coverage_inferred']
    assert not result['whole_check_verified'] and not result['observations']['supply_boot_complete']['value']


@pytest.mark.parametrize('damage',['source','binding','transport','record-end','actor'])
def test_non_cli_collection_keeps_all_actual_source_actor_transport_and_record_gates(tmp_path,monkeypatch,damage):
    p,r,probe,_,_,actor,*_=world(tmp_path,monkeypatch,case='normal_start');env=envelope(r,probe,actor,p)
    if damage=='source':env['source_after_sha256']='0'*64
    elif damage=='binding':env['binding_after_sha256']='0'*64
    elif damage=='transport':env['transport_report']['collection_gap']=True
    elif damage=='record-end':env['records_raw']=b'\n'.join(env['records_raw'].splitlines()[:-1])+b'\n'
    else:env['actor_after']['context']['start_ticks']+=1
    if damage in ('source','actor'):
        with pytest.raises(ValueError):plugin_selection.plugin_selection_evidence_inputs(env,preparation=p,collection_kind='source_actor')
    else:
        result=plugin_selection.plugin_selection_evidence_inputs(env,preparation=p,collection_kind='source_actor')
        assert not result['review']['group_returns'][0]['eligible_source_group_return_observed']
        assert result['review']['original_actor_collection_review']['collection_gaps']


@pytest.mark.parametrize('kind',[[],{},'unknown'])
def test_collection_kind_is_explicit_typed_not_a_gate_default(tmp_path,monkeypatch,kind):
    p,r,probe,_,_,actor,*_=world(tmp_path,monkeypatch,case='normal_start')
    with pytest.raises(ValueError,match='KIND_UNVERIFIED'):
        plugin_selection.plugin_selection_evidence_inputs(envelope(r,probe,actor,p),preparation=p,collection_kind=kind)


def test_source_actor_route_cannot_be_used_as_configuration_trial_approval(tmp_path,monkeypatch):
    p,r,probe,_,_,actor,*_=world(tmp_path,monkeypatch,case='normal_start')
    with pytest.raises(ValueError,match='NOT_CONFIGURATION_TRIAL'):
        plugin_selection.plugin_selection_evidence_inputs(envelope(r,probe,actor,p),preparation=p,
            case='configuration_parse_rejection',collection_kind='source_actor')


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_selected_assets_reuse_exact_existing_probe_and_loader_without_imports(tmp_path,monkeypatch,version):
    p,r,*_=world(tmp_path,monkeypatch,version,case='normal_start')
    result=plugin_actor.prepare_plugin_actor_assets(p)
    assert result['assets']['guard_plugin_actor_probe.py']==r['source']
    assert result['assets']['guard_plugin_actor_loader.py']==r['loader_base_source']
    for name,pin in result['receipt']['assets'].items():assert sha256_hex(result['assets'][name])==pin['sha256']
    assert result['receipt']['control_callbacks_required_to_be_None']
    assert not result['receipt']['installed'] and not result['engine_or_plugin_imported_or_executed']


@pytest.mark.parametrize('method',[None,'spawn','fork','forkserver','EXAMPLE-unknown'])
def test_start_method_preflight_reads_allow_none_without_set_or_role_inference(monkeypatch,method):
    calls=[]
    monkeypatch.setattr(multiprocessing,'get_start_method',lambda *,allow_none:calls.append(allow_none) or method)
    def forbidden(*a,**k):raise AssertionError('must not set or spawn')
    monkeypatch.setattr(multiprocessing,'set_start_method',forbidden);monkeypatch.setattr(multiprocessing,'Process',forbidden)
    result=plugin_actor.plugin_actor_bootstrap_support()
    assert calls==[True] and result['fresh_process_observer_required']
    assert not result['fork_inheritance_covers_worker'] and not result['actual_source_actor_or_sink_verified']
    assert result['start_method']==('unknown' if method=='EXAMPLE-unknown' else method)


def test_real_stdlib_probe_runs_without_guard_or_engine_import_dependencies():
    from guard_sglang.native_b import plugin_actor_runtime
    from pathlib import Path
    source=Path(plugin_actor_runtime.__file__).read_bytes()
    code=compile(source,'owned-stdlib-process-preflight','exec')
    import ast
    tree=ast.parse(source)
    assert {node.names[0].name for node in tree.body if type(node) is ast.Import}=={'json','hashlib','multiprocessing','sys','time','types'}
    assert {node.module for node in tree.body if type(node) is ast.ImportFrom}=={'copy'}
    output=subprocess.check_output([sys.executable,'-I','-c',source.decode()],timeout=10)
    value=json.loads(output)
    assert value['start_method'] is None # reading did not set a default
    assert not value['actual_source_actor_or_sink_verified'] and value['fresh_process_observer_required']
    assert 'python_version' in value and not value['fork_inheritance_covers_worker']
