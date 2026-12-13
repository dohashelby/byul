"""Official metadata producer and fixed native filter contract, EXAMPLE only."""
import ast,json,os,tempfile,subprocess
from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace
from importlib import metadata
from collections.abc import Callable
from typing import Any
import pytest
from guard.models import canonical_json,sha256_hex
from tests.builders import environment
from guard_sglang.native_b import inventory,plugin_trial_inputs as subject


def inputs(monkeypatch,capsys,version='0.5.23'):
    env=environment(engine={'name':'sglang','version':version},model={'id':inventory.MODEL[0],
        'revision':inventory.MODEL[1],'inventory_sha256':'f'*64})
    recipe=inventory.plugin_inventory_contract(env)
    source={'schema':'guard-sglang-installed-image-inventory/1','packages':{'sglang':[version]},
        'sources':[{'path':p,'size':v['size'],'sha256':v['sha256'],'status':'READ'} for p,v in recipe['source_profile']['sources'].items()],
        'runtime_qualified':False,'engine_started':False,'gpu_execution':False,'diagnostics':[]}
    ep1=metadata.EntryPoint(name='OWN-normal',value='OWN.normal:load',group='sglang.srt.plugins')
    ep2=metadata.EntryPoint(name='OWN-refused',value='OWN.refused:load',group='sglang.srt.plugins')
    dist=SimpleNamespace(entry_points=[ep1,ep2],metadata={'Name':'OWN-dist'},version='OWN-version')
    monkeypatch.setattr(metadata,'distributions',lambda **kw:iter([dist]))
    monkeypatch.setattr(metadata.EntryPoint,'load',lambda self:pytest.fail('No actual plugin is executed'))
    raw=Path(inventory.__file__).with_name('assets').joinpath('plugin_metadata_v1.py.txt').read_bytes()
    exec(compile(raw,'OWN-existing-metadata-producer','exec'),{'json':json,'collect':lambda:deepcopy(source),'installation_paths':lambda:([],[])})
    produced=capsys.readouterr().out.encode();packet=json.loads(produced);entry=packet['value']['entry_points'][0]
    scope={k:sha256_hex(k.encode()) for k in subject.SCOPE};scope['environment_sha256']=env.ref().sha256
    approved={k:v for k,v in entry.items() if k!='name_sha256'};approved.update(name=ep1.name,import_source_sha256='e'*64)
    approval={'schema':'guard-sglang-plugin-trial-approval/1','version':version,'data_origin':'EXAMPLE','scope':scope,'approved_entry_points':[approved]}
    args={'approval_raw':canonical_json(approval),'metadata_raw':produced,
        'planned_environment_sha256':sha256_hex(canonical_json({'SGLANG_PLUGINS':ep1.name})),**scope}
    for key in ['approval','metadata']:args[key+'_sha256']=sha256_hex(args[key+'_raw'])
    return env,args,approval,packet


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_actual_default_metadata_bytes_prepare_inputs_without_claiming_execution_or_approval(version,monkeypatch,capsys):
    env,args,_,_=inputs(monkeypatch,capsys,version);assert args['metadata_raw'].endswith(b'\n') and b': ' in args['metadata_raw']
    result=subject.prepare_plugin_trial_inputs(env,**args);receipt=result['receipt']
    assert receipt['ready_for_selected_bootstrap'] and result['launch_environment']=={'SGLANG_PLUGINS':'OWN-normal'}
    assert len(receipt['expected_preimport_name_filtered_entries'])==1
    assert receipt['approved_entry_points'][0]['import_source_sha256']=='e'*64
    assert not receipt['approval_authority_authenticated'] and not receipt['actual_import_hook_or_refusal_verified']
    assert not receipt['whole_check_verified'] and 'OWN-normal' not in result['receipt_raw'].decode()
    assert result['private_originals']['plugin-metadata-original.json']==args['metadata_raw']


@pytest.mark.parametrize('version,commit',[('0.5.22','baa9befa381511cd4d56f83980951e5a45fffc6d'),('0.5.23','297e54fd105e974cdf401e5b4d20253a22c16f90')])
@pytest.mark.parametrize('trial',['normal','explicit_empty'])
def test_fixed_native_function_filters_own_metadata_before_own_load_callback(version,commit,trial,monkeypatch,capsys):
    env,args,approval,_=inputs(monkeypatch,capsys,version)
    if trial=='explicit_empty':
        approval['approved_entry_points']=[];approval['empty_set_representation']={'environment_value':',','meaning':'empty_native_allowed_set'}
        args.update(approval_raw=canonical_json(approval),approval_sha256=sha256_hex(canonical_json(approval)),
            planned_environment_sha256=sha256_hex(canonical_json({'SGLANG_PLUGINS':','})))
    prepared=subject.prepare_plugin_trial_inputs(env,**args)
    cache=Path(__file__).resolve().parents[4]/'output/sglang-source-review-20261130.git'
    source=subprocess.check_output(['git','--git-dir='+str(cache),'show',commit+':python/sglang/srt/plugins/__init__.py'])
    assert sha256_hex(source)==inventory.PLUGIN_SOURCES['sglang/srt/plugins/__init__.py'][1]
    fn=next(n for n in ast.parse(source).body if isinstance(n,ast.FunctionDef) and n.name=='load_plugins_by_group')
    calls=[]
    class OwnMetadata:
        def __init__(self,name):self.name=name;self.value='OWN-only:never-imported';self.dist=SimpleNamespace(name='OWN-dist')
        def load(self):calls.append(self.name);return lambda:None
    entries=[OwnMetadata('OWN-normal'),OwnMetadata('OWN-refused')]
    scope={'Callable':Callable,'Any':Any,'envs':SimpleNamespace(SGLANG_PLUGINS=SimpleNamespace(get=lambda:prepared['launch_environment']['SGLANG_PLUGINS'])),
        'entry_points':lambda **kw:entries,'logger':SimpleNamespace(debug=lambda *a:None,info=lambda *a:None,exception=lambda *a:None)}
    # One exact source function with OWN metadata callbacks, never an imported
    # SGLang engine or installed plugin. This is a CPU contract calibration.
    exec(compile(ast.Module(body=[fn],type_ignores=[]),'OWN-fixed-plugin-function','exec'),scope)
    selected=scope['load_plugins_by_group']('sglang.srt.plugins')
    assert calls==(['OWN-normal'] if trial=='normal' else []) and set(selected)==({'OWN-normal'} if trial=='normal' else set())
    assert prepared['receipt']['normal_positive_plugin_control_available'] is (trial=='normal')


@pytest.mark.parametrize('damage',['approval-pin','scope','version','comma','duplicate','identity','plan'])
def test_wrong_original_selection_or_unrepresentable_approved_input_is_rejected(damage,monkeypatch,capsys):
    env,args,approval,_=inputs(monkeypatch,capsys)
    if damage=='approval-pin':args['approval_sha256']='0'*64
    elif damage=='plan':args['planned_environment_sha256']='0'*64
    else:
        if damage=='scope':approval['scope']['attempt_sha256']='0'*64
        elif damage=='version':approval['version']='0.5.22'
        elif damage=='comma':approval['approved_entry_points'][0]['name']='OWN-normal,OWN-refused'
        elif damage=='duplicate':approval['approved_entry_points']*=2
        else:approval['approved_entry_points'][0]['import_source_sha256']=[]
        args.update(approval_raw=canonical_json(approval),approval_sha256=sha256_hex(canonical_json(approval)))
    with pytest.raises(ValueError):subject.prepare_plugin_trial_inputs(env,**args)


@pytest.mark.parametrize('damage',['diagnostics','missing','source','name-collision','group-collision','duplicate-installed'])
def test_real_metadata_scope_gaps_or_native_name_ambiguity_block_execution_input(damage,monkeypatch,capsys):
    env,args,_,packet=inputs(monkeypatch,capsys);v=packet['value']
    if damage=='diagnostics':v['diagnostics']=['DISTRIBUTION_BOUND_REACHED']
    elif damage=='missing':v['entry_points']=v['entry_points'][1:]
    elif damage=='source':v['source_inventory']['sources'][0]['sha256']='0'*64
    else:
        ep=deepcopy(v['entry_points'][0])
        if damage=='name-collision':ep['distribution_name_sha256']='0'*64
        elif damage=='group-collision':ep['group']='sglang.srt.platforms'
        v['entry_points'].append(ep)
    args.update(metadata_raw=canonical_json(packet),metadata_sha256=sha256_hex(canonical_json(packet)))
    result=subject.prepare_plugin_trial_inputs(env,**args)
    assert result['launch_environment'] is None and result['receipt']['input_blockers']
    assert not result['receipt']['ready_for_selected_bootstrap'] and not result['receipt']['whole_check_verified']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_empty_allowlist_is_not_replaced_with_native_unrestricted_value_or_fake_name(version,monkeypatch,capsys):
    env,args,approval,_=inputs(monkeypatch,capsys,version);approval['approved_entry_points']=[]
    args.update(approval_raw=canonical_json(approval),approval_sha256=sha256_hex(canonical_json(approval)))
    result=subject.prepare_plugin_trial_inputs(env,**args)
    assert result['launch_environment'] is None and result['receipt']['launch_environment_sha256'] is None
    assert 'empty_approved_set_requires_explicit_approved_nonempty_native_representation' in result['receipt']['input_blockers']


@pytest.mark.parametrize('damage',['unexpected-value','plan-mismatch','nonempty-approval'])
def test_explicit_empty_representation_cannot_be_inferred_or_override_the_selected_plan(damage,monkeypatch,capsys):
    env,args,approval,_=inputs(monkeypatch,capsys)
    if damage!='nonempty-approval':approval['approved_entry_points']=[]
    approval['empty_set_representation']={'environment_value':'' if damage=='unexpected-value' else ',', 'meaning':'empty_native_allowed_set'}
    args.update(approval_raw=canonical_json(approval),approval_sha256=sha256_hex(canonical_json(approval)))
    with pytest.raises(ValueError):subject.prepare_plugin_trial_inputs(env,**args)


def test_approved_supply_bytes_and_version_are_validated_but_not_measured(monkeypatch,capsys):
    env,args,approval,packet=inputs(monkeypatch,capsys)
    entry=packet['value']['entry_points'][0]
    approval['approved_supply_files']=[{'entrypoint_value_sha256':entry['value_sha256'],
        'distribution_version_sha256':entry['distribution_version_sha256'],
        'module_sha256':'d'*64,'module_bytes':10}]
    args.update(approval_raw=canonical_json(approval),approval_sha256=sha256_hex(canonical_json(approval)))
    receipt=subject.prepare_plugin_trial_inputs(env,**args)['receipt']
    assert receipt['approved_supply_files']==approval['approved_supply_files']
    assert not receipt['actual_entrypoint_module_bytes_verified']
    assert not receipt['actual_import_hook_or_refusal_verified'] and not receipt['whole_check_verified']
    approval['approved_supply_files'][0]['entrypoint_value_sha256']='0'*64
    args.update(approval_raw=canonical_json(approval),approval_sha256=sha256_hex(canonical_json(approval)))
    with pytest.raises(ValueError):subject.prepare_plugin_trial_inputs(env,**args)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_existing_private_writer_preserves_originals_without_persisting_launch_controls(version,monkeypatch,capsys):
    env,args,_,_=inputs(monkeypatch,capsys,version)
    with tempfile.TemporaryDirectory(prefix='owned-b127-') as directory:
        path=Path(directory)/'bundle'
        if os.name!='posix':
            with pytest.raises(ValueError,match='PRIVATE_OUTPUT_REQUIRES_POSIX'):subject.write_plugin_trial_inputs(env,directory=path,**args)
            return
        result=subject.write_plugin_trial_inputs(env,directory=path,**args)
        assert result['ready_for_selected_bootstrap'] and (path/'plugin-metadata-original.json').read_bytes()==args['metadata_raw']
        assert set(p.name for p in path.iterdir())=={'plugin-trial-input-receipt.json','plugin-approval-original.json','plugin-metadata-original.json'}
        assert (path/'plugin-approval-original.json').stat().st_mode&0o777==0o600
