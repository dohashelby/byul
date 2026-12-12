"""Pinned official tag source bytes/AST and existing reader, not GPU results."""
from pathlib import Path
from copy import deepcopy
import ast,sys
import pytest
from guard.models import sha256_hex
from guard_sglang.native_b import graph_runner_inventory as host,inventory,graph
from guard_sglang.provider import SGLangProvider

ROOT=Path(__file__).resolve().parents[4]
SOURCES=ROOT/'output/sglang-session-workorders-20261204/B/increment-155/source-candidates'


def packet(recipe):
    return {'schema':inventory.INVENTORY_SCHEMA,'packages':{'sglang':[recipe['version']]},
        'sources':[{'path':path,'status':'READ','size':value['size'],'sha256':value['sha256']}
            for path,value in recipe['source_profile']['sources'].items()],
        'runtime_qualified':False,'engine_started':False,'gpu_execution':False,'diagnostics':[]}


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_actual_saved_source_bytes_and_points_match_existing_reader_scope_without_vendor_execution(version):
    before=set(sys.modules)
    recipe = SGLangProvider().evidence_contract("sglang_owned_graph_runner_source_inventory", version)
    expected=recipe['source_profile']['sources'];assert len(expected)==4
    for path,entry in expected.items():
        data=(SOURCES/version/path).read_bytes()
        assert len(data)==entry['size'] and sha256_hex(data)==entry['sha256']
    for point,entry in recipe['candidate_point_sources'].items():
        tree=ast.parse((SOURCES/version/entry['path']).read_bytes());cls,name=point.split('.')
        original=next(f for c in tree.body if isinstance(c,ast.ClassDef) and c.name==cls
            for f in c.body if isinstance(f,ast.FunctionDef) and f.name==name)
        assert sha256_hex(ast.dump(original,include_attributes=False).encode())==entry['ast_sha256']
    tree=ast.parse(recipe['reader_source']);assignments=[node.value for node in tree.body
        if isinstance(node,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='FILES' for t in node.targets)]
    assert ast.literal_eval(assignments[-1])==tuple(path.removeprefix('sglang/') for path in expected)
    assert not any(n=='torch' or n=='sglang' or n.startswith(('torch.','sglang.')) for n in set(sys.modules)-before)
    review=recipe['analyze'](packet(recipe))
    assert review['source_groups']['normal_decode_graph_runner_sources']['source_bytes_match']
    assert not review['runtime_qualified'] and not review['native_observer_admitted'] and not review['gpu_execution']
    assert not recipe['observer_installed'] and not recipe['actual_current_input_copy_dispatch_verified']
    assert not recipe['actual_output_consumption_verified'] and not recipe['actual_device_completion_verified']
    assert not recipe['whole_check_verified']
    # The original backend receipt remains exactly its original three sources.
    assert len(graph.release(version)['sources'])==3


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('damage',['missing','hash','size','version','effect'])
def test_missing_changed_or_wrong_release_installed_source_is_not_admitted(version,damage):
    recipe=host.graph_runner_source_inventory_contract(version);value=packet(recipe)
    if damage=='missing':value['sources'].pop()
    elif damage=='hash':value['sources'][0]['sha256']='0'*64
    elif damage=='size':value['sources'][0]['size']+=1
    elif damage=='version':value['packages']['sglang']=['0.5.22' if version=='0.5.23' else '0.5.23']
    else:value['runtime_qualified']=True
    if damage in ('version','effect'):
        with pytest.raises(ValueError):recipe['analyze'](value)
    else:
        group=recipe['analyze'](value)['source_groups']['normal_decode_graph_runner_sources']
        assert not group['source_bytes_match'] and (group['missing'] or group['mismatched'])


@pytest.mark.parametrize('version',[None,[], '0.5.24'])
def test_unknown_release_does_not_fall_back_to_current_source(version):
    with pytest.raises(ValueError,match='VERSION_UNSUPPORTED'):host.graph_runner_source_inventory_contract(version)
