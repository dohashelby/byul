"""Actual metadata parser with own EXAMPLE declarations; no plugin is loaded."""
from copy import deepcopy
import hashlib
from importlib import metadata
import json
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace

import pytest

from guard_sglang.native_b import inventory as subject


def contract(version):
    env=SimpleNamespace(engine=SimpleNamespace(name='sglang',version=version),
        model=SimpleNamespace(id=subject.MODEL[0],revision=subject.MODEL[1],inventory_sha256='a'*64))
    return subject.plugin_inventory_contract(env)


def produced(monkeypatch,capsys,version,*,many=False):
    selected=contract(version);profile=selected['source_profile']
    inventory={'schema':'guard-sglang-installed-image-inventory/1','packages':{'sglang':[version]},
        'sources':[{'path':p,'size':v['size'],'sha256':v['sha256'],'status':'READ'} for p,v in profile['sources'].items()],
        'runtime_qualified':False,'engine_started':False,'gpu_execution':False,'diagnostics':[]}
    ep=metadata.EntryPoint(name='EXAMPLE-private-entry',value='EXAMPLE.plugin:load',group='sglang.srt.plugins')
    eps=[ep]*257 if many else [ep,metadata.EntryPoint(name='ignored',value='EXAMPLE:ignored',group='other.group')]
    dist=SimpleNamespace(entry_points=eps,metadata={'Name':'EXAMPLE-dist'},version='EXAMPLE-version')
    monkeypatch.setattr(metadata,'distributions',lambda **kw:iter([dist]))
    monkeypatch.setattr(metadata.EntryPoint,'load',lambda self:pytest.fail('Plugin execution is forbidden'))
    raw=(Path(subject.__file__).with_name('assets')/'plugin_metadata_v1.py.txt').read_bytes()
    before={k for k in sys.modules if k=='sglang' or k.startswith(('sglang.','torch.'))}
    exec(compile(raw,'EXAMPLE-owned-metadata-asset','exec'),{'CHECK':'SUP-10',
        'json':json,'collect':lambda:deepcopy(inventory),'installation_paths':lambda:([],[])})
    assert {k for k in sys.modules if k=='sglang' or k.startswith(('sglang.','torch.'))}==before
    return selected,json.loads(capsys.readouterr().out)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_actual_asset_metadata_reaches_narrow_source_assessment(monkeypatch,capsys,version):
    selected,packet=produced(monkeypatch,capsys,version)
    report=selected['analyze'](packet)
    assert report['source_assessment']['source_groups']['plugin_installation_inventory']['source_bytes_match']
    assert len(report['entry_points'])==1
    assert report['entry_points'][0]['name_sha256']==hashlib.sha256(b'EXAMPLE-private-entry').hexdigest()
    assert 'EXAMPLE-private-entry' not in repr(packet)
    assert report['worker_discovery_verified'] is report['plugin_loaded_verified'] is report['whole_scope_complete'] is False
    assert 'if __name__ == "__main__":' not in selected['reader']
    compile(selected['reader'],'EXAMPLE-plugin-inventory-reader','exec',dont_inherit=True,optimize=0)


def test_metadata_bound_is_not_reported_as_complete_discovery(monkeypatch,capsys):
    selected,packet=produced(monkeypatch,capsys,'0.5.23',many=True)
    report=selected['analyze'](packet)
    assert len(report['entry_points'])==256
    assert report['metadata_diagnostics']==['ENTRY_POINT_BOUND_REACHED','SELECTED_ENTRY_POINT_BOUND_REACHED']
    assert report['whole_scope_complete'] is False


@pytest.mark.parametrize('damage',['worker_claim','group','raw_extra','version','source'])
def test_metadata_identity_claims_and_source_mismatch_are_not_promoted(monkeypatch,capsys,damage):
    selected,packet=produced(monkeypatch,capsys,'0.5.22');value=packet['value']
    if damage=='worker_claim':value['worker_discovery_verified']=True
    elif damage=='group':value['entry_points'][0]['group']=[]
    elif damage=='raw_extra':value['entry_points'][0]['value']='EXAMPLE.raw'
    elif damage=='version':value['source_inventory']['packages']['sglang']=['0.5.23']
    else:
        value['source_inventory']['sources'][0]['sha256']='0'*64
        report=selected['analyze'](packet)
        assert report['source_assessment']['source_groups']['plugin_installation_inventory']['source_bytes_match'] is False
        return
    with pytest.raises(ValueError):selected['analyze'](packet)


@pytest.mark.parametrize('version,commit',[('0.5.22','baa9befa381511cd4d56f83980951e5a45fffc6d'),
    ('0.5.23','297e54fd105e974cdf401e5b4d20253a22c16f90')])
def test_loader_source_candidates_match_preserved_fixed_tag_without_importing(version,commit):
    profile=contract(version)['source_profile']
    cache=Path(__file__).resolve().parents[4]/'output/sglang-source-review-20261130.git'
    for path,expected in profile['sources'].items():
        raw=subprocess.run(['git','--git-dir='+str(cache),'show',commit+':python/'+path],
            capture_output=True,check=True).stdout
        assert len(raw)==expected['size'] and hashlib.sha256(raw).hexdigest()==expected['sha256']
    assert tuple(profile['groups'])==('plugin_installation_inventory',)


def test_metadata_failure_keeps_independently_collected_source_and_hides_error_text(monkeypatch,capsys):
    selected=contract('0.5.23');profile=selected['source_profile']
    inventory={'schema':'guard-sglang-installed-image-inventory/1','packages':{'sglang':['0.5.23']},
        'sources':[{'path':p,'size':v['size'],'sha256':v['sha256'],'status':'READ'} for p,v in profile['sources'].items()],
        'runtime_qualified':False,'engine_started':False,'gpu_execution':False,'diagnostics':[]}
    def unavailable(**kwargs):raise ValueError('EXAMPLE-private-metadata-error')
    monkeypatch.setattr(metadata,'distributions',unavailable)
    raw=(Path(subject.__file__).with_name('assets')/'plugin_metadata_v1.py.txt').read_bytes()
    exec(compile(raw,'EXAMPLE-owned-metadata','exec'),{'json':json,'collect':lambda:deepcopy(inventory),
        'installation_paths':lambda:([],[])})
    packet=json.loads(capsys.readouterr().out);report=selected['analyze'](packet)
    assert report['source_assessment']['source_groups']['plugin_installation_inventory']['source_bytes_match']
    assert report['metadata_diagnostics']==['METADATA_DISCOVERY_UNAVAILABLE'] and report['entry_points']==[]
    assert 'EXAMPLE-private-metadata-error' not in repr(packet)
    assert report['worker_discovery_verified'] is report['whole_scope_complete'] is False
