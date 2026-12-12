"""Actual private observer and loaded-extension metadata; no engine import."""
from copy import deepcopy
import hashlib
import importlib.machinery
import json
from pathlib import Path
import sys
import types

import pytest

from guard.models import canonical_json
from guard_sglang.native_b import sensor,recording,supply
from test_native_b_initialization import CONTEXT


def produced(tmp_path,monkeypatch,*,enabled):
    assets,private,receipt=supply.prepare_supply_session('0.5.23','sup12')
    filename=Path(__import__('guard.adapters',fromlist=['__file__']).__file__).parent/'vllm_lifecycle_sensor.py'
    base=types.ModuleType('_EXAMPLE_reader_dependency_base');base.__file__=str(filename)
    exec(compile(assets['guard_lifecycle_base.py'],str(filename),'exec',dont_inherit=True,optimize=0),vars(base))
    helper=types.ModuleType('_EXAMPLE_reader_dependency_helper');helper.__file__='EXAMPLE-helper.py'
    exec(compile(assets['guard_request_identity_sensor.py'],helper.__file__,'exec',dont_inherit=True,optimize=0),vars(helper))
    row=deepcopy(supply.release('0.5.23'))
    sensor.configure(base,row,private['sup12-supply-key.json'],helper,'sup12',reader_dependency_inventory=enabled)
    observer=base.Observer({'session':receipt['session']},'a'*64);events=[];observer.emit=lambda e,p:events.append((e,p))
    class Reader:
        def __init__(self,path):pass
        def __enter__(self):return self
        def __exit__(self,*args):return None
    dependency=types.ModuleType('safetensors');dependency.safe_open=Reader
    proxy=types.SimpleNamespace(**vars(sys));proxy.modules={**sys.modules,'safetensors':dependency}
    monkeypatch.setattr(sensor,'sys',proxy) # Private module namespace; global sys.modules is untouched.
    before=set(sys.modules)
    def load(name,raw,**values):
        path=tmp_path/(name.rsplit('.',1)[-1]+'.py');path.write_bytes(raw)
        base.SOURCE_SHA[name]=hashlib.sha256(raw).hexdigest()
        row['sources'][name.replace('.','/')+'.py']['sha256']=base.SOURCE_SHA[name]
        module=types.ModuleType(name);vars(module).update(values)
        base.CheckedLoader(name,importlib.machinery.SourceFileLoader(name,str(path)),observer).exec_module(module)
        return module
    weights=load(sensor.WEIGHTS,b'def read():\n    with safe_open("/models/EXAMPLE") as reader:return reader\n',safe_open=Reader)
    model=load(sensor.MODEL_RUNNER,b'class ModelRunner:\n    def load_model(self):return READ()\n',READ=weights.read)
    result=model.ModelRunner().load_model();assert type(result) is Reader
    assert set(sys.modules)==before
    monkeypatch.setattr(recording,'release',lambda version:row)
    header={'schema':sensor.SCHEMA,'profile':sensor.PROFILE,'commit':row['source_commit'],
        'session':receipt['session'],'settings_sha256':receipt['assets']['sup12-supply-settings.json']['sha256'],
        'sensor_sha256':receipt['assets']['guard_supply_sensor.py']['sha256'],'context':CONTEXT,
        'producer_authenticated':False,'supply_slot':'sup12','key_sha256':receipt['private_files']['sup12-supply-key.json']['sha256'],
        'catalog_sha256':sensor.CATALOG_SHA256}
    return receipt,[('START',header),*events,('END',{'reason':'SEALED'})]


def wire(events):
    raw=b'';previous='0'*64
    for seq,(event,payload) in enumerate(events):
        line=canonical_json({'seq':seq,'event':event,'monotonic_ns':1000+seq,'previous_sha256':previous,'payload':payload})+b'\n'
        raw+=line;previous=hashlib.sha256(line).hexdigest()
    return raw


@pytest.mark.parametrize('enabled',[False,True])
def test_optional_real_producer_shape_reaches_parser_and_preserves_default(tmp_path,monkeypatch,enabled):
    receipt,events=produced(tmp_path,monkeypatch,enabled=enabled)
    _,summary=recording.parse_recording(wire(events),receipt)
    row,=summary['reader_scopes']
    assert ('reader_native_dependency' in row) is enabled
    if enabled:
        dependency=row['reader_native_dependency']
        assert dependency['status'] in ('unsupported_runtime','module_or_export_unverified')
        assert dependency['native_dependency_source_verified'] is dependency['file_content_consumed_verified'] is False
    assert row['phase']=='RETURN' and row['source_pair_verified']
    assert summary['whole_scope_complete'] is False


@pytest.mark.parametrize('damage',['status','module','gpu','content','source_claim','elapsed','size','mapped_without_file'])
def test_wire_dependency_claims_are_closed_and_never_promoted(tmp_path,monkeypatch,damage):
    receipt,events=produced(tmp_path,monkeypatch,enabled=True)
    p=next(p['reader_native_dependency'] for e,p in events if e=='SG_SUPPLY_READER_SCOPE' and p['phase']=='RETURN')
    if damage=='status':p['status']=[]
    elif damage=='module':p['dependency_module']=[]
    elif damage=='gpu':p['gpu_completion_verified']=True
    elif damage=='content':p['file_content_consumed_verified']=True
    elif damage=='source_claim':p['native_dependency_source_verified']=True
    elif damage=='elapsed':p['observation_elapsed_ns']=-1
    elif damage=='size':p['read_bytes']=16*1024**2+1
    else:p['status']='mapped_extension_observed'
    with pytest.raises(ValueError,match='SGLANG_READER_SCOPE_INVALID'):
        recording.parse_recording(wire(events),receipt)


def test_preserved_prior_native_receipt_selects_exact_original_sensor_bytes():
    p=Path(__file__).resolve().parents[4]/'output/sglang-session-workorders-20261204/B/increment-04/prior-native-receipt.json'
    if not p.exists():pytest.skip('Explicit preserved prior native preparation receipt required for archived-input regression')
    original=p.read_bytes();receipt=json.loads(original)
    assets=supply.validate_supply_receipt(receipt)
    assert hashlib.sha256(assets['guard_supply_sensor.py']).hexdigest()=='bc6fcc0170886d837919566914267ee16ab3e5e92904ddcbf08e7427e77f6de3'
    assert assets['guard_supply_sensor.py']!=supply.prepare_supply_session('0.5.23','sup12')[0]['guard_supply_sensor.py']
    assert p.read_bytes()==original
    broken=deepcopy(receipt);broken['assets']['guard_supply_sensor.py']['sha256']='0'*64
    with pytest.raises(ValueError,match='SESSION_UNVERIFIED'):supply.validate_supply_receipt(broken)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_known_prior_sensor_variant_is_available_without_rewriting_its_metadata(version):
    _,_,prepared=supply.prepare_supply_session(version,'sup12')
    assets=supply._assets(version,'sup12',prepared['session'],
        sensor_sha256='bc6fcc0170886d837919566914267ee16ab3e5e92904ddcbf08e7427e77f6de3')
    prior=supply._receipt(version,'sup12',prepared['session'],assets,prepared['private_files'])
    before=canonical_json(prior)
    assert supply.validate_supply_receipt(prior)==assets
    assert canonical_json(prior)==before
    assert prior['assets']['guard_supply_sensor.py']['sha256']!=prepared['assets']['guard_supply_sensor.py']['sha256']


def test_dependency_monitor_is_restricted_to_sup12():
    with pytest.raises(ValueError,match='READER_DEPENDENCY_SLOT_INVALID'):
        sensor.configure(None,None,None,None,'supconsumption',reader_dependency_inventory=True)
