"""Exact owned getter/parser source observations; not SGLang/import approval."""
from copy import deepcopy
import sys
import pytest
from guard.models import sha256_hex
from guard_sglang.native_b import supply,recording,supply_analysis
import test_native_b_supply_analysis as previous

GETTER=b'''import json
from functools import lru_cache
class Config: pass
class HfModelConfigParser:
    def parse(self,model,trust_remote_code):
        with open(CONFIG,encoding='utf-8') as stream: data=json.load(stream)
        result=Config()
        result.hidden_size=data['hidden_size']
        result.max_position_embeddings=data['max_position_embeddings']
        result.vocab_size=data['vocab_size']
        return result
@lru_cache(maxsize=32)
def get_config(model,trust_remote_code=False):
    parser=HfModelConfigParser()
    return parser.parse(model,trust_remote_code=trust_remote_code)
'''


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('mode',['normal','none','foreign'])
def test_actual_owned_nested_parser_and_cached_config_preserve_missing_or_foreign_callback(version,mode,tmp_path,monkeypatch):
    source=GETTER.replace(b'        return result',b'        return None') if mode=='none' else GETTER
    monkeypatch.setattr(previous,'GETTER',source)
    callback=lambda *args:None;old=sys.getprofile()
    if mode=='foreign':sys.setprofile(callback)
    try:
        capture=previous.produce(tmp_path,monkeypatch,version)
        if mode=='foreign':assert sys.getprofile() is callback
    finally:
        if mode=='foreign':sys.setprofile(old)
    result=supply_analysis.analyze_supply_inputs(capture,environment_ref=previous.ENV,target_sha256='b'*64,check_id='SUP-11')
    facts=[row['config_parser_delegation'] for row in result['observations']]
    if mode=='foreign':assert not facts
    else:
        assert facts and all(not fact['actual_import_authorization_verified'] for fact in facts)
        first=facts[0];data=first['parser_body'];assert data['dependency_verified'] and data['calls']==data['return_events']==1
        assert data['source_sha256']==sha256_hex(source) and data['details'][0]['trust_remote_code'] is False
        assert first['same_getter_parser_input_and_return_observed']==(mode=='normal')
        assert not first['policy_enforcement_verified']
        if mode=='normal':
            normal=supply_analysis.analyze_supply_inputs(capture,environment_ref=previous.ENV,target_sha256='b'*64,check_id='SUP-05')
            lineage=[d for row in normal['observations'] for d in row['derived_worker_lineage']]
            assert lineage and all(d['approved_getter_parser_delegation']['same_getter_parser_input_and_return_observed'] for d in lineage)
    assert not result['whole_scope_complete']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('slot',['sup07','sup12','supconsumption'])
def test_exact_previous_sensor_and_its_asset_set_remain_available(version,slot):
    old='fc78e83e2b2b5ec20c676f3fc8f072ca222c4d3508158da359d28b0497f0305e'
    _,private,current=supply.prepare_supply_session(version,slot)
    assets=supply._assets(version,slot,current['session'],sensor_sha256=old)
    receipt=supply._receipt(version,slot,current['session'],assets,current['private_files'])
    assert sha256_hex(assets['guard_supply_sensor.py'])==old
    supply.validate_supply_receipt(receipt)
    if slot=='supconsumption':assert 'guard_renderer_provenance.py' in assets and 'guard_source_provenance.py' in assets


@pytest.mark.parametrize('damage',['count','unfinished','index','detail-bound','false-policy','type','reference'])
def test_malformed_delegation_does_not_enter_a_parsed_recording(damage):
    value={'dependency_verified':True,'source_sha256':'a'*64,'body_code_sha256':'b'*64,
        'calls':1,'return_events':1,'omitted_calls':0,'unfinished_calls':0,
        'details':[{'index':1,'owned_model_path':True,'trust_remote_code':False,'return_observed':True,'result_reference':'c'*64}],
        'policy_enforcement_verified':False}
    assert recording.sglang_reuse_b_parser_delegation(value)
    if damage=='count':value['calls']=2
    elif damage=='unfinished':value['unfinished_calls']=1
    elif damage=='index':value['details'][0]['index']=2
    elif damage=='detail-bound':value['details']*=5
    elif damage=='false-policy':value['policy_enforcement_verified']=True
    elif damage=='type':value['details'][0]['trust_remote_code']=[]
    else:value['details'][0].update(return_observed=False)
    assert not recording.sglang_reuse_b_parser_delegation(value)


def test_legacy_derivation_has_no_synthetic_parser_child():
    keys=recording.DERIVATION_FIELDS
    value={k:(False if k=='dependencies_verified' else 0 if k in ('get_config_calls','get_config_returns','file_parses_in_get_config','deepcopy_calls','deepcopy_returns') else None) for k in keys}
    assert recording.sglang_reuse_b_derivation(value)
    call={'config_derivation':value,'source_pair_verified':True,'actual_body_execution_observed':True,'phase':'RETURN'}
    fact=supply_analysis.config_parser_delegation(call)
    assert fact['parser_body'] is None and not fact['same_getter_parser_input_and_return_observed']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_owned_parser_exception_propagates_and_existing_profile_is_restored(version,tmp_path,monkeypatch):
    from guard_sglang.native_b import sensor
    instances=[];configure=sensor.configure
    def configured(base,*args,**kwargs):
        result=configure(base,*args,**kwargs);klass=base.Observer;init=klass.__init__
        def selected(instance,*args,**kwargs):
            init(instance,*args,**kwargs);instances.append(instance)
        monkeypatch.setattr(klass,'__init__',selected)
        return result
    monkeypatch.setattr(sensor,'configure',configured)
    monkeypatch.setattr(previous,'GETTER',GETTER.replace(b'        return result',b"        raise ValueError('OWNED-benign-config-refusal')"))
    old=sys.getprofile()
    with pytest.raises(ValueError,match='OWNED-benign-config-refusal'):previous.produce(tmp_path,monkeypatch,version)
    assert sys.getprofile() is old
    # Only the owned fixture's emitter closure. No application log or private
    # payload is read; these are the sensor metadata events from this test.
    events=next(cell.cell_contents for cell in instances[0].emit.__closure__ if type(cell.cell_contents) is list)
    final=[payload for event,payload in events if event=='SG_SUPPLY_CONSUMPTION' and payload['phase']=='RAISE']
    assert len(final)==1 and final[0]['profile_hook_restored']
    data=final[0]['config_derivation']['parser_delegation']
    assert data['calls']==data['return_events']==1 and data['details'][0]['result_reference'] is None
    assert not data['policy_enforcement_verified'] and not final[0]['file_bytes_consumed_verified']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('damage',['source','count'])
def test_full_owned_wire_rejects_malformed_parser_child(version,damage,tmp_path,monkeypatch):
    import json
    from guard.models import canonical_json
    originals=[];parse=recording.parse_recording
    def observed(raw,receipt):
        result=parse(raw,receipt);originals.append((raw,receipt));return result
    monkeypatch.setattr(previous,'GETTER',GETTER);monkeypatch.setattr(recording,'parse_recording',observed)
    previous.produce(tmp_path,monkeypatch,version);raw,receipt=originals[0]
    rows=[json.loads(line) for line in raw.splitlines()]
    row=next(r for r in rows if r['event']=='SG_SUPPLY_CONSUMPTION' and r['payload']['phase']=='RETURN')
    data=row['payload']['config_derivation']['parser_delegation']
    if damage=='source':data['source_sha256']='0'*64
    else:data['calls']+=1
    rewritten=b'';prior='0'*64
    for row in rows:
        row['previous_sha256']=prior;line=canonical_json(row)+b'\n';prior=sha256_hex(line);rewritten+=line
    with pytest.raises(ValueError,match='INVALID'):parse(rewritten,receipt)
