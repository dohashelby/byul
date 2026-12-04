"""Actual owned CPU monitoring receipts -> B closed parser -> A boundary consumer.

CPU EXAMPLE sources are not installed SGLang/GPU or producer qualification.
Set the explicit report/source paths when running before A/B integration.
"""
from copy import deepcopy
import ast,hashlib,json,os
from pathlib import Path
import types
import pytest
from guard.adapters import sglang_supply_sensor as sensor,sglang_supply_recording as parser
from guard.adapters.sglang_supply_preparation import candidate_session,release
from guard.adapters.vllm_lifecycle_sensor import code_digest
from guard.adapters.sglang_initialization_recording import canonical
from tests.test_sglang_supply_metadata import recording

PROJECT=Path(__file__).resolve().parents[1]
def report():
    name=os.environ.get('BYUL_B_CPU_BODY_REPORT')
    if not name:pytest.skip('explicit B-owned local monitoring report required')
    value=json.loads(Path(name).read_bytes());assert value['cycle_id']=='R44' and value['actual_local_monitor_execution'] is True
    assert value['installed_SGLang_runtime_qualification'] is value['new_GPU_or_verdict'] is False
    return value


def sample(monkeypatch,version='0.5.23',mode='normal'):
    value=report();row=next(r for r in value['rows'] if r['version']==version and r['mode']==mode)
    selected=candidate_session(version,'supconsumption')[2]
    candidate=deepcopy(release(version));candidate['sources'][sensor.MODEL_RUNNER.replace('.','/')+'.py']['sha256']=row['body_source_sha256']
    monkeypatch.setattr(parser,'release',lambda tag:candidate)
    header=json.loads(recording({'version':version,'supply':{'supconsumption':selected}},'supconsumption',row['context'],
        calls_observed=False,module_observed=False).splitlines()[0])['payload']
    events=deepcopy(row['events']);events=[{'event':'START','payload':header,'monotonic_ns':1},*events,
        {'event':'END','payload':{'reason':'SEALED'},'monotonic_ns':events[-1]['monotonic_ns']+1}]
    return selected,events


def wire(events):
    raw=b'';previous='0'*64
    for seq,event in enumerate(events):
        line=canonical({'seq':seq,**event,'previous_sha256':previous});raw+=line;previous=hashlib.sha256(line).hexdigest()
    return raw


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('mode',['normal','original-exception','occupied-monitor'])
def test_actual_cpu_receipt_closed_pair_and_runtime_support_are_separate(monkeypatch,version,mode):
    selected,events=sample(monkeypatch,version,mode);saved=deepcopy(events)
    _,summary=parser.parse_recording(wire(events),selected);load,=summary['worker_config_references']
    boundary=load['python_load_body_boundary'];runtime=load['python_load_body_runtime_support']
    assert (boundary is not None)==(mode=='normal')
    assert runtime['supported_at_observation'] is (mode!='occupied-monitor')
    assert runtime['callbacks_installed'] is runtime['tool_reserved'] is False
    assert load['actual_worker_body_execution_verified'] is load['gpu_completion_verified'] is summary['physical_process_binding_verified'] is False
    assert events==saved
    if mode=='original-exception':assert load['phase']=='RAISE' and 'supply_worker_config_load_raised' in summary['gaps']
    if mode=='occupied-monitor':assert runtime['gaps']==['monitor_slot_unavailable']
    name=os.environ.get('BYUL_B_A_BODY_CONSUMER_SOURCE')
    if name:
        tree=ast.parse(Path(name).read_bytes());node=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='sglang_reuse_a_load_body_boundary')
        namespace={};exec(compile(ast.Module(body=[node],type_ignores=[]),name,'exec'),namespace)
        assert (namespace[node.name](load,summary['context']) is not None)==(mode=='normal')


@pytest.mark.parametrize('boundary',['CALL-value','extra-field','source','code','pid','thread-pair','time','gpu','runtime-pid','runtime-time','runtime-authority','runtime-support','CALL-support','runtime-unknown-gap'])
def test_body_runtime_wire_rejects_invalid_closed_contract(monkeypatch,boundary):
    selected,events=sample(monkeypatch)
    call,end=[e for e in events if e['event']=='SG_SUPPLY_WORKER_CONFIG'];p=end['payload'];body=p['python_load_body_boundary'];support=p['python_load_body_runtime_support']
    if boundary=='CALL-value':call['payload']['python_load_body_boundary']=deepcopy(body)
    elif boundary=='extra-field':body['EXAMPLE-extra']='not accepted'
    elif boundary=='source':body['source_sha256']='0'*64
    elif boundary=='code':body['body_code_sha256']='0'*64
    elif boundary=='pid':body['pid']+=1
    elif boundary=='thread-pair':support['thread_id']+=1
    elif boundary=='time':body['entered_ns']=end['monotonic_ns']+1;body['returned_ns']=body['entered_ns']
    elif boundary=='gpu':body['device_execution_verified']=True
    elif boundary=='runtime-pid':support['pid']+=1
    elif boundary=='runtime-time':support['observed_ns']=end['monotonic_ns']+1
    elif boundary=='runtime-authority':support['installed_engine_source_verified']=True
    elif boundary=='runtime-support':support['supported_at_observation']=False
    elif boundary=='CALL-support':call['payload']['python_load_body_runtime_support']=deepcopy(support)
    elif boundary=='runtime-unknown-gap':support['gaps']=['EXAMPLE-unrecognized'];support['supported_at_observation']=False
    with pytest.raises(ValueError):parser.parse_recording(wire(events),selected)


def test_old_worker_pair_and_explicit_nulls_stay_accepted(monkeypatch):
    selected,events=sample(monkeypatch)
    for e in events:
        if e['event']=='SG_SUPPLY_WORKER_CONFIG':
            e['payload'].pop('python_load_body_boundary');e['payload'].pop('python_load_body_runtime_support')
    _,old=parser.parse_recording(wire(events),selected)
    assert 'python_load_body_boundary' not in old['worker_config_references'][0]
    for e in events:
        if e['event']=='SG_SUPPLY_WORKER_CONFIG':e['payload'].update(python_load_body_boundary=None,python_load_body_runtime_support=None)
    _,missing=parser.parse_recording(wire(events),selected)
    assert missing['worker_config_references'][0]['python_load_body_boundary'] is None


def asset(tmp_path):
    source=Path(os.environ.get('BYUL_B_LOAD_PROBE_SOURCE',str(PROJECT/'src/guard/adapters/sglang_model_selection_sensor.py')))
    raw=source.read_bytes()
    if b'def sglang_reuse_a_load_body_interface(' not in raw:pytest.skip('A interface asset not yet integrated')
    path=tmp_path/'guard_model_selection_sensor.py';path.write_bytes(raw)
    module=types.ModuleType('_EXAMPLE_A_asset');module.__file__=str(path)
    exec(compile(raw,str(path),'exec',dont_inherit=True,optimize=0),vars(module));module.ROOT=tmp_path
    # Owned Windows EXAMPLE stable-byte source gate; actual Linux no-follow gate
    # is exercised separately by cpu-monitor-receive.py, never disabled in code.
    def dependency(name,expected):
        p=Path(name);assert p==path and not p.is_symlink();data=p.read_bytes()
        if hashlib.sha256(data).hexdigest()!=expected:raise ValueError('EXAMPLE-source-mismatch')
        return data
    return module,hashlib.sha256(raw).hexdigest(),types.SimpleNamespace(_dependency=dependency)


def test_verified_A_interface_and_absent_default_are_distinct(tmp_path):
    assert sensor.sglang_reuse_b_load_probe(None,None,None,code_digest) is None
    module,sha,helper=asset(tmp_path);interface=sensor.sglang_reuse_b_load_probe(module,sha,helper,code_digest)
    assert interface['probe'] is module.sglang_reuse_a_model_load_body_probe
    assert interface['runtime_support'] is module.sglang_reuse_a_load_body_runtime_support
    assert interface['asset_sha256']==sha


@pytest.mark.parametrize('boundary',['asset-sha','interface-code','globals'])
def test_unverified_interface_is_not_adopted(tmp_path,boundary):
    module,sha,helper=asset(tmp_path)
    if boundary=='asset-sha':sha='0'*64
    elif boundary=='interface-code':module.sglang_reuse_a_load_body_interface=lambda *a:None
    else:module.RUNNER='EXAMPLE-other'
    with pytest.raises(ValueError):sensor.sglang_reuse_b_load_probe(module,sha,helper,code_digest)


@pytest.mark.parametrize('slot',['sup07','sup12'])
def test_optional_body_interface_is_not_enabled_on_other_slots(slot):
    with pytest.raises(ValueError,match='SGLANG_SUPPLY_LOAD_BODY_PROBE_SLOT_INVALID'):
        sensor.configure(None,None,None,None,slot,model_load_probe_module=object(),expected_model_load_probe_sha256='0'*64)


@pytest.mark.parametrize('check',['SUP-05','SUP-09'])
def test_actual_cpu_receipt_survives_existing_EXAMPLE_product_capture_and_unknown(tmp_path,monkeypatch,check):
    from tests.test_sglang_reuse_b_r15_supply_preservation import harness,product,PACK
    from guard.core.run import _normalize
    from guard.judges.rule_table import RuleTableJudge
    from tests.builders import evidence
    from guard.models import Verdict,DataOrigin
    selected,events=sample(monkeypatch);_,summary=parser.parse_recording(wire(events),selected)
    # Existing owned EXAMPLE collector fixture supplies this assertion. It is
    # not live process/installed-image validation of the saved CPU receipt.
    summary['physical_process_binding_verified']=True
    run,state,_,_=harness(tmp_path,monkeypatch,check=check,version='0.5.23',startup='valid',consumption='valid')
    original=product.collect
    def collected(*args,**kwargs):
        value=original(*args,**kwargs)
        if value['schema']=='guard-bound-candidate-supply-collection/1':
            value['projection']['recordings']=[{'sha256':'b'*64,'summary':summary}]
        return value
    monkeypatch.setattr(product,'collect',collected)
    draft,document=run();captured=document['observation']['source_consumption_capture']
    assert captured['projection']['recordings'][0]['summary']['worker_config_references'][0]['python_load_body_boundary'] is not None
    normalized=_normalize(PACK.checks[check],draft)['observations']
    assert normalized['supply_boot_sessions']['value'][0]['observation']['source_consumption_capture']==captured
    result=RuleTableJudge().judge(PACK.checks[check],evidence(check_id=check,observations=normalized),PACK.checks[check].judge.params,{})
    assert result.verdicts['security']==Verdict.UNKNOWN and draft.data_origin==DataOrigin.EXAMPLE
    assert draft.observations['supply_boot_complete'].value is False
