"""Current exact sensor + separate old pure validator; no engine/native call."""
from pathlib import Path
import os,sys,types
import pytest
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_b import reader_worker_installation as host,reader_worker_install_observation as installer
from guard_sglang.native_b import reader_worker_status,reader_worker,reader_trials,supply,sensor
from guard_sglang.native_b import loaded_dependencies_observation as dependency
from guard_sglang.native_b import worker_dependency_preflight as preflight,worker_dependency_preflight_observation as process
from test_native_b_loaded_dependencies import frame
from test_native_b_live import ENV


def plan(version):
    cfg,_=frame(version);template=preflight.prepare_worker_dependency_template(cfg['artifact_config'],cfg['module_bindings'])
    observed=process.prepare(template)
    runtime=observed['runtime_config'] if observed['runtime_config'] is not None else cfg
    _,_,receipt=supply.prepare_supply_session(version,'sup12')
    values=[reader_trials.READER]
    selected=host.prepare_worker_header_installation(runtime,header_receipt=receipt,environment_ref=ENV,
        expected_extension_sha256='e'*64,expected_package_version='0.5.3',supply_allowed_readers=values,
        policy_values_sha256=sha256_hex(canonical_json({'supply_allowed_readers':values})))
    return selected,runtime,observed


def recipe(config):
    source=Path(sensor.__file__).read_bytes()
    assert sha256_hex(source)=='30924db58a4e06c13911d4ee4fc5fc1099041d0bd881e2e698f704dbd81b9fe4'
    return host.worker_header_existing_sensor_recipe(config,sensor_source=source,sensor_source_sha256=sha256_hex(source))


def invoke(config,runtime,recipe,tmp_path):
    def load(name,source):
        path=tmp_path/name;path.write_bytes(source);module=types.ModuleType('_OWN_'+name[:-3]);module.__file__=str(path)
        exec(compile(source,str(path),'exec',dont_inherit=True,optimize=0),vars(module));return module
    validator=load(recipe['receipt_validator_asset'],recipe['assets'][recipe['receipt_validator_asset']])
    base=load('OWN-original-base.py',supply.lifecycle_base())
    def source(filename,expected):
        value=Path(filename).read_bytes();assert sha256_hex(value)==expected;return value
    records=[];headers=[];statuses=[]
    result=installer.install_current_worker_header(config,runtime,status_module=reader_worker_status,
        status_source=Path(reader_worker_status.__file__).read_bytes(),worker_module=reader_worker,
        worker_source=Path(reader_worker.__file__).read_bytes(),dependency_module=dependency,
        dependency_source=Path(dependency.__file__).read_bytes(),reader_module=reader_trials,sensor_module=validator,
        context_reader=base._context,read_source=source,code_digest=base.code_digest,
        dependency_sink=records.append,header_sink=headers.append,on_status=statuses.append)
    return result,records,headers,statuses


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_current_sensor_stays_unchanged_and_fixed_validator_factory_supplies_existing_ABI(version,tmp_path):
    config,runtime,observed=plan(version);selected=recipe(config);active=sensor.sglang_reuse_b_load_body_receipt
    before=set(sys.modules)
    assert selected['declared_active_sensor_source_sha256']!=selected['receipt_validator_source_sha256']
    assert selected['factory_sensor_module_argument_is_validator_only'] and not selected['active_sensor_replaced_or_reconfigured']
    assert all(sha256_hex(b)==selected['asset_sha256'][n] for n,b in selected['assets'].items())
    if sys.platform!='linux':
        assert observed['runtime_config'] is None and observed['gaps']
        with pytest.raises(ValueError,match='CURRENT_WORKER_UNVERIFIED'):invoke(config,runtime,selected,tmp_path)
    else:
        assert observed['runtime_config'] and not observed['gaps']
        result,records,headers,statuses=invoke(config,runtime,selected,tmp_path)
        assert not result['sensor_installed'] and not result['worker_role_authenticated']
        kwargs=result['sensor_kwargs'];assert kwargs['worker_dependency_config']==runtime
        assert kwargs['worker_dependency_sink'](None) is None and records==[None] and not headers
        import json
        assert json.loads(statuses[0])['header_status']['gap']=='original_dependency_export_type_unverified'
    assert sensor.sglang_reuse_b_load_body_receipt is active
    assert not any(n=='sglang' or n.startswith(('sglang.','torch','safetensors')) for n in set(sys.modules)-before)


@pytest.mark.parametrize('damage',['hash','bytes','unsupported','type','bound'])
def test_unreviewed_or_modified_active_source_is_rejected_before_install(damage):
    config,_,_=plan('0.5.23');source=Path(sensor.__file__).read_bytes();pin=sha256_hex(source)
    if damage=='hash':pin='0'*64
    elif damage=='bytes':source+=b'\n'
    elif damage=='unsupported':source=b'OWN-not-an-approved-sensor';pin=sha256_hex(source)
    elif damage=='type':pin=[]
    else:source=b' '*2097153
    with pytest.raises(ValueError,match='COMPATIBILITY_SOURCE_UNVERIFIED'):
        host.worker_header_existing_sensor_recipe(config,sensor_source=source,sensor_source_sha256=pin)


def test_foreign_status_factory_is_untouched_and_never_invoked(tmp_path,monkeypatch):
    config,runtime,_=plan('0.5.23');selected=recipe(config);called=[]
    def foreign(*args,**kwargs):called.append(True);raise AssertionError('unqualified callback must stay uncalled')
    monkeypatch.setattr(reader_worker_status,'create_status_exporting_header_sink',foreign)
    with pytest.raises(ValueError,match='BODY_UNVERIFIED'):invoke(config,runtime,selected,tmp_path)
    assert not called and reader_worker_status.create_status_exporting_header_sink is foreign


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_original_legacy_recipe_remains_byte_identical_and_is_not_silently_reinterpreted(version):
    config,_,_=plan(version);original=host.worker_header_installation_recipe(config);selected=recipe(config)
    assert original['schema']=='guard-sglang-worker-reader-installation-recipe/1'
    assert original['existing_base_and_sensor_required'][-1]==reader_worker.SENSOR_SOURCE
    assert selected['schema']=='guard-sglang-worker-reader-existing-sensor-recipe/1'
    assert selected['existing_base_and_sensor_required'][-1]==sha256_hex(Path(sensor.__file__).read_bytes())
    assert all(selected['assets'][n]==b for n,b in original['assets'].items())
