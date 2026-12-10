"""Actual stdlib preflight -> existing installed sensor ABI; no native load."""
from copy import deepcopy
from pathlib import Path
import types
import pytest
from guard.models import sha256_hex
from guard_sglang.native_b import worker_dependency_preflight as host,worker_dependency_preflight_observation as raw
from guard_sglang.native_b import loaded_dependencies_observation as dependency,sensor,supply
from test_native_b_approved_worker_dependencies import inputs
from guard_sglang.native_b.worker_dependency_batch import prepare_approved_worker_dependencies


def world(version):
    template=prepare_approved_worker_dependencies(**inputs(version))['worker_templates'][0]
    packet=raw.prepare(template)
    envelope={'source_before_sha256':host.SOURCE_SHA256,'source_after_sha256':host.SOURCE_SHA256,
        'template_sha256':sha256_hex(raw.canonical(template)),
        'binding_before_sha256':template['artifact_policy']['binding_sha256'],
        'binding_after_sha256':template['artifact_policy']['binding_sha256'],'packet':packet,
        'transport_report':{'capture_complete':True,'collection_gap':False,'cleanup_errors':[]}}
    return template,envelope


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_actual_preflight_resolves_only_current_actor_and_reaches_existing_source_checked_factory(version):
    template,envelope=world(version);delivered=[]
    result=host.worker_dependency_sensor_inputs(envelope,template=template,dependency_module=dependency,sink=delivered.append)
    assert not result['observer_installed'] and not result['approval_origin_authenticated'] and not result['whole_check_verified']
    assert not delivered
    if not result['preflight']['runtime_input_ready']:
        assert result['sensor_kwargs'] is None and result['preflight']['missing'];return
    kwargs=result['sensor_kwargs'];config=kwargs['worker_dependency_config']
    assert config['artifact_config']['expected_context']==envelope['packet']['actor_before']['context']
    assert config['artifact_config']['expected_context']!=inputs(version)['probe_config']['expected_context']
    base=types.ModuleType('_OWN-existing-base');exec(compile(supply.lifecycle_base(),'owned-base','exec'),vars(base))
    def selected_file(path,pin):
        data=Path(path).read_bytes();assert sha256_hex(data)==pin;return data
    helper=types.SimpleNamespace(_dependency=selected_file)
    callback=sensor.sglang_reuse_b_worker_dependency_probe(kwargs['worker_dependency_module'],
        kwargs['expected_worker_dependency_sha256'],config,kwargs['worker_dependency_sink'],helper,base)
    assert callable(callback) and callback.status=={'attempted':False,'export_callback_returned':False,'gap':None}
    assert not delivered # Factory installation is not a collection or a load.


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('damage',['binding','transport','clock'])
def test_incomplete_preflight_never_supplies_a_parent_or_fallback_install_config(version,damage):
    template,envelope=world(version)
    if damage=='binding':envelope['binding_after_sha256']='0'*64
    elif damage=='transport':envelope['transport_report']['collection_gap']=True
    else:
        p=envelope['packet']
        if p['actor_before'] is not None:p['actor_before']['observed_started_ns']=0
    result=host.worker_dependency_sensor_inputs(envelope,template=template,dependency_module=dependency,sink=lambda raw:None)
    assert result['sensor_kwargs'] is None and not result['runtime_input_ready'] and result['preflight']['missing']


@pytest.mark.parametrize('damage',['module','path','sink','source'])
def test_unknown_source_or_module_is_rejected_before_any_probe_registration(damage):
    template,envelope=world('0.5.23');module=types.ModuleType('_OWN-unknown');module.__file__='OWN-unverified'
    callback=lambda raw:None
    if damage=='module':module=object()
    elif damage=='path':del module.__file__
    elif damage=='sink':callback=None
    else:envelope['source_after_sha256']='0'*64
    with pytest.raises(ValueError):host.worker_dependency_sensor_inputs(envelope,template=template,dependency_module=module,sink=callback)
