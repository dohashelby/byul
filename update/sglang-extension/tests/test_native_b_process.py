"""Own metadata/input/consumer boundaries, distinct from Linux direct test."""
from copy import deepcopy
import types
import pytest
from guard_sglang.native_b import process_observation as producer,process_analysis as consumer
from test_native_b_live import world,ENV
from test_native_b_initialization import CONTEXT


def world_process():
    identity={'schema':'guard-sglang-current-process-metadata/1','context':CONTEXT,'source_process_context':CONTEXT,
        'namespace_pid_chain':[CONTEXT['pid']],'pid_view':'observer_procfs_namespace',
        'executable_link_sha256':'e'*64,'executable_device':123,'executable_inode':2**63+1,'network_namespace':42,
        'process_state':'S','process_state_before':'S','observed_started_ns':10,'observed_finished_ns':20,
        'current_generation_stable':True,'producer_authenticated':False,'image_source_approved':False,
        'network_flow_attribution_verified':False,'whole_scope_complete':False,
        'host_resources':{'VmRSS_bytes':4096,'VmHWM_bytes':8192,'VmSize_bytes':16384,
            'process_user_ticks':1,'process_system_ticks':2,'ticks_per_second':100,
            'peak_scope':'process_lifetime','stage_peak_verified':False,'actual_gpu_memory_verified':False}}
    config=producer.prepare_watch_input(identity,version='0.5.23',environment_sha256=ENV['sha256'],target_sha256='b'*64,
        binding_sha256='c'*64,attempt_sha256='d'*64,timeout_ms=100)
    recipe=consumer.process_watch_contract(config);observer={**CONTEXT,'pid':CONTEXT['pid']+1}
    packet={k:config[k] for k in ('version','environment_sha256','target_sha256','binding_sha256','attempt_sha256')}
    packet.update(schema='guard-sglang-process-exit-observation/1',observed_identity=identity,pidfd_generation_bound=True,
        last_observation_stage='final_target_identity',
        observer_context=observer,observer_target_clock_match=True,watch_started_ns=1,watch_finished_ns=100,
        first_check_not_exited=True,pidfd_readable_observed=True,exit_between_monotonic_ns=[30,40],
        current_identity_after_watch=None,gaps=[],exact_exit_timestamp_verified=False,exit_status=None,
        exit_cause_verified=False,cleanup_or_device_release_verified=False,producer_authenticated=False,whole_scope_complete=False)
    envelope={'source_before_sha256':recipe['source_sha256'],'source_after_sha256':recipe['source_sha256'],
        'stdin_sha256':recipe['stdin_sha256'],'binding_before_sha256':'c'*64,'binding_after_sha256':'c'*64,
        'observer_before':observer,'observer_after':observer,'same_observer_executable_before_after':True,
        'packet':packet,'transport_report':{'capture_complete':True,'collection_gap':False,'cleanup_errors':[]}}
    return recipe,envelope,config


def test_candidate_generation_and_exit_interval_do_not_establish_cause_cleanup_or_gpu():
    recipe,envelope,_=world_process();result=recipe['project'](envelope)
    assert result['collection_usable'] and result['pidfd_exit_interval_observed']
    assert not result['exit_cause_verified'] and not result['cleanup_or_device_release_verified']
    assert not result['producer_authenticated'] and not result['whole_scope_complete']
    assert result['packet']['observed_identity']['host_resources']['peak_scope']=='process_lifetime'


@pytest.mark.parametrize('damage',['binding','observer','transport','cleanup'])
def test_failed_final_observer_or_transport_preserves_unqualified_packet_only(damage):
    recipe,envelope,_=world_process()
    if damage=='binding':envelope['binding_after_sha256']='0'*64
    elif damage=='observer':envelope['observer_after']={**envelope['observer_after'],'start_ticks':2}
    elif damage=='transport':envelope['transport_report']['collection_gap']=True
    else:envelope['transport_report']['cleanup_errors']=['EXAMPLE-owned-cleanup-unavailable']
    result=recipe['project'](envelope)
    assert not result['collection_usable'] and not result['pidfd_exit_interval_observed'] and result['packet']


@pytest.mark.parametrize('damage',['source','stdin','interval','cause','resource-peak','identity','private-field','clock','schema-shape'])
def test_unverified_source_identity_effect_or_extra_payload_is_rejected(damage):
    recipe,envelope,_=world_process();packet=envelope['packet']
    if damage=='source':envelope['source_before_sha256']='0'*64
    elif damage=='stdin':envelope['stdin_sha256']='0'*64
    elif damage=='interval':packet['exit_between_monotonic_ns']=[0,200]
    elif damage=='cause':packet['exit_cause_verified']=True
    elif damage=='resource-peak':packet['observed_identity']['host_resources']['stage_peak_verified']=True
    elif damage=='identity':packet['observed_identity']['context']={**CONTEXT,'start_ticks':2}
    elif damage=='private-field':packet['observed_identity']['prompt']='EXAMPLE-private'
    elif damage=='clock':packet['observer_context']={**packet['observer_context'],'time_offsets_sha256':'0'*64}
    else:packet['gaps']=[{}]
    with pytest.raises(ValueError,match='UNVERIFIED'):recipe['project'](envelope)


@pytest.mark.parametrize('change',[('timeout_ms',True),('timeout_ms',30001),('version',[]),('attempt_sha256','bad')])
def test_invalid_watch_input_is_not_replaced_with_defaults(change):
    _,_,config=world_process();key,value=change;config[key]=value
    with pytest.raises(ValueError,match='INPUT_UNVERIFIED'):consumer.process_watch_contract(config)


def test_missing_native_pidfd_support_is_explicit_without_inspecting_an_unknown_process(monkeypatch):
    _,_,config=world_process();monkeypatch.setattr(producer,'sys',types.SimpleNamespace(platform='EXAMPLE-unsupported'))
    result=producer.watch_process(config)
    assert result['gaps']==['linux_pidfd_support_unavailable']
    assert not result['pidfd_generation_bound'] and not result['pidfd_readable_observed']


def test_startup_and_independent_exit_keep_same_process_but_not_same_cause(tmp_path,monkeypatch):
    recipe,envelope,_=world_process()
    envelope['packet'].update(watch_finished_ns=100000,exit_between_monotonic_ns=[20000,30000])
    process=recipe['project'](envelope)
    stage_recipe,stage_envelope=world(tmp_path,monkeypatch,'0.5.23')
    startup=stage_recipe['project'](stage_envelope)
    result=consumer.correlate_startup_state(startup,process,environment_ref=ENV,target_sha256='b'*64)
    assert result['same_recorded_worker_context_observed'] and result['pidfd_exit_interval_observed']
    assert result['source_worker_exit_correspondence_observed']
    assert not result['independent_exit_cause_verified'] and not result['stage_peak_or_GPU_release_verified']
    other=deepcopy(process);other['binding_sha256']='0'*64
    with pytest.raises(ValueError,match='BINDING_UNVERIFIED'):
        consumer.correlate_startup_state(startup,other,environment_ref=ENV,target_sha256='b'*64)
