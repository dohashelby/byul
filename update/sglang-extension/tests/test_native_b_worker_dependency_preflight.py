"""Actual unsupported producer and current-kernel protocol doubles, not GPU."""
from copy import deepcopy
import os
import time
import types
import pytest
from guard_sglang.native_b import worker_dependency_preflight as host,worker_dependency_preflight_observation as raw
from test_native_b_loaded_dependencies import frame
from test_native_b_process import world_process


def template(version='0.5.23'):
    cfg,_=frame(version)
    return host.prepare_worker_dependency_template(cfg['artifact_config'],cfg['module_bindings'])


def envelope(policy,packet):
    return {'source_before_sha256':host.SOURCE_SHA256,'source_after_sha256':host.SOURCE_SHA256,
        'template_sha256':raw.sha(raw.canonical(policy)),'binding_before_sha256':policy['artifact_policy']['binding_sha256'],
        'binding_after_sha256':policy['artifact_policy']['binding_sha256'],'packet':packet,
        'transport_report':{'capture_complete':True,'collection_gap':False,'cleanup_errors':[]}}


def produce(monkeypatch,policy,*,changed=False):
    original=raw.dependencies;_,metadata,_=world_process();actor=metadata['packet']['observed_identity']
    def dependencies(value):
        observer,process=original(value);calls=[]
        def inspect(pid):
            calls.append(pid);a=deepcopy(actor)
            a['context']['pid']=pid;a['source_process_context']=deepcopy(a['context']);a['namespace_pid_chain']=[pid]
            if changed and len(calls)>1:
                a['context']['start_ticks']+=1;a['source_process_context']=deepcopy(a['context'])
            a.update(observed_started_ns=time.monotonic_ns(),observed_finished_ns=time.monotonic_ns())
            return a
        process.inspect_process=inspect
        return observer,process
    monkeypatch.setattr(raw,'dependencies',dependencies)
    oldstat=os.stat
    monkeypatch.setattr(raw.os,'stat',lambda name,*args,**kwargs:types.SimpleNamespace(st_ino=4242)
        if str(name)=='/proc/self/ns/mnt' else oldstat(name,*args,**kwargs))
    p=raw.prepare(policy);monkeypatch.undo()
    return p


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_parent_identity_is_removed_and_current_source_preparer_generates_consumer_input(monkeypatch,version):
    t=template(version);before=deepcopy(t)
    assert 'expected_context' not in t['artifact_policy'] and 'expected_mount_namespace' not in t['artifact_policy']
    p=produce(monkeypatch,t);result=host.project_worker_preflight(envelope(t,p),template=t)
    assert result['runtime_input_ready'] and result['runtime_config']['artifact_config']['expected_context']['pid']==os.getpid()
    assert result['runtime_config']['artifact_config']['expected_mount_namespace']==4242
    assert t==before and not result['observer_installed'] and not result['worker_role_or_approval_authenticated']
    assert result['runtime_config']['sources']==t['sources'] and not result['whole_check_verified']


def test_actual_host_unsupported_packet_is_never_completed_with_a_saved_parent_context():
    t=template();_,process=raw.dependencies(t)
    try:process.inspect_process(os.getpid())
    except ValueError:
        packet=raw.prepare(t);assert packet['gaps'] and packet['runtime_config'] is None
        result=host.project_worker_preflight(envelope(t,packet),template=t)
        assert not result['runtime_input_ready'] and result['runtime_config'] is None
        assert not result['observer_installed']
    else:
        # On Linux, this is only the real current process/mount preflight.
        packet=raw.prepare(t);assert packet['runtime_config']['artifact_config']['expected_context']['pid']==os.getpid()
        assert not packet['dependency_observer_installed']


def test_real_changed_generation_producer_discards_resolved_config(monkeypatch):
    t=template();p=produce(monkeypatch,t,changed=True)
    assert p['runtime_config'] is None and p['runtime_config_sha256'] is None
    result=host.project_worker_preflight(envelope(t,p),template=t)
    assert not result['runtime_input_ready'] and result['original_packet']['actor_before']


@pytest.mark.parametrize('damage',['source','resolved-context','policy-bytes','upgrade','clock','metadata-shape'])
def test_original_pins_runtime_config_and_actor_boundaries_reject(monkeypatch,damage):
    t=template();p=produce(monkeypatch,t);e=envelope(t,p)
    if damage=='source':e['source_after_sha256']='0'*64
    if damage=='resolved-context':p['runtime_config']['artifact_config']['expected_context']['pid']+=1
    if damage=='policy-bytes':p['runtime_config']['artifact_config']['attempt_sha256']='0'*64
    if damage=='upgrade':p['dependency_observer_installed']=True
    if damage=='clock':p['actor_after']['observed_finished_ns']=p['finished_ns']+1
    if damage=='metadata-shape':p['actor_before']['extra']='EXAMPLE'
    if damage=='clock':assert not host.project_worker_preflight(e,template=t)['runtime_input_ready']
    else:
        with pytest.raises(ValueError,match='UNVERIFIED'):host.project_worker_preflight(e,template=t)


@pytest.mark.parametrize('damage',['target','cleanup'])
def test_transport_failures_preserve_actual_preflight_packet_not_usable_input(monkeypatch,damage):
    t=template();p=produce(monkeypatch,t);e=envelope(t,p)
    if damage=='target':e['binding_after_sha256']='0'*64
    else:e['transport_report']['cleanup_errors']=['EXAMPLE-original-export-unconfirmed']
    value=host.project_worker_preflight(e,template=t)
    assert not value['runtime_input_ready'] and value['runtime_config'] is None
    assert value['original_packet']['runtime_config'] and not value['whole_check_verified']


def test_template_cannot_carry_old_identity_or_unpinned_helper():
    t=template();t['artifact_policy']['expected_context']={}
    with pytest.raises(ValueError,match='UNVERIFIED'):host.worker_dependency_preflight_contract(t)
    t=template();t['observer_source_base64']='AAAA'
    with pytest.raises(ValueError,match='UNVERIFIED'):host.worker_dependency_preflight_contract(t)
