"""Actual same-UID child input completion + kernel pidfd; no engine/signals."""
import importlib.util
from copy import deepcopy
import json
from pathlib import Path
import subprocess
import sys
import types


def run(output):
    update=Path(__file__).resolve().parents[2];source=update/'sglang-extension/src/guard_sglang/native_b/process_observation.py'
    spec=importlib.util.spec_from_file_location('_owned_process_observation',source);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    sys.path.insert(0,str(update/'sglang-extension/src'))
    from guard_sglang.native_b import process_analysis
    results=[]
    for natural_completion in (True,False):
        child=subprocess.Popen([sys.executable,'-I','-S','-c','import sys;sys.stdin.buffer.read(1)'],stdin=subprocess.PIPE,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        try:
            snapshot=module.inspect_process(child.pid)
            config=module.prepare_watch_input(snapshot,version='0.5.23',environment_sha256='a'*64,target_sha256='b'*64,
                binding_sha256='c'*64,attempt_sha256='d'*64,timeout_ms=1000 if natural_completion else 10)
            stale=deepcopy(config)
            stale['expected']['context']['start_ticks']+=1;stale['expected']['source_process_context']['start_ticks']+=1
            rejected=module.watch_process(stale)
            assert rejected['gaps']==['process_before_identity_mismatch'] and not rejected['pidfd_generation_bound']
            assert rejected['last_observation_stage']=='target_identity_before'
            real_select=module.select;released=[]
            class Poll:
                def __init__(self):self.original=real_select.poll()
                def register(self,*args):return self.original.register(*args)
                def poll(self,timeout=0):
                    events=self.original.poll(timeout)
                    if natural_completion and timeout==0 and not events and not released:
                        # Normal own trial input completion, after the actual
                        # kernel initial non-exit poll; never a signal/fault.
                        child.stdin.write(b'1');child.stdin.flush();released.append(True)
                    return events
            module.select=types.SimpleNamespace(**{**vars(real_select),'poll':Poll})
            packet=module.watch_process(config);module.select=real_select
            assert packet['pidfd_generation_bound'] and packet['observer_target_clock_match']
            assert packet['first_check_not_exited'] and not packet['gaps']
            if natural_completion:
                assert packet['pidfd_readable_observed'] and packet['exit_between_monotonic_ns'][0]<=packet['exit_between_monotonic_ns'][1]
            else:assert not packet['pidfd_readable_observed'] and packet['exit_between_monotonic_ns'] is None
            assert not packet['exit_cause_verified'] and packet['exit_status'] is None and not packet['cleanup_or_device_release_verified']
            assert snapshot['source_process_context']['pid']==snapshot['namespace_pid_chain'][-1]
            assert snapshot['host_resources']['peak_scope']=='process_lifetime' and not snapshot['host_resources']['stage_peak_verified']
            recipe=process_analysis.process_watch_contract(config)
            observer_before=module.inspect_process(__import__('os').getpid())['context']
            observer_after=module.inspect_process(__import__('os').getpid())['context']
            projected=recipe['project']({'source_before_sha256':recipe['source_sha256'],'source_after_sha256':recipe['source_sha256'],
                'stdin_sha256':recipe['stdin_sha256'],'binding_before_sha256':'c'*64,'binding_after_sha256':'c'*64,
                'observer_before':observer_before,'observer_after':observer_after,'same_observer_executable_before_after':True,
                'packet':packet,'transport_report':{'capture_complete':True,'collection_gap':False,'cleanup_errors':[]}})
            assert projected['collection_usable'] and projected['pidfd_exit_interval_observed']==natural_completion
            assert not projected['producer_authenticated'] and not projected['whole_scope_complete']
            results.append({'normal_input_completed':natural_completion,'pidfd_readable_observed':packet['pidfd_readable_observed'],
                'generation_bound':packet['pidfd_generation_bound'],'same_clock':packet['observer_target_clock_match'],
                'exit_interval_available':packet['exit_between_monotonic_ns'] is not None,'bound_consumer_usable':projected['collection_usable'],
                'stale_generation_rejected_before_pidfd':True})
        finally:
            if child.stdin and not child.stdin.closed:child.stdin.close()
            assert child.wait(timeout=3)==0
    report={'schema':'byul-native-b-actual-pidfd-direct/1','runtime':sys.version.split()[0],
        'source_sha256':module._sha(source.read_bytes()),'cases':results,'new_engine_or_GPU_execution':False,
        'signals_or_permission_changes':False,'actual_SGLang_process_qualified':False}
    Path(output).write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))


if __name__=='__main__':run(sys.argv[1])
