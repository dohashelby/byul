"""Actual owned Linux child/FD/pidfd; no engine, signal or existing data edit.

Only the fixed mount pathname is mapped to an owned tempfile directory. The
actual source bytes, validation, retained-file reader and pidfd path execute.
"""
from copy import deepcopy
import base64
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import types


def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module


def run(receipt_path,output):
    source=Path(__file__).resolve().parents[1]/'src/guard_sglang/native_b'
    process=load('_EXAMPLE_b34_process',source/'process_observation.py')
    reader=load('_EXAMPLE_b34_exit_reader',source/'startup_exit_observation.py')
    assert reader._sha((source/'process_observation.py').read_bytes())==reader.PROCESS_SHA256
    receipt=json.loads(Path(receipt_path).read_bytes());results=[]
    directory_open=reader._directory
    child_source='''import json,os,sys,time
directory=sys.argv[1]
config=json.loads(sys.stdin.buffer.readline());header=config['expected_start']
def row(seq,event,payload,previous):
 return (json.dumps({'seq':seq,'event':event,'payload':payload,'monotonic_ns':time.monotonic_ns(),'previous_sha256':previous},sort_keys=True,separators=(',',':'),ensure_ascii=True)+'\\n').encode()
raw=row(0,'START',header,'0'*64)
fd=os.open(directory+'/'+config['filename'],os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
import hashlib
module=row(1,'MODULE',{'module':'sglang.srt.managers.scheduler','verified':False},hashlib.sha256(raw).hexdigest())
os.write(fd,raw+module);print('ready',flush=True)
command=sys.stdin.buffer.readline().strip()
if command==b'closed':
 os.write(fd,row(2,'END',{'reason':'SEALED'},hashlib.sha256(module).hexdigest()))
os.close(fd)
'''
    for mode in ('closed','unclosed','timeout','missing'):
        with tempfile.TemporaryDirectory(prefix='owned-native-b34-') as temp:
            child=subprocess.Popen([sys.executable,'-I','-S','-c',child_source,temp],
                stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
            released=[]
            try:
                identity=process.inspect_process(child.pid)
                watch=process.prepare_watch_input(identity,version=receipt['version'],environment_sha256='a'*64,
                    target_sha256='b'*64,binding_sha256='c'*64,attempt_sha256='d'*64,timeout_ms=1000 if mode!='timeout' else 10)
                context=identity['source_process_context']
                config={'schema':'guard-sglang-startup-exit-input/1','watch':watch,'session':receipt['session'],
                    'receipt_sha256':reader._sha(reader._canonical(receipt)),'directory':receipt['data_directory'],
                    'filename':f"pid-{context['pid']}-{context['start_ticks']}.jsonl",'expected_start':{
                        'schema':'guard-sglang-native-initialization-events/1','profile':receipt['profile'],
                        'commit':receipt['source_commit_claim'],'session':receipt['session'],
                        'settings_sha256':receipt['assets']['initialization-settings.json']['sha256'],
                        'sensor_sha256':receipt['assets']['guard_initialization_sensor.py']['sha256'],
                        'context':context,'producer_authenticated':False}}
                child.stdin.write(reader._canonical(config)+b'\n');child.stdin.flush()
                assert child.stdout.readline()==b'ready\n'
                real_select=process.select
                class Poll:
                    def __init__(self):self.original=real_select.poll()
                    def register(self,*args):return self.original.register(*args)
                    def poll(self,timeout=0):
                        events=self.original.poll(timeout)
                        if timeout==0 and not events and mode in ('closed','unclosed') and not released:
                            child.stdin.write(mode.encode()+b'\n');child.stdin.flush();released.append(True)
                        return events
                process.select=types.SimpleNamespace(**{**vars(real_select),'poll':Poll})
                # No common source/module replacement. Both overrides are
                # confined to this privately loaded own EXAMPLE module.
                reader.process_dependency=lambda:process
                def owned_mount(path):
                    assert path==config['directory']
                    return directory_open(temp)
                reader._directory=owned_mount
                selected=deepcopy(config)
                if mode=='missing':
                    # Missing expected source generation is a metadata input,
                    # not a change to the file or running child's permissions.
                    expected=selected['watch']['expected']
                    expected['context']={**expected['context'],'start_ticks':expected['context']['start_ticks']+1}
                    expected['source_process_context']={**expected['source_process_context'],'start_ticks':expected['context']['start_ticks']}
                    selected['expected_start']['context']=deepcopy(expected['source_process_context'])
                    c=selected['expected_start']['context'];selected['filename']=f"pid-{c['pid']}-{c['start_ticks']}.jsonl"
                observer_before=process.inspect_process(os.getpid())
                packet=reader.observe(selected)
                observer_after=process.inspect_process(os.getpid())
                process.select=real_select
                if mode in ('closed','unclosed'):
                    assert packet['gaps']==[] and packet['last_stage']=='retained_file_read'
                    assert packet['watch_packet']['pidfd_readable_observed']
                    assert packet['watch_packet']['first_check_not_exited']
                    raw=base64.b64decode(packet['recording_base64'])
                    original=Path(temp,config['filename']).read_bytes()
                    assert raw==original and packet['recording_sha256']==reader._sha(original)
                    assert packet['prefix_bytes']<=len(raw) and reader._sha(raw[:packet['prefix_bytes']])==packet['prefix_sha256']
                    rows=[json.loads(line) for line in raw.splitlines()]
                    assert (rows[-1]['event']=='END')==(mode=='closed')
                    assert not packet['current_actor_binding_after_exit_verified'] and not packet['writer_of_all_bytes_authenticated']
                elif mode=='timeout':
                    assert packet['gaps']==['source_actor_exit_unobserved']
                    raw=base64.b64decode(packet['recording_base64'])
                    assert raw==Path(temp,config['filename']).read_bytes()
                    assert json.loads(raw.splitlines()[-1])['event']!='END'
                else:assert packet['gaps']==['source_actor_identity_unverified'] and packet['watch_packet'] is None
                results.append({'mode':mode,'config':selected,'packet':packet,'input_origin':'EXAMPLE',
                    'observer_before':observer_before,'observer_after':observer_after})
            finally:
                process.select=real_select if 'real_select' in locals() else process.select
                if child.stdin and not child.stdin.closed:
                    if not released:child.stdin.write(b'unclosed\n');child.stdin.flush()
                    child.stdin.close()
                assert child.wait(timeout=3)==0
    report={'schema':'byul-native-b34-linux-owned-exit/1','version':receipt['version'],'python':sys.version.split()[0],
        'source_sha256':reader._sha((source/'startup_exit_observation.py').read_bytes()),'cases':results,
        'fixed_mount_path_fixture_mapping':True,'stdlib_actual_child_fd_and_pidfd':True,'installed_Guard_wheel_test':False,
        'engine_GPU_signal_permission_change':False,'actual_SGLang_writer_or_failure_verified':False}
    Path(output).write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
    print(json.dumps({'version':receipt['version'],'cases':len(results),'python':report['python'],'EXAMPLE_only':True}))


if __name__=='__main__':run(sys.argv[1],sys.argv[2])
