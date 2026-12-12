"""Explicit Linux CPU direct entrypoint, OWN normal-input child processes.

The native reader and actual procfs/pidfd/FD validation run unchanged. The
fixed mount path alone maps to a new private temporary directory through a
privately loaded reader dependency. No installed SGLang/mount/device claim.
"""
import base64
from copy import deepcopy
import importlib.util
import json,os,pathlib,subprocess,sys,tempfile,threading,time

CHILD=r'''
import hashlib,json,os,sys,time
directory=sys.argv[1];config=json.loads(sys.stdin.buffer.readline())
def event(seq,name,payload,previous):
 return (json.dumps({'seq':seq,'event':name,'payload':payload,'monotonic_ns':time.monotonic_ns(),'previous_sha256':previous},sort_keys=True,separators=(',',':'),ensure_ascii=True)+'\n').encode()
raw=event(0,'START',config['expected_start'],'0'*64)
fd=os.open(directory+'/'+config['filename'],os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
os.write(fd,raw);print('ready',flush=True)
assert sys.stdin.buffer.read(1)==b'1'
os.write(fd,event(1,'END',{'reason':'PROCESS_EXIT'},hashlib.sha256(raw).hexdigest()));os.close(fd)
'''
PARENT=r'''
import json,subprocess,sys
directory=sys.argv[1];source=json.loads(sys.stdin.buffer.readline())
children=[subprocess.Popen([sys.executable,'-I','-S','-c',source,directory],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL) for _ in range(2)]
print('created',flush=True)
configs=json.loads(sys.stdin.buffer.readline())
for child,config in zip(children,configs):
 child.stdin.write(json.dumps(config).encode()+b'\n');child.stdin.flush();assert child.stdout.readline()==b'ready\n'
print('ready',flush=True)
assert sys.stdin.buffer.read(1)==b'1'
for child in children:child.stdin.write(b'1');child.stdin.close()
for child in children:assert child.wait(timeout=5)==0;child.stdout.close()
'''


def run(output):
    if sys.platform!='linux' or not hasattr(os,'pidfd_open'):raise RuntimeError('LINUX_PIDFD_REQUIRED')
    from guard.models import canonical_json,sha256_hex
    from guard_sglang.native_b import process_observation as process,process_tree,process_tree_observation
    from guard_sglang.native_b import armed_exit,termination,worker_exit_cohort
    source=pathlib.Path(__file__).resolve().parents[1]/'src/guard_sglang/native_b/armed_exit_observation.py'
    assert sha256_hex(source.read_bytes())==armed_exit.SOURCE_SHA256
    cases=[]
    for version in ('0.5.22','0.5.23'):
        with tempfile.TemporaryDirectory(prefix='owned-b64-cohort-') as directory:
            assert os.stat(directory).st_mode&0o777==0o700
            parent=subprocess.Popen([sys.executable,'-I','-S','-c',PARENT,directory],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
            threads=[];arms={};packets={};failures=[];lock=threading.Lock();controlled=[]
            try:
                parent.stdin.write(json.dumps(CHILD).encode()+b'\n');parent.stdin.flush();assert parent.stdout.readline()==b'created\n'
                identity=process.inspect_process(parent.pid)
                scope={'environment_sha256':'a'*64,'target_sha256':'b'*64,'binding_sha256':'c'*64,'attempt_sha256':'d'*64}
                config=process_tree.prepare_process_tree_input(identity,version=version,**scope,timeout_ms=1000)
                packet=process_tree_observation.observe(config)
                envelope={'source_before_sha256':process_tree.SOURCE_SHA256,'source_after_sha256':process_tree.SOURCE_SHA256,
                    'stdin_sha256':sha256_hex(canonical_json(config)), 'binding_before_sha256':scope['binding_sha256'],
                    'binding_after_sha256':scope['binding_sha256'],'observer_before':packet['observer_before']['context'],
                    'observer_after':packet['observer_after']['context'],'same_observer_executable_before_after':True,
                    'packet':packet,'transport_report':{'capture_complete':True,'collection_gap':False,'cleanup_errors':[]},'data_origin':'EXAMPLE'}
                tree={'config':config,'envelope':envelope};review=process_tree.project_process_tree(envelope,config=config)
                assert len(review['observed_descendants'])==2 and all(r['eligible_same_parent_snapshot_fact'] for r in review['observed_descendants'])
                selected=[r['identity']['source_process_context'] for r in review['observed_descendants']]
                _,_,receipt=termination.prepare_termination_session(version)
                cohort=worker_exit_cohort.prepare_worker_exit_cohort(tree,selected,receipt,timeout_ms=5000,arm_validity_ms=5000)
                parent.stdin.write(json.dumps([r['config'] for r in cohort['rows']]).encode()+b'\n');parent.stdin.flush()
                assert parent.stdout.readline()==b'ready\n'
                def observe(index):
                    try:
                        spec=importlib.util.spec_from_file_location('_OWN_b64_arm_'+str(index),source)
                        module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
                        original_dependencies=module.dependencies
                        def dependencies(cfg):
                            proc,retained=original_dependencies(cfg);open_directory=retained._directory
                            def private_mount(path):
                                assert path==cfg['directory'];return open_directory(directory)
                            retained._directory=private_mount
                            return proc,retained
                        module.dependencies=dependencies # PRIVATE OWN mount mapping only
                        def emit(arm):
                            raw=module.canonical(arm)+b'\n'
                            filename=os.path.join(directory,'arm-'+str(index)+'.jsonl')
                            fd=os.open(filename,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
                            try:assert os.write(fd,raw)==len(raw);os.fsync(fd)
                            finally:os.close(fd)
                            assert pathlib.Path(filename).read_bytes()==raw
                            with lock:arms[index]=raw
                        result=module.observe(cohort['rows'][index]['config'],emit)
                        with lock:packets[index]=result
                    except BaseException as error:
                        with lock:failures.append(type(error).__name__)
                threads=[threading.Thread(target=observe,args=(i,)) for i in range(2)]
                for thread in threads:thread.start()
                deadline=time.monotonic()+3
                while len(arms)<2 and not failures and time.monotonic()<deadline:time.sleep(.005)
                assert len(arms)==2 and not failures
                def fresh():
                    values=[]
                    for index,row in enumerate(cohort['rows']):
                        arm=json.loads(arms[index]);actor=process.inspect_process(row['config']['watch']['expected']['context']['pid'])
                        observer=process.inspect_process(os.getpid())
                        values.append({'arm_raw':arms[index],'source_before_sha256':armed_exit.SOURCE_SHA256,
                            'source_after_sha256':sha256_hex(source.read_bytes()),'stdin_sha256':row['stdin_sha256'],
                            'binding_now_sha256':scope['binding_sha256'],'actor_now':actor,'observer_now':observer,
                            'checked_at_ns':time.monotonic_ns(),'stream_open':threads[index].is_alive(),
                            'arm_original_preserved':pathlib.Path(directory,'arm-'+str(index)+'.jsonl').read_bytes()==arms[index],
                            'transport_errors':[]})
                    return {'arms':values,'checked_at_ns':time.monotonic_ns(),'binding_now_sha256':scope['binding_sha256']}
                def existing_normal_input():
                    controlled.append(True);parent.stdin.write(b'1');parent.stdin.flush()
                checked=worker_exit_cohort.WorkerExitCohortGate(cohort,tree,receipt).invoke(fresh,existing_normal_input)
                for thread in threads:thread.join(timeout=6)
                assert len(controlled)==1 and not failures and all(not t.is_alive() for t in threads)
                assert len(packets)==2
                finals=[]
                for index,row in enumerate(cohort['rows']):
                    assert not packets[index]['gaps'] and packets[index]['exit_between_monotonic_ns']
                    finals.append({'source_before_sha256':armed_exit.SOURCE_SHA256,'source_after_sha256':sha256_hex(source.read_bytes()),
                        'stdin_sha256':row['stdin_sha256'],'binding_before_sha256':scope['binding_sha256'],'binding_after_sha256':scope['binding_sha256'],
                        'arm_raw':arms[index],'packet':packets[index],'transport_report':{'capture_complete':True,'collection_gap':False,'cleanup_errors':[]},'data_origin':'EXAMPLE'})
                result=worker_exit_cohort.review_worker_exit_cohort(cohort,tree,receipt,finals)
                assert result['selected_exits_all_observed'] and len(result['termination_bundles'])==2
                assert not result['resource_reclamation_verified'] and not result['source_role_or_error_cause_verified']
                cases.append({'version':version,'selected_children':2,'actual_procfs_snapshot':True,'actual_pidfd_before_normal_input':True,
                    'independent_reader_survived_children':True,'both_generation_bound_exit_intervals_observed':True,
                    'source_worker_role_verified':False,'fixed_mount_mapping':'OWN private directory IO substitution',
                    'shutdown_or_device_resource_effect_verified':False,'original_bytes':sum(p['recording_bytes'] for p in packets.values()),
                    'current_group_gate_did_not_authorize_control':checked['execution_authorized'] is False})
            finally:
                # Complete only OWN normal input even after a failed assertion;
                # never signal/kill, mutate existing process or reuse its files.
                if parent.stdin and not parent.stdin.closed:
                    try:parent.stdin.close()
                    except BrokenPipeError:pass
                for thread in threads:thread.join(timeout=6)
                parent.wait(timeout=6);parent.stdout.close()
    report={'schema':'byul-b64-linux-own-cohort-direct/1','runtime':sys.version.split()[0],
        'cases':cases,'actual_SGLang_or_GPU':False,'permission_or_policy_change':False,'raw_payload_recorded':False,
        'whole_check_verified':False}
    target=pathlib.Path(output)
    with target.open('x',encoding='utf8') as stream:json.dump(report,stream,indent=2);stream.write('\n')
    print(json.dumps(report))


if __name__=='__main__':run(sys.argv[1])
