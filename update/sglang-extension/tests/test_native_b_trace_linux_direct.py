"""Actual own regular gzip file and current child writer-FDs; EXAMPLE trace."""
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile

CHILD='''import gzip,json,pathlib,sys
root=pathlib.Path(sys.argv[1]);session=sys.argv[2];folder=root/session;folder.mkdir(mode=0o755)
path=folder/('guard-'+session+'-first-TP-0.trace.json.gz')
events=[{'cat':'cuda_runtime','ph':'X','name':'cudaGraphLaunch','ts':1,'dur':2,'pid':11,'tid':12,'args':{'correlation':7}},
 {'cat':'kernel','ph':'X','name':'EXAMPLE-private-kernel-name','ts':2,'dur':3,'args':{'correlation':7,'device':0,'stream':2,'private':'EXAMPLE-private'}},
 {'cat':'gpu_memcpy','ph':'X','name':'EXAMPLE-private','ts':3,'dur':4,'args':{'correlation':7,'device':0}},
 {'cat':'cpu_op','name':'EXAMPLE-private','args':{'prompt':'EXAMPLE-private'}}]
with gzip.open(path,'wb') as writer:writer.write(json.dumps({'traceEvents':events,'baseTimeNanoseconds':0}).encode())
held=path.open('ab');print('ready',flush=True)
sys.stdin.readline();held.close();print('closed',flush=True)
sys.stdin.readline()
'''


def run(output):
    update=Path(__file__).resolve().parents[2];sys.path.insert(0,str(update/'sglang-extension/src'))
    from guard_sglang.native_b import trace_observation as reader,process_observation as process,profiler_trace as consumer
    root=Path(tempfile.mkdtemp(prefix='owned-native-b-trace-'));session='a'*32
    helper=(update/'sglang-extension/src/guard_sglang/native_b/process_observation.py').read_bytes()
    child=subprocess.Popen([sys.executable,'-I','-S','-c',CHILD,str(root),session],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True)
    try:
        assert child.stdout.readline().strip()=='ready'
        identity=process.inspect_process(child.pid)
        actor=process.prepare_watch_input(identity,version='0.5.23',environment_sha256='a'*64,target_sha256='b'*64,
            binding_sha256='c'*64,attempt_sha256='d'*64,timeout_ms=1)['expected']
        config={'schema':'guard-sglang-trace-metadata-input/1','version':'0.5.23','session':session,'slot':'first',
            'environment_sha256':'a'*64,'target_sha256':'b'*64,'binding_sha256':'c'*64,'attempt_sha256':'d'*64,'actors':[actor],
            'limits':{'compressed_bytes':1048576,'json_bytes':2097152,'trace_events':1000,'event_details':2,'fd_entries':100,'threads_per_actor':4}}
        recipe=consumer.trace_metadata_contract(config)
        def project(packet):
            return recipe['project']({'source_before_sha256':recipe['source_sha256'],'source_after_sha256':recipe['source_sha256'],
                'process_source_before_sha256':reader.PROCESS_SHA256,'process_source_after_sha256':reader.PROCESS_SHA256,
                'stdin_sha256':recipe['stdin_sha256'],'binding_before_sha256':'c'*64,'binding_after_sha256':'c'*64,
                'observer_before':packet['observer_context'],'observer_after':packet['observer_context_after'],
                'same_observer_executable_before_after':packet['same_observer_executable_before_after'],
                'packet':packet,'transport_report':{'capture_complete':True,'collection_gap':False,'cleanup_errors':[]}})
        open_packet=reader.collect_trace_metadata(config,root=str(root),process_source=helper);open_result=project(open_packet)
        assert open_packet['trace'] and 'trace_writer_descriptor_still_open' in open_packet['gaps']
        assert not open_result['collection_usable'] and open_packet['writer_fds']['open_write_descriptor_observations']>0
        child.stdin.write('close\n');child.stdin.flush();assert child.stdout.readline().strip()=='closed'
        closed_packet=reader.collect_trace_metadata(config,root=str(root),process_source=helper);closed_result=project(closed_packet)
        assert not closed_packet['gaps'] and closed_result['collection_usable']
        metadata=closed_packet['trace'];assert metadata['gpu_or_graph_event_total']==3 and metadata['event_details_omitted']==1
        assert not metadata['details_complete'] and metadata['within_trace_launch_activity_correspondences']
        assert 'EXAMPLE-private' not in repr(closed_result)
        assert not closed_result['actual_trace_finalization_verified'] and not closed_result['selected_graph_replay_completion_verified']
        report={'schema':'byul-native-b-actual-trace-file-direct/1','runtime':sys.version.split()[0],
            'trace_reader_sha256':reader.sha((update/'sglang-extension/src/guard_sglang/native_b/trace_observation.py').read_bytes()),
            'real_open_writer_detected':True,'real_current_actor_no_write_fd_observed_after_close':True,
            'valid_gzip_json_and_stable_file_observed':True,'total_detail_split_preserved':True,'event_names_and_raw_arguments_retained':False,
            'EXAMPLE_trace_not_real_GPU':True,'actual_SGLang_backend_or_device_qualified':False,'new_engine_or_GPU_execution':False,
            'fixture_directory':str(root)}
        Path(output).write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))
    finally:
        if child.stdin and not child.stdin.closed:child.stdin.close()
        assert child.wait(timeout=3)==0


if __name__=='__main__':run(sys.argv[1])
