"""Bounded read-only legacy SGLang TP1 trace metadata and writer-FD scan.

No raw event names, arguments, shapes, stacks, prompt or tensor values leave
this reader. Trace activity/correlation metadata is not selected-graph/device
completion, backend cessation or actual durable storage qualification.
"""
import gzip
import hashlib
import io
import json
import math
import os
from pathlib import Path
import re
import stat
import sys
import time
import types
import zlib

PROCESS_SHA256='1c88c6ebf93cdd451c5c17c3145d3181ab5f8f721b748ecc18826923342193b1'
LIMIT_KEYS={'compressed_bytes','json_bytes','trace_events','event_details','fd_entries','threads_per_actor'}


def sha(raw):return hashlib.sha256(raw).hexdigest()
def integer(value,low=0,high=2**63):return type(value) is int and low<=value<high
def digest(value):return type(value) is str and re.fullmatch('[0-9a-f]{64}',value) is not None
def stamp(s):return [s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_gid,s.st_size,s.st_mtime_ns,s.st_ctime_ns,s.st_nlink]
def unique(pairs):
    result=dict(pairs)
    if len(result)!=len(pairs):raise ValueError('SGLANG_TRACE_DUPLICATE_KEY')
    return result


def process_module(raw=None):
    if raw is None:
        path=Path('/guard-lifecycle/guard_sglang_process_observation.py')
        if any(p.is_symlink() for p in (path,*path.parents)):raise ValueError('SGLANG_TRACE_PROCESS_SOURCE_UNVERIFIED')
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        try:
            before=os.fstat(fd)
            if not stat.S_ISREG(before.st_mode) or not 0<before.st_size<=32768:raise ValueError('SGLANG_TRACE_PROCESS_SOURCE_UNVERIFIED')
            raw=os.read(fd,32769)
            if len(raw)!=before.st_size or stamp(before)!=stamp(os.fstat(fd)):raise ValueError('SGLANG_TRACE_PROCESS_SOURCE_UNVERIFIED')
        finally:os.close(fd)
    if type(raw) is not bytes or sha(raw)!=PROCESS_SHA256:raise ValueError('SGLANG_TRACE_PROCESS_SOURCE_UNVERIFIED')
    module=types.ModuleType('_guard_sglang_trace_process_metadata')
    exec(compile(raw,'guard_sglang_process_observation.py','exec',dont_inherit=True,optimize=0),vars(module))
    return module


def validate_input(config,process):
    keys={'schema','version','session','slot','environment_sha256','target_sha256','binding_sha256','attempt_sha256','actors','limits'}
    if (type(config) is not dict or set(config)!=keys or config['schema']!='guard-sglang-trace-metadata-input/1'
            or type(config['version']) is not str or config['version'] not in ('0.5.22','0.5.23')
            or type(config['session']) is not str or re.fullmatch('[0-9a-f]{32}',config['session']) is None
            or type(config['slot']) is not str or config['slot'] not in ('first','next')
            or any(not digest(config[k]) for k in ('environment_sha256','target_sha256','binding_sha256','attempt_sha256'))
            or type(config['actors']) is not list or not 1<=len(config['actors'])<=16
            or type(config['limits']) is not dict or set(config['limits'])!=LIMIT_KEYS):
        raise ValueError('SGLANG_TRACE_INPUT_UNVERIFIED')
    limits=config['limits'];upper={'compressed_bytes':16*1024**2,'json_bytes':64*1024**2,'trace_events':250000,
        'event_details':256,'fd_entries':32768,'threads_per_actor':256}
    if any(not integer(limits[k],1,upper[k]+1) for k in LIMIT_KEYS):raise ValueError('SGLANG_TRACE_LIMIT_UNVERIFIED')
    seen=set()
    for actor in config['actors']:
        identity={'schema':'guard-sglang-current-process-metadata/1','current_generation_stable':True,**actor} if type(actor) is dict else None
        if identity is None:raise ValueError('SGLANG_TRACE_ACTOR_UNVERIFIED')
        checked=process.prepare_watch_input(identity,**{k:config[k] for k in ('version','environment_sha256','target_sha256','binding_sha256','attempt_sha256')},timeout_ms=1)
        if checked['expected']!=actor:raise ValueError('SGLANG_TRACE_ACTOR_UNVERIFIED')
        key=actor['context']['pid'],actor['context']['start_ticks']
        if key in seen:raise ValueError('SGLANG_TRACE_ACTOR_UNVERIFIED')
        seen.add(key)


def trace_event_metadata(raw,limits):
    doc=json.loads(raw,object_pairs_hook=unique,parse_constant=lambda value:(_ for _ in ()).throw(ValueError('SGLANG_TRACE_NONFINITE')))
    if type(doc) is not dict or type(doc.get('traceEvents')) is not list or len(doc['traceEvents'])>limits['trace_events']:
        raise ValueError('SGLANG_TRACE_EVENT_BOUND_OR_FORMAT')
    categories=('kernel','gpu_memcpy','gpu_memset','cuda_runtime','cuda_driver','cpu_op','user_annotation')
    counts={k:0 for k in categories};details=[];eligible=0
    finite=lambda v:type(v) in (int,float) and 0<=v<2**63 and math.isfinite(v)
    for event in doc['traceEvents']:
        if type(event) is not dict or type(event.get('cat')) is not str or event['cat'] not in categories:continue
        category=event['cat'];counts[category]+=1
        if event.get('ph')!='X' or not finite(event.get('ts')) or not finite(event.get('dur')):continue
        if category not in ('kernel','gpu_memcpy','gpu_memset','cuda_runtime','cuda_driver'):continue
        args=event.get('args',{});args=args if type(args) is dict else {}
        runtime='cudaGraphLaunch' if category in ('cuda_runtime','cuda_driver') and event.get('name') in ('cudaGraphLaunch','cudaGraphLaunch_v2') else None
        if category in ('cuda_runtime','cuda_driver') and runtime is None:continue
        eligible+=1
        if len(details)>=limits['event_details']:continue
        details.append({'category':category,'known_runtime_operation':runtime,'ts_us':event['ts'],'duration_us':event['dur'],
            **{k:v if integer(v) else None for k,v in {'correlation':args.get('correlation'),'device':args.get('device'),
                'stream':args.get('stream'),'external_id':args.get('External id'),'pid':event.get('pid'),'tid':event.get('tid')}.items()}})
    joins=[]
    for launch in (e for e in details if e['known_runtime_operation']=='cudaGraphLaunch' and e['correlation'] is not None):
        matching=[e for e in details if e['category'] in ('kernel','gpu_memcpy','gpu_memset') and e['correlation']==launch['correlation']]
        if matching:joins.append({'correlation':launch['correlation'],'gpu_activity_details':len(matching),
            'selected_native_graph_or_request_verified':False})
    base=doc.get('baseTimeNanoseconds')
    return {'json_trace_format_observed':True,'trace_events_total':len(doc['traceEvents']),'known_category_counts':counts,
        'gpu_or_graph_event_total':eligible,'event_details':details,'event_details_omitted':max(0,eligible-len(details)),
        'details_complete':eligible==len(details),'within_trace_launch_activity_correspondences':joins,
        'base_time_nanoseconds_label':base if integer(base) else None,'clock_scope':'unmapped_trace_relative_microseconds',
        'native_monotonic_clock_mapping_verified':False,'selected_graph_replay_completed_verified':False,
        'device_identity_verified':False,'sensitive_event_names_or_arguments_retained':False}


def writer_fds(process,actors,expected_file,limits):
    scanned=0;writers=0;before=[];after=[]
    for actor in actors:
        pid=actor['context']['pid'];initial=process.inspect_process(pid)
        if any(initial[k]!=v for k,v in actor.items()):raise ValueError('SGLANG_TRACE_ACTOR_BEFORE_MISMATCH')
        before.append(initial)
        tasks=sorted(os.listdir(f'/proc/{pid}/task'))
        if not tasks or len(tasks)>limits['threads_per_actor'] or any(not t.isdecimal() for t in tasks):raise ValueError('SGLANG_TRACE_THREAD_BOUND')
        for task in tasks:
            directory=f'/proc/{pid}/task/{task}/fd';names=sorted(os.listdir(directory))
            for name in names:
                scanned+=1
                if scanned>limits['fd_entries'] or not name.isdecimal():raise ValueError('SGLANG_TRACE_DESCRIPTOR_BOUND')
                info=os.stat(directory+'/'+name)
                if (info.st_dev,info.st_ino)!=tuple(expected_file[:2]):continue
                with open(f'/proc/{pid}/task/{task}/fdinfo/{name}','rb') as stream:raw=stream.read(8193)
                if len(raw)>8192:raise ValueError('SGLANG_TRACE_FDINFO_BOUND')
                flags=re.search(rb'^flags:\s*([0-7]+)$',raw,re.MULTILINE)
                if not flags:raise ValueError('SGLANG_TRACE_FD_FLAGS_UNVERIFIED')
                if int(flags.group(1),8)&os.O_ACCMODE in (os.O_WRONLY,os.O_RDWR):writers+=1
            if names!=sorted(os.listdir(directory)):raise ValueError('SGLANG_TRACE_FD_TABLE_CHANGED')
        if tasks!=sorted(os.listdir(f'/proc/{pid}/task')):raise ValueError('SGLANG_TRACE_THREADS_CHANGED')
        final=process.inspect_process(pid)
        if any(final[k]!=v for k,v in actor.items()):raise ValueError('SGLANG_TRACE_ACTOR_AFTER_MISMATCH')
        after.append(final)
    return {'actor_before':before,'actor_after':after,'fd_entries_scanned':scanned,'open_write_descriptor_observations':writers,
        'no_write_fd_in_supplied_current_actor_threads':writers==0,'actor_set_covers_all_possible_writers_verified':False}


def collect_trace_metadata(config,*,root='/guard-profiler-traces',process_source=None):
    process=process_module(process_source);validate_input(config,process)
    output={k:config[k] for k in ('version','session','slot','environment_sha256','target_sha256','binding_sha256','attempt_sha256')}
    output.update(schema='guard-sglang-readonly-trace-metadata/1',started_ns=time.monotonic_ns(),finished_ns=None,
        last_observation_stage='observer_identity',observer_context=None,observer_context_after=None,
        same_observer_executable_before_after=False,trace=None,writer_fds=None,gaps=[],producer_authenticated=False,
        actual_backend_collection_ended_verified=False,actual_trace_finalization_verified=False,gpu_resource_release_verified=False,whole_scope_complete=False)
    parent=directory=fd=None
    observer=None
    try:
        observer=process.inspect_process(os.getpid());output['observer_context']=observer['context']
        output['last_observation_stage']='trace_root'
        root=Path(root)
        if not root.is_absolute() or any(p.is_symlink() for p in (root,*root.parents)):raise ValueError('SGLANG_TRACE_ROOT_UNVERIFIED')
        parent=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW);owner=os.fstat(parent)
        if owner.st_uid!=os.geteuid() or stat.S_IMODE(owner.st_mode)!=0o700:raise ValueError('SGLANG_TRACE_ROOT_UNVERIFIED')
        output['last_observation_stage']='trace_session'
        directory=os.open(config['session'],os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=parent);folder=os.fstat(directory)
        if folder.st_uid!=os.geteuid() or folder.st_mode&0o022:raise ValueError('SGLANG_TRACE_SESSION_UNVERIFIED')
        name='guard-'+config['session']+'-'+config['slot']+'-TP-0.trace.json.gz'
        allowed={'guard-'+config['session']+'-'+slot+'-TP-0.trace.json.gz' for slot in ('first','next')}
        names=os.listdir(directory)
        if any(n not in allowed for n in names) or config['slot']=='first' and len(names)!=1:raise ValueError('SGLANG_TRACE_ENTRIES_UNVERIFIED')
        output['last_observation_stage']='trace_file'
        fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=directory);before=os.fstat(fd)
        if (not stat.S_ISREG(before.st_mode) or before.st_uid!=os.geteuid() or before.st_mode&0o022 or before.st_nlink!=1
                or not 0<before.st_size<=config['limits']['compressed_bytes']):raise ValueError('SGLANG_TRACE_FILE_UNVERIFIED')
        raw=b''
        while len(raw)<=config['limits']['compressed_bytes']:
            block=os.read(fd,min(65536,config['limits']['compressed_bytes']+1-len(raw)))
            if not block:break
            raw+=block
        if len(raw)!=before.st_size:raise ValueError('SGLANG_TRACE_FILE_BOUND')
        output['last_observation_stage']='trace_gzip_json'
        with gzip.GzipFile(fileobj=io.BytesIO(raw)) as stream:expanded=stream.read(config['limits']['json_bytes']+1)
        if len(expanded)>config['limits']['json_bytes']:raise ValueError('SGLANG_TRACE_JSON_BYTE_BOUND')
        metadata=trace_event_metadata(expanded,config['limits'])
        if stamp(before)!=stamp(os.fstat(fd)) or stamp(before)!=stamp(os.stat(name,dir_fd=directory,follow_symlinks=False)):
            raise ValueError('SGLANG_TRACE_PARSE_IDENTITY_CHANGED')
        output['trace']={'identity':stamp(before),'compressed_bytes':len(raw),'compressed_sha256':sha(raw),
            'json_bytes':len(expanded),'json_sha256':sha(expanded),'file_identity_stable_across_parse':True,
            'final_file_identity_verified':False,**metadata}
        output['last_observation_stage']='current_actor_writer_fds'
        descriptors=writer_fds(process,config['actors'],stamp(before),config['limits'])
        output['last_observation_stage']='final_trace_identity'
        if (stamp(before)!=stamp(os.fstat(fd)) or stamp(before)!=stamp(os.stat(name,dir_fd=directory,follow_symlinks=False))
                or stamp(folder)!=stamp(os.stat(config['session'],dir_fd=parent,follow_symlinks=False))
                or stamp(owner)!=stamp(root.stat())):raise ValueError('SGLANG_TRACE_FINAL_IDENTITY_CHANGED')
        output['trace']['final_file_identity_verified']=True
        output['writer_fds']=descriptors
        if not descriptors['no_write_fd_in_supplied_current_actor_threads']:output['gaps'].append('trace_writer_descriptor_still_open')
    except (OSError,ValueError,EOFError,TypeError,RecursionError,zlib.error):output['gaps'].append('trace_'+output['last_observation_stage']+'_unverified')
    finally:
        for opened in (fd,directory,parent):
            if opened is not None:os.close(opened)
        try:
            final_observer=process.inspect_process(os.getpid());output['observer_context_after']=final_observer['context']
            output['same_observer_executable_before_after']=bool(observer and all(observer[k]==final_observer[k]
                for k in ('context','executable_link_sha256','executable_device','executable_inode')))
        except (OSError,ValueError):output['gaps'].append('trace_observer_identity_unverified')
        output['finished_ns']=time.monotonic_ns()
    return output


if __name__=='__main__':
    try:
        raw=sys.stdin.buffer.read(16385)
        if len(raw)>16384:raise ValueError
        print(json.dumps(collect_trace_metadata(json.loads(raw,object_pairs_hook=unique)),sort_keys=True))
    except (OSError,ValueError,TypeError):
        print(json.dumps({'schema':'guard-sglang-readonly-trace-error/1','reason':'input_or_dependency_unverified'}))
