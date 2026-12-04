"""Explicit approved files and current actor executable mappings, no imports.

Hashes complete selected file bytes under explicit budgets. Never substitutes
RECORD hashes, prefixes, file presence or a mapping for content consumption.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import time
import types

INSTALLATION_SHA256='d3918f2553dea438169303b53990b697c4ad8f791d2c818ebf9de7685e336b37'


def sha(raw):return hashlib.sha256(raw).hexdigest()
def digest(v):return type(v) is str and re.fullmatch('[0-9a-f]{64}',v) is not None
def integer(v,low=0,high=2**63):return type(v) is int and low<=v<=high


def installation_module(raw=None):
    if raw is None:
        path=Path('/guard-lifecycle/guard_sglang_installation_observation.py')
        if any(p.is_symlink() for p in (path,*path.parents)):raise ValueError('ARTIFACT_INSTALLATION_HELPER_UNVERIFIED')
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        with os.fdopen(fd,'rb') as stream:
            before=os.fstat(stream.fileno());raw=stream.read(65537);after=os.fstat(stream.fileno())
            if not stat.S_ISREG(before.st_mode) or (before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns)!=(after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns):
                raise ValueError('ARTIFACT_INSTALLATION_HELPER_UNVERIFIED')
    if type(raw) is not bytes or sha(raw)!=INSTALLATION_SHA256:raise ValueError('ARTIFACT_INSTALLATION_HELPER_UNVERIFIED')
    module=types.ModuleType('_guard_sglang_artifact_installation')
    exec(compile(raw,'guard_sglang_installation_observation.py','exec',dont_inherit=True,optimize=0),vars(module))
    return module


def validate_input(c):
    fields={'schema','version','environment_sha256','target_sha256','binding_sha256','attempt_sha256','input_kind',
        'expected_context','expected_mount_namespace','image_proof_sha256','roots','artifacts','total_file_bytes'}
    if (type(c) is not dict or set(c)!=fields or c['schema']!='guard-sglang-selected-artifact-input/1'
            or type(c['version']) is not str or c['version'] not in ('0.5.22','0.5.23')
            or type(c['input_kind']) is not str or c['input_kind'] not in ('FIELD','EXAMPLE')
            or any(not digest(c[k]) for k in ('environment_sha256','target_sha256','binding_sha256','attempt_sha256','image_proof_sha256'))
            or type(c['expected_context']) is not dict or not integer(c['expected_mount_namespace'],1)
            or type(c['roots']) is not dict or not 1<=len(c['roots'])<=8 or type(c['artifacts']) is not list or not 1<=len(c['artifacts'])<=64
            or not integer(c['total_file_bytes'],1,2147483648)):
        raise ValueError('ARTIFACT_INPUT_UNVERIFIED')
    for key,path in c['roots'].items():
        if (type(key) is not str or re.fullmatch('[A-Za-z0-9_-]{1,64}',key) is None or type(path) is not str
                or not 0<len(path)<=2048 or not path.startswith('/') or '\0' in path
                or any(v in ('','.','..') for v in path.split('/')[1:])):raise ValueError('ARTIFACT_ROOT_INPUT_UNVERIFIED')
    seen=set()
    for row in c['artifacts']:
        if (type(row) is not dict or set(row)!={'root','relative','role','sha256','max_bytes','require_executable_mapping'}
                or type(row['root']) is not str or row['root'] not in c['roots'] or type(row['relative']) is not str
                or not 0<len(row['relative'])<=1024 or row['relative'].startswith('/') or '\\' in row['relative'] or '\0' in row['relative']
                or any(p in ('','.','..') for p in row['relative'].split('/'))
                or type(row['role']) is not str or row['role'] not in ('entrypoint','source','native_dependency','path_configuration')
                or not digest(row['sha256']) or not integer(row['max_bytes'],1,1073741824)
                or type(row['require_executable_mapping']) is not bool
                or row['require_executable_mapping'] and row['role']!='native_dependency'
                or (row['root'],row['relative']) in seen):raise ValueError('ARTIFACT_SELECTION_UNVERIFIED')
        seen.add((row['root'],row['relative']))


def mappings(raw):
    if type(raw) is not bytes or not 0<len(raw)<=4194304 or not raw.endswith(b'\n'):raise ValueError('ACTOR_MAPS_BYTE_BOUND_OR_FORMAT')
    result={}
    for line in raw.splitlines():
        parts=line.split(None,5)
        if len(parts)<5 or len(parts[1])!=4:raise ValueError('ACTOR_MAPS_FORMAT_UNVERIFIED')
        if b'x' not in parts[1] or parts[4]==b'0':continue
        major,minor=parts[3].split(b':',1);key=(int(major,16),int(minor,16),int(parts[4]))
        item=result.setdefault(key,{'segments':0,'path_sha256':sha(parts[5] if len(parts)>5 else b''),
            'deleted_path_observed':len(parts)>5 and parts[5].endswith(b' (deleted)')})
        item['segments']+=1
        if len(result)>8192:raise ValueError('ACTOR_MAPS_ENTRY_BOUND')
    return result


def hash_artifact(path,expected,budget,helper):
    path=Path(path)
    if any(p.is_symlink() for p in (path,*path.parents)):raise ValueError('SELECTED_ARTIFACT_SYMLINK')
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as stream:
        before=os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode) or before.st_nlink!=1:raise ValueError('SELECTED_ARTIFACT_TYPE_OR_LINK_UNVERIFIED')
        if before.st_size>expected['max_bytes']:raise ValueError('SELECTED_ARTIFACT_FILE_BUDGET_EXCEEDED')
        if before.st_size>budget[0]:raise ValueError('SELECTED_ARTIFACT_TOTAL_BUDGET_EXCEEDED')
        hashed=hashlib.sha256();read=0;prefix=b''
        while read<=before.st_size:
            block=stream.read(min(65536,before.st_size+1-read))
            if not block:break
            if not prefix:prefix=block[:4]
            read+=len(block);budget[0]-=len(block);hashed.update(block)
        after=os.fstat(stream.fileno())
    if (read!=before.st_size or helper.stamp(before)!=helper.stamp(after)
            or helper.stamp(before)!=helper.stamp(path.stat(follow_symlinks=False))):raise ValueError('SELECTED_ARTIFACT_CHANGED')
    return {'identity':helper.stamp(before),'bytes_hashed':read,'sha256':hashed.hexdigest(),
        'complete_file_hashed':True,'elf_magic_observed':prefix==b'\x7fELF','group_or_other_writable':bool(before.st_mode&0o022)}


def collect_artifacts(config,*,installation_source=None,process_source=None):
    validate_input(config);helper=installation_module(installation_source);process=helper.process_module(process_source)
    if not process._context(config['expected_context']):raise ValueError('ARTIFACT_ACTOR_INPUT_UNVERIFIED')
    result={k:config[k] for k in ('version','environment_sha256','target_sha256','binding_sha256','attempt_sha256','image_proof_sha256','input_kind')}
    result.update(schema='guard-sglang-selected-artifact-observation/1',started_ns=time.monotonic_ns(),finished_ns=None,
        actor_before=None,actor_after=None,mount_namespace=None,maps_before_sha256=None,maps_after_sha256=None,last_observation_stage='actor_before',
        artifacts=[],gaps=[],selected_files_complete=False,all_selected_declared_digests_match=False,
        unselected_executable_file_count=None,unselected_executable_files=[],unselected_executable_details_omitted=0,
        actual_entrypoint_execution_verified=False,actual_native_calls_or_content_consumption_verified=False,
        whole_dependency_scope_verified=False,image_proof_authenticated=False,producer_authenticated=False,whole_scope_complete=False)
    budget=[config['total_file_bytes']]
    def gap(v):
        if v not in result['gaps']:result['gaps'].append(v)
    def maps(pid):
        fd=os.open(f'/proc/{pid}/maps',os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        with os.fdopen(fd,'rb') as stream:raw=stream.read(4194305)
        return raw,mappings(raw)
    def ns(pid):return os.stat(f'/proc/{pid}/ns/mnt').st_ino
    try:
        pid=config['expected_context']['pid'];actor=process.inspect_process(pid)
        if actor['context']!=config['expected_context']:raise ValueError('ARTIFACT_CURRENT_ACTOR_MISMATCH')
        result['actor_before']=actor['context'];namespace=ns(pid);result['mount_namespace']=namespace
        if namespace!=config['expected_mount_namespace'] or ns(os.getpid())!=namespace:raise ValueError('ARTIFACT_MOUNT_NAMESPACE_MISMATCH')
        result['last_observation_stage']='maps_before';raw,before=maps(pid);result['maps_before_sha256']=sha(raw)
        result['last_observation_stage']='selected_files'
        for selected in config['artifacts']:
            path=Path(config['roots'][selected['root']])/selected['relative']
            record={'root':selected['root'],'relative_sha256':sha(selected['relative'].encode()),'role':selected['role'],
                'file':None,'declared_digest_matches':False,'executable_segments_before':0,'executable_segments_after':0,
                'mapped_through_collection':False,'gap':None}
            try:
                info=hash_artifact(path,selected,budget,helper);record['file']=info
                record['declared_digest_matches']=info['sha256']==selected['sha256']
                key=(os.major(info['identity'][0]),os.minor(info['identity'][0]),info['identity'][1])
                record['executable_segments_before']=before.get(key,{}).get('segments',0)
            except (OSError,ValueError) as error:
                reason=error.args[0] if type(error) is ValueError and len(error.args)==1 else None
                allowed={'SELECTED_ARTIFACT_SYMLINK','SELECTED_ARTIFACT_TYPE_OR_LINK_UNVERIFIED','SELECTED_ARTIFACT_FILE_BUDGET_EXCEEDED',
                    'SELECTED_ARTIFACT_TOTAL_BUDGET_EXCEEDED','SELECTED_ARTIFACT_CHANGED'}
                record['gap']=reason if type(reason) is str and reason in allowed else 'SELECTED_ARTIFACT_UNREADABLE'
                gap(record['gap'])
            result['artifacts'].append(record)
        result['last_observation_stage']='maps_after';raw,after=maps(pid);result['maps_after_sha256']=sha(raw);selected_keys=set()
        result['last_observation_stage']='final_selected_files'
        for selected,record in zip(config['artifacts'],result['artifacts']):
            if record['file'] is None:continue
            path=Path(config['roots'][selected['root']])/selected['relative'];identity=record['file']['identity']
            if any(p.is_symlink() for p in (path,*path.parents)) or helper.stamp(path.stat(follow_symlinks=False))!=identity:
                gap('SELECTED_ARTIFACT_FINAL_IDENTITY_CHANGED');continue
            key=(os.major(identity[0]),os.minor(identity[0]),identity[1]);selected_keys.add(key)
            record['executable_segments_after']=after.get(key,{}).get('segments',0)
            record['mapped_through_collection']=bool(record['executable_segments_before'] and record['executable_segments_after']
                and not before[key]['deleted_path_observed'] and not after[key]['deleted_path_observed'])
            if selected['require_executable_mapping'] and not record['mapped_through_collection']:gap('SELECTED_NATIVE_EXECUTABLE_MAPPING_UNOBSERVED')
        unknown={k:v for k,v in {**before,**after}.items() if k not in selected_keys}
        result['unselected_executable_file_count']=len(unknown)
        for key,row in sorted(unknown.items())[:256]:result['unselected_executable_files'].append({'device_major':key[0],'device_minor':key[1],'inode':key[2],**row})
        result['unselected_executable_details_omitted']=max(0,len(unknown)-256)
        result['last_observation_stage']='actor_after';actor_after=process.inspect_process(pid);result['actor_after']=actor_after['context']
        if actor_after['context']!=config['expected_context'] or ns(pid)!=namespace or ns(os.getpid())!=namespace:gap('ARTIFACT_FINAL_ACTOR_OR_MOUNT_CHANGED')
        result['selected_files_complete']=not result['gaps'] and len(result['artifacts'])==len(config['artifacts'])
        result['all_selected_declared_digests_match']=bool(result['selected_files_complete'] and all(r['declared_digest_matches'] for r in result['artifacts']))
    except (OSError,ValueError) as error:
        reason=error.args[0] if type(error) is ValueError and len(error.args)==1 else None
        allowed={'ARTIFACT_CURRENT_ACTOR_MISMATCH','ARTIFACT_MOUNT_NAMESPACE_MISMATCH','ACTOR_MAPS_BYTE_BOUND_OR_FORMAT',
            'ACTOR_MAPS_FORMAT_UNVERIFIED','ACTOR_MAPS_ENTRY_BOUND'}
        gap(reason if type(reason) is str and reason in allowed else 'ARTIFACT_ACTOR_OR_MAPS_UNVERIFIED')
    finally:result['gaps'].sort();result['finished_ns']=time.monotonic_ns()
    return result


if __name__=='__main__':
    raw=__import__('sys').stdin.buffer.read(131073)
    if len(raw)>131072:raise ValueError('ARTIFACT_INPUT_BYTE_BOUND')
    def unique(pairs):
        value=dict(pairs)
        if len(value)!=len(pairs):raise ValueError('ARTIFACT_DUPLICATE_INPUT_KEY')
        return value
    print(json.dumps(collect_artifacts(json.loads(raw,object_pairs_hook=unique)),sort_keys=True,separators=(',',':')))
