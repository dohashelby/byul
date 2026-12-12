"""Bounded read-only same-UID process-tree snapshot for one pinned parent.

No cmdline/environ/output, signals, wait/reap, vendor import or GPU calls.
Observed descendants are positive point-in-time facts, never proof that no
worker existed during an interval, or that worker/device resources were freed.
"""
import base64
import hashlib
import json
import os
import re
import stat
import sys
import time
import types
import zlib

PROCESS_SHA256='1c88c6ebf93cdd451c5c17c3145d3181ab5f8f721b748ecc18826923342193b1'
PROCESS_BYTES=12199
MAX_PIDS=512
MAX_DESCENDANTS=64
SCOPE=('version','environment_sha256','target_sha256','binding_sha256','attempt_sha256')


def canonical(value):return json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False).encode()
def sha(raw):return hashlib.sha256(raw).hexdigest()


def dependency(config):
    try:
        encoded=config['process_source_zlib_base64']
        if type(encoded) is not str or len(encoded)>12288:raise ValueError
        compressed=base64.b64decode(encoded,validate=True);decoder=zlib.decompressobj()
        raw=decoder.decompress(compressed,PROCESS_BYTES+1)
        if (len(raw)!=PROCESS_BYTES or not decoder.eof or decoder.unconsumed_tail or decoder.unused_data
                or sha(raw)!=PROCESS_SHA256):raise ValueError
    except (KeyError,TypeError,ValueError,zlib.error):raise ValueError('SGLANG_PROCESS_TREE_DEPENDENCY_UNVERIFIED') from None
    module=types.ModuleType('_guard_sglang_process_tree_dependency')
    exec(compile(raw,'<verified-sglang-process-'+PROCESS_SHA256+'>','exec',dont_inherit=True,optimize=0),vars(module))
    return module


def validate_input(config,process):
    try:
        if (type(config) is not dict or set(config)!={'schema','watch','process_source_zlib_base64'}
                or config['schema']!='guard-sglang-process-tree-input/1'):raise ValueError
        watch=config['watch'];expected=watch['expected']
        identity={'schema':'guard-sglang-current-process-metadata/1','current_generation_stable':True,**expected}
        checked=process.prepare_watch_input(identity,**{key:watch[key] for key in (*SCOPE,'timeout_ms')})
        if checked!=watch or watch['timeout_ms']>3000:raise ValueError
    except (KeyError,TypeError,ValueError):raise ValueError('SGLANG_PROCESS_TREE_INPUT_UNVERIFIED') from None


def identity_matches(value,expected):
    return type(value) is dict and all(value.get(key)==item for key,item in expected.items())


def descendants(edges,parent_pid,parent_start):
    """Only observed parent links with nondecreasing process start ticks."""
    selected={parent_pid:parent_start};pending=list(edges)
    for _ in range(len(edges)):
        added=False
        for row in pending:
            if (row['pid'] not in selected and row['parent_pid'] in selected
                    and row['start_ticks']>=selected[row['parent_pid']]):
                selected[row['pid']]=row['start_ticks'];added=True
        if not added:break
    selected.pop(parent_pid,None)
    return selected


def _read_link(process,root,pid):
    directory=os.open(str(pid),os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=root)
    try:
        first,parts=process._identity(directory,pid)
        second,after=process._identity(directory,pid)
        stable=lambda value:{k:v for k,v in value.items() if k!='process_state'}
        if stable(first)!=stable(second) or parts[1]!=after[1]:raise ValueError
        parent=int(parts[1])
        if not process._integer(parent,0):raise ValueError
        return {'pid':pid,'parent_pid':parent,'start_ticks':first['context']['start_ticks']}
    finally:os.close(directory)


def _scan(process,parent,deadline):
    edges=[];gaps=set();skipped=0;visited=0;details=[]
    root=os.open('/proc',os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        with os.scandir(root) as entries:
            for entry in entries:
                if not re.fullmatch('[1-9][0-9]*',entry.name):continue
                if visited>=MAX_PIDS:gaps.add('process_namespace_scan_bound_reached');break
                if time.monotonic_ns()>deadline:gaps.add('process_namespace_scan_time_bound_reached');break
                visited+=1
                try:
                    info=os.stat(entry.name,dir_fd=root,follow_symlinks=False)
                    if not stat.S_ISDIR(info.st_mode):raise ValueError
                    if info.st_uid!=os.geteuid():skipped+=1;continue
                    edges.append(_read_link(process,root,int(entry.name)))
                except (OSError,ValueError):gaps.add('process_namespace_entry_unreadable_or_changed')
        picked=descendants(edges,parent['context']['pid'],parent['context']['start_ticks'])
        by_pid={row['pid']:row for row in edges}
        for pid in sorted(picked):
            if len(details)>=MAX_DESCENDANTS:gaps.add('process_descendant_detail_bound_reached');break
            if time.monotonic_ns()>deadline:gaps.add('process_namespace_scan_time_bound_reached');break
            try:
                before=_read_link(process,root,pid);identity=process.inspect_process(pid);after=_read_link(process,root,pid)
                if (before!=by_pid[pid] or before!=after or identity['context']['start_ticks']!=picked[pid]):raise ValueError
                details.append({'parent_observer_pid':before['parent_pid'],'identity':identity})
            except (OSError,ValueError):gaps.add('selected_descendant_identity_or_parent_changed')
        return details,visited,skipped,sorted(gaps)
    finally:os.close(root)


def observe(config):
    process=dependency(config);validate_input(config,process);watch=config['watch']
    result={'schema':'guard-sglang-process-tree-snapshot/1',**{k:watch[k] for k in SCOPE},
        'started_ns':time.monotonic_ns(),'finished_ns':None,'observer_before':None,'observer_after':None,
        'parent_before':None,'parent_after':None,'descendants':[],'visited_pid_entries':0,'other_uid_entries_skipped':0,
        'gaps':[],'lifetime_worker_absence_verified':False,'cleanup_or_device_release_verified':False,
        'producer_authenticated':False,'whole_scope_complete':False}
    try:
        if sys.platform!='linux' or os.name!='posix':
            result['gaps']=['linux_process_tree_support_unavailable'];return result
        deadline=result['started_ns']+watch['timeout_ms']*1000000
        result['observer_before']=process.inspect_process(os.getpid())
        result['parent_before']=process.inspect_process(watch['expected']['context']['pid'])
        if not identity_matches(result['parent_before'],watch['expected']):
            result['gaps']=['selected_parent_generation_unverified'];return result
        rows,visited,skipped,gaps=_scan(process,result['parent_before'],deadline)
        result.update(descendants=rows,visited_pid_entries=visited,other_uid_entries_skipped=skipped,gaps=gaps)
        result['parent_after']=process.inspect_process(watch['expected']['context']['pid'])
        result['observer_after']=process.inspect_process(os.getpid())
        if not identity_matches(result['parent_after'],watch['expected']):result['gaps'].append('selected_parent_generation_unverified')
    except (OSError,ValueError):result['gaps'].append('process_tree_inspection_unavailable')
    finally:result['finished_ns']=time.monotonic_ns()
    return result


def main():
    def unique(pairs):
        value=dict(pairs)
        if len(value)!=len(pairs):raise ValueError('SGLANG_PROCESS_TREE_DUPLICATE_KEY')
        return value
    raw=sys.stdin.buffer.read(131073)
    if len(raw)>131072:raise ValueError('SGLANG_PROCESS_TREE_INPUT_BOUND')
    config=json.loads(raw,object_pairs_hook=unique)
    sys.stdout.buffer.write(canonical(observe(config)))


if __name__=='__main__':main()
