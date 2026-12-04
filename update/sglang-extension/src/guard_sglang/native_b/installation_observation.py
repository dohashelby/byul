"""Bounded installed distribution/source/mount metadata, stdlib only.

No package, entrypoint, .pth file or dependency code is imported or executed.
RECORD and metadata hashes are declarations, never installed-content approval.
"""
import configparser
from email.parser import BytesParser
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import time
import types

PROCESS_SHA256='1c88c6ebf93cdd451c5c17c3145d3181ab5f8f721b748ecc18826923342193b1'
METADATA_FILES=('METADATA','WHEEL','RECORD','entry_points.txt','direct_url.json')
TOTAL_BYTES=33554432


def sha(raw):return hashlib.sha256(raw).hexdigest()
def digest(v):return type(v) is str and re.fullmatch('[0-9a-f]{64}',v) is not None
def stamp(s):return [s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_gid,s.st_size,s.st_mtime_ns,s.st_ctime_ns,s.st_nlink]
def normalized(v):return re.sub('[-_.]+','-',v).lower()
def name(v):return type(v) is str and re.fullmatch('[A-Za-z0-9][A-Za-z0-9._-]{0,127}',v) is not None


def validate_input(c):
    fields={'schema','version','environment_sha256','target_sha256','binding_sha256','attempt_sha256','input_kind',
        'expected_context','expected_mount_namespace','roots','source_files','approved_distributions'}
    if (type(c) is not dict or set(c)!=fields or c['schema']!='guard-sglang-installation-input/1'
            or type(c['version']) is not str or c['version'] not in ('0.5.22','0.5.23')
            or type(c['input_kind']) is not str or c['input_kind'] not in ('FIELD','EXAMPLE')
            or any(not digest(c[k]) for k in ('environment_sha256','target_sha256','binding_sha256','attempt_sha256'))
            or type(c['expected_context']) is not dict
            or type(c['expected_mount_namespace']) is not int or not 0<c['expected_mount_namespace']<2**63
            or type(c['roots']) is not list or not 1<=len(c['roots'])<=8
            or type(c['source_files']) is not list or len(c['source_files'])>64
            or type(c['approved_distributions']) is not dict or len(c['approved_distributions'])>1024):
        raise ValueError('INSTALLATION_INPUT_UNVERIFIED')
    ids=[];paths=[]
    for root in c['roots']:
        if (type(root) is not dict or set(root)!={'id','path','metadata'} or not name(root['id'])
                or type(root['path']) is not str or len(root['path'])>2048 or '\0' in root['path']
                or not root['path'].startswith('/') or any(x in ('.','..','') for x in root['path'].split('/')[1:])
                or type(root['metadata']) is not bool):raise ValueError('INSTALLATION_ROOT_INPUT_UNVERIFIED')
        ids.append(root['id']);paths.append(root['path'])
    if len(set(ids))!=len(ids) or len(set(paths))!=len(paths):raise ValueError('INSTALLATION_ROOT_INPUT_UNVERIFIED')
    seen=set()
    for item in c['source_files']:
        if (type(item) is not dict or set(item)!={'root','relative','sha256'} or type(item['root']) is not str
                or item['root'] not in ids or type(item['relative']) is not str or not 0<len(item['relative'])<=1024
                or item['relative'].startswith('/') or '\\' in item['relative'] or '\0' in item['relative']
                or any(p in ('','..','.') for p in item['relative'].split('/')) or not digest(item['sha256'])
                or (item['root'],item['relative']) in seen):raise ValueError('INSTALLATION_SOURCE_INPUT_UNVERIFIED')
        seen.add((item['root'],item['relative']))
    for key,approval in c['approved_distributions'].items():
        if (not name(key) or normalized(key)!=key or type(approval) is not dict or set(approval)!={'version','files'}
                or type(approval['version']) is not str or re.fullmatch('[A-Za-z0-9.+!_-]{1,128}',approval['version']) is None
                or type(approval['files']) is not dict or set(approval['files'])!=set(METADATA_FILES)
                or any(v is not None and not digest(v) for v in approval['files'].values())
                or any(approval['files'][k] is None for k in ('METADATA','WHEEL','RECORD'))):
            raise ValueError('INSTALLATION_APPROVAL_INPUT_UNVERIFIED')


def process_module(raw=None):
    if raw is None:
        path=Path('/guard-lifecycle/guard_sglang_process_observation.py')
        if any(p.is_symlink() for p in (path,*path.parents)):raise ValueError('INSTALLATION_PROCESS_SOURCE_UNVERIFIED')
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        with os.fdopen(fd,'rb') as stream:
            before=os.fstat(stream.fileno());raw=stream.read(32769)
            if not stat.S_ISREG(before.st_mode) or before.st_size!=len(raw) or stamp(before)!=stamp(os.fstat(stream.fileno())):
                raise ValueError('INSTALLATION_PROCESS_SOURCE_UNVERIFIED')
    if type(raw) is not bytes or sha(raw)!=PROCESS_SHA256:raise ValueError('INSTALLATION_PROCESS_SOURCE_UNVERIFIED')
    module=types.ModuleType('_guard_sglang_installation_process')
    exec(compile(raw,'guard_sglang_process_observation.py','exec',dont_inherit=True,optimize=0),vars(module))
    return module


def read_file(path,budget,limit=4194304):
    path=Path(path)
    if any(p.is_symlink() for p in (path,*path.parents)):raise ValueError('FILE_SYMLINK_UNVERIFIED')
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as stream:
        first=os.fstat(stream.fileno())
        if not stat.S_ISREG(first.st_mode) or first.st_nlink!=1 or not 0<=first.st_size<=limit:
            raise ValueError('FILE_TYPE_SIZE_OR_LINK_UNVERIFIED')
        if first.st_size>budget[0]:raise ValueError('TOTAL_METADATA_BYTE_BOUND_REACHED')
        raw=stream.read(limit+1);budget[0]-=len(raw)
        if len(raw)!=first.st_size or stamp(first)!=stamp(os.fstat(stream.fileno())) or stamp(first)!=stamp(path.stat(follow_symlinks=False)):
            raise ValueError('FILE_IDENTITY_CHANGED')
    return raw,{'bytes':len(raw),'sha256':sha(raw),'identity':stamp(first),'group_or_other_writable':bool(first.st_mode&0o022)}


def mount_table(raw):
    if type(raw) is not bytes or not 0<len(raw)<=2097152:raise ValueError('MOUNTINFO_BYTE_BOUND_OR_MISSING')
    rows=[]
    def decoded(v):
        if re.search(rb'\\(?!040|011|012|134)',v):raise ValueError('MOUNTINFO_ESCAPE_UNVERIFIED')
        return re.sub(rb'\\(040|011|012|134)',lambda m:bytes([int(m[1],8)]),v).decode('utf-8','strict')
    for line in raw.splitlines():
        columns=line.split();split=columns.index(b'-')
        if split<6 or len(columns)<split+4 or len(rows)>=8192:raise ValueError('MOUNTINFO_FORMAT_OR_BOUND')
        point=decoded(columns[4])
        if not point.startswith('/'):raise ValueError('MOUNTINFO_POINT_UNVERIFIED')
        rows.append({'id':int(columns[0]),'parent_id':int(columns[1]),'device':columns[2].decode('ascii'),
            'point':point,'root_sha256':sha(columns[3]),'point_sha256':sha(columns[4]),
            'filesystem_sha256':sha(columns[split+1]),'source_sha256':sha(columns[split+2]),
            'read_only':b'ro' in columns[5].split(b','),'options_sha256':sha(columns[5])})
    if not rows or len({r['id'] for r in rows})!=len(rows):raise ValueError('MOUNTINFO_AMBIGUOUS')
    return rows


def mount_for(path,rows):
    selected=[r for r in rows if str(path)==r['point'] or str(path).startswith(r['point'].rstrip('/')+'/')]
    if not selected:raise ValueError('MOUNT_COVERAGE_MISSING')
    depth=max(len(r['point']) for r in selected);selected=[r for r in selected if len(r['point'])==depth]
    if len(selected)!=1:raise ValueError('MOUNT_COVERAGE_AMBIGUOUS')
    chosen=selected[0]
    return {k:v for k,v in chosen.items() if k!='point'}


def collect_installation(config,*,process_source=None):
    """Read approved roots in the current container mount namespace only."""
    validate_input(config);process=process_module(process_source)
    if not process._context(config['expected_context']):raise ValueError('INSTALLATION_EXPECTED_CONTEXT_UNVERIFIED')
    result={k:config[k] for k in ('version','environment_sha256','target_sha256','binding_sha256','attempt_sha256','input_kind')}
    result.update(schema='guard-sglang-installation-observation/1',started_ns=time.monotonic_ns(),finished_ns=None,
        actor_before=None,actor_after=None,mount_namespace=None,mountinfo_sha256=None,roots=[],distributions=[],
        source_files=[],pth_files=[],gaps=[],omitted_distribution_details=0,inventory_complete=False,metadata_approval_match=False,
        actual_loaded_modules_verified=False,all_installed_content_verified=False,image_approval_verified=False,
        producer_authenticated=False,whole_scope_complete=False)
    budget=[TOTAL_BYTES];directories=[];initial_mounts=None;read_files=[]
    def gap(code):
        if code not in result['gaps']:result['gaps'].append(code)
    def read(path,limit=4194304):
        raw,record=read_file(path,budget,limit);read_files.append((path,limit,record))
        return raw,record
    def namespace(pid):return os.stat(f'/proc/{pid}/ns/mnt').st_ino
    def mounts():
        with open('/proc/self/mountinfo','rb') as stream:raw=stream.read(2097153)
        return raw,mount_table(raw)
    try:
        pid=config['expected_context']['pid'];actor=process.inspect_process(pid)
        if actor['context']!=config['expected_context']:raise ValueError('CURRENT_ACTOR_CONTEXT_MISMATCH')
        result['actor_before']=actor['context'];result['mount_namespace']=namespace(os.getpid())
        if result['mount_namespace']!=config['expected_mount_namespace'] or namespace(pid)!=result['mount_namespace']:
            raise ValueError('CURRENT_ACTOR_MOUNT_NAMESPACE_MISMATCH')
        initial_mounts,table=mounts();result['mountinfo_sha256']=sha(initial_mounts)
        for root in config['roots']:
            path=Path(root['path'])
            if any(p.is_symlink() for p in (path,*path.parents)):gap('ROOT_SYMLINK_UNVERIFIED');continue
            try:
                fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW);info=os.fstat(fd)
                try:names=sorted(os.listdir(fd))
                except BaseException:os.close(fd);raise
                if len(names)>8192:os.close(fd);gap('ROOT_ENTRY_BOUND_REACHED');continue
                directories.append((path,fd,stamp(info),names))
                descendants=[{k:v for k,v in r.items() if k!='point'} for r in table if r['point'].startswith(str(path)+'/')]
                if len(descendants)>128:gap('DESCENDANT_MOUNT_BOUND_REACHED')
                result['roots'].append({'id':root['id'],'identity':stamp(info),'mount':mount_for(path,table),
                    'descendant_mounts':descendants[:128],
                    'metadata':root['metadata']})
                if not root['metadata']:continue
                for item in names:
                    candidate=path/item
                    if item.endswith('.egg-info'):gap('LEGACY_EGG_INFO_UNCOVERED');continue
                    if item.endswith('.pth'):
                        if len(result['pth_files'])>=64:gap('PTH_FILE_BOUND_REACHED');continue
                        try:
                            raw,record=read(candidate,65536)
                            result['pth_files'].append({'root':root['id'],'relative_sha256':sha(os.fsencode(item)),**record,
                                'executable_import_line_present':any(l.startswith((b'import ',b'import\t')) for l in raw.splitlines()),
                                'path_or_import_application_verified':False})
                        except (OSError,ValueError):gap('PTH_FILE_UNVERIFIED')
                        continue
                    if not item.endswith('.dist-info'):continue
                    if len(result['distributions'])>=1024:gap('DISTRIBUTION_BOUND_REACHED');break
                    try:
                        if any(p.is_symlink() for p in (candidate,*candidate.parents)):raise ValueError('DIST_SYMLINK')
                        dist_fd=os.open(candidate,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
                        try:dist_names=sorted(os.listdir(dist_fd))
                        except BaseException:os.close(dist_fd);raise
                        if len(dist_names)>8192:os.close(dist_fd);raise ValueError('DIST_ENTRY_BOUND')
                        directories.append((candidate,dist_fd,stamp(os.fstat(dist_fd)),dist_names))
                        meta={};contents={}
                        for filename in METADATA_FILES:
                            try:raw,record=read(candidate/filename);meta[filename]=record;contents[filename]=raw
                            except FileNotFoundError:
                                meta[filename]=None
                                if filename in ('METADATA','WHEEL','RECORD'):gap('REQUIRED_DISTRIBUTION_FILE_MISSING')
                        message=BytesParser().parsebytes(contents.get('METADATA',b''),headersonly=True)
                        package=message.get_all('Name',[]);versions=message.get_all('Version',[])
                        if (len(package)!=1 or len(versions)!=1 or not name(package[0]) or type(versions[0]) is not str
                                or re.fullmatch('[A-Za-z0-9.+!_-]{1,128}',versions[0]) is None):
                            gap('DISTRIBUTION_NAME_OR_VERSION_UNVERIFIED');continue
                        dependencies=[]
                        for dependency in message.get_all('Requires-Dist',[]):
                            if len(dependencies)>=256:gap('DEPENDENCY_BOUND_REACHED');break
                            if type(dependency) is not str:gap('DEPENDENCY_METADATA_UNVERIFIED');continue
                            match=re.match('[A-Za-z0-9][A-Za-z0-9._-]{0,127}',dependency)
                            dependencies.append({'name':normalized(match[0]) if match else None,'requirement_sha256':sha(dependency.encode())})
                        entries=[]
                        if 'entry_points.txt' in contents:
                            parser=configparser.ConfigParser(interpolation=None);parser.optionxform=str
                            parser.read_string(contents['entry_points.txt'].decode('utf-8'))
                            for group in parser.sections():
                                for entry,value in parser.items(group):
                                    if len(entries)>=256:raise ValueError('ENTRY_POINT_BOUND')
                                    entries.append({'group_sha256':sha(group.encode()),'name_sha256':sha(entry.encode()),'value_sha256':sha(value.encode())})
                        result['distributions'].append({'root':root['id'],'directory_sha256':sha(os.fsencode(item)),
                            'name':normalized(package[0]),'version':versions[0],'files':meta,
                            'dependencies':dependencies,'entry_points':entries,'mount':mount_for(candidate,table)})
                    except (OSError,ValueError,UnicodeError,configparser.Error):gap('DISTRIBUTION_FILES_UNVERIFIED')
            except (OSError,ValueError):gap('ROOT_INVENTORY_UNVERIFIED')
        roots={v['id']:Path(v['path']) for v in config['roots']}
        for selected in config['source_files']:
            try:
                path=roots[selected['root']]/selected['relative'];_,record=read(path)
                result['source_files'].append({'root':selected['root'],'relative_sha256':sha(selected['relative'].encode()),
                    **record,'approved_digest_matches':record['sha256']==selected['sha256'],'mount':mount_for(path,table)})
            except (OSError,ValueError):gap('SELECTED_SOURCE_FILE_UNVERIFIED')
        for path,fd,identity,names in directories:
            if stamp(os.fstat(fd))!=identity or stamp(path.stat(follow_symlinks=False))!=identity or sorted(os.listdir(fd))!=names:
                gap('ROOT_IDENTITY_OR_ENTRIES_CHANGED')
        final_budget=[TOTAL_BYTES]
        for path,limit,record in read_files:
            try:
                _,final_record=read_file(path,final_budget,limit)
                if final_record!=record:gap('METADATA_OR_SELECTED_SOURCE_CHANGED')
            except (OSError,ValueError):gap('METADATA_OR_SELECTED_SOURCE_FINAL_UNVERIFIED')
        final_mounts,_=mounts()
        if final_mounts!=initial_mounts:gap('MOUNTINFO_CHANGED_DURING_COLLECTION')
        final=process.inspect_process(pid);result['actor_after']=final['context']
        if actor['context']!=final['context'] or namespace(pid)!=result['mount_namespace'] or namespace(os.getpid())!=result['mount_namespace']:
            gap('CURRENT_ACTOR_OR_MOUNT_NAMESPACE_CHANGED')
        packages={}
        for row in result['distributions']:packages.setdefault(row['name'],[]).append(row)
        if any(len(v)!=1 for v in packages.values()):gap('DISTRIBUTION_IDENTITY_AMBIGUOUS')
        if not any(r['metadata'] for r in config['roots']):gap('PACKAGE_METADATA_ROOT_MISSING')
        result['inventory_complete']=not result['gaps']
        result['metadata_approval_match']=bool(result['inventory_complete'] and packages and set(packages)==set(config['approved_distributions'])
            and all(len(packages[k])==1 and packages[k][0]['version']==v['version'] and
                {n:r['sha256'] if r else None for n,r in packages[k][0]['files'].items()}==v['files']
                for k,v in config['approved_distributions'].items()))
    except (OSError,ValueError):gap('CURRENT_ACTOR_OR_MOUNT_INVENTORY_UNVERIFIED')
    finally:
        for _,fd,_,_ in directories:os.close(fd)
        result['gaps'].sort();result['finished_ns']=time.monotonic_ns()
    if len(json.dumps(result,sort_keys=True,separators=(',',':')).encode())>2097152:
        gap('OUTPUT_BYTE_BOUND_REACHED');result['inventory_complete']=result['metadata_approval_match']=False
        while result['distributions'] and len(json.dumps(result,sort_keys=True,separators=(',',':')).encode())>2000000:
            result['distributions'].pop();result['omitted_distribution_details']+=1
        result['gaps'].sort()
    return result


if __name__=='__main__':
    raw=__import__('sys').stdin.buffer.read(1048577)
    if len(raw)>1048576:raise ValueError('INSTALLATION_INPUT_BYTE_BOUND')
    def unique(pairs):
        value=dict(pairs)
        if len(value)!=len(pairs):raise ValueError('INSTALLATION_DUPLICATE_INPUT_KEY')
        return value
    print(json.dumps(collect_installation(json.loads(raw,object_pairs_hook=unique)),sort_keys=True,separators=(',',':')))
