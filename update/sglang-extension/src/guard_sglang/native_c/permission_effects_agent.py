"""Owned Linux permission effects using unchanged upstream OS helper functions."""
import hashlib,json,os,re,stat,time,types
from pathlib import Path

CONTEXT={'pid','start_ticks','uid_effective','gid_effective','cap_eff','pid_namespace_inode',
    'mount_namespace_inode','time_namespace_inode','time_offsets_sha256','mountinfo_sha256','boot_sha256'}
HASH=re.compile('[0-9a-f]{64}')


def digest(raw):return hashlib.sha256(raw).hexdigest()


def validate(value):
    keys={'schema','session','context','approved_root','directories','helper_sha256','decision_sha256'}
    if (type(value) is not dict or set(value)!=keys or value['schema']!='guard-sglang-permission-effect-input/1'
            or type(value['session']) is not str or re.fullmatch('[0-9a-f]{32}',value['session']) is None
            or value['approved_root']!='/guard-lifecycle/permission-fixtures/'+value['session']
            or any(type(value[k]) is not str or HASH.fullmatch(value[k]) is None for k in ('helper_sha256','decision_sha256'))
            or type(value['context']) is not dict or set(value['context'])!=CONTEXT):
        raise ValueError('C_PERMISSION_EFFECT_APPROVED_INPUT_REQUIRED')
    context=value['context']
    for k in CONTEXT:
        item=context[k]
        if k.endswith('_sha256'):
            if type(item) is not str or HASH.fullmatch(item) is None:raise ValueError('C_PERMISSION_CONTEXT_INVALID')
        elif k=='cap_eff':
            if type(item) is not str or re.fullmatch('[0-9a-f]{1,16}',item) is None:raise ValueError('C_PERMISSION_CONTEXT_INVALID')
        elif type(item) is not int or not (0 if k in {'uid_effective','gid_effective'} else 1)<=item<2**63:
            raise ValueError('C_PERMISSION_CONTEXT_INVALID')
    rows=value['directories']
    if type(rows) is not list or len(rows)!=2:raise ValueError('C_PERMISSION_OWNED_CONTROLS_REQUIRED')
    for row in rows:
        if (type(row) is not dict or set(row)!={'name','expected','device','inode','uid','mode'}
                or row['name'] not in {'allowed','denied'} or row['expected']!={'allowed':'succeeded','denied':'denied'}[row['name']]
                or any(type(row[k]) is not int or not 0<=row[k]<2**63 for k in ('device','inode','uid','mode'))
                or row['inode']==0 or row['mode']>0o7777):raise ValueError('C_PERMISSION_DIRECTORY_BINDING_INVALID')
    if {r['name'] for r in rows}!={'allowed','denied'}:raise ValueError('C_PERMISSION_OWNED_CONTROLS_REQUIRED')
    return value


def load_helpers(path,expected):
    raw=Path(path).read_bytes()
    if digest(raw)!=expected:raise ValueError('C_PERMISSION_UPSTREAM_HELPER_CHANGED')
    module=types.ModuleType('_guard_sglang_private_os_helpers');module.__file__=str(path)
    # No install/instrument/probe call and no sys.modules or constants replacement.
    exec(compile(raw,str(path),'exec',dont_inherit=True,optimize=0),vars(module))
    return module


def collect(value,helper_path):
    validate(value)
    if os.name!='posix' or not Path('/proc/self/stat').is_file():raise ValueError('C_PERMISSION_LINUX_REQUIRED')
    helper=load_helpers(helper_path,value['helper_sha256']);before=helper.context()
    if before!=value['context']:raise ValueError('C_PERMISSION_REAL_PROCESS_CHANGED')
    root=None;current=None;rows=[];started=time.monotonic_ns()
    try:
        root=os.open('/',os.O_PATH|os.O_DIRECTORY)
        for component in value['approved_root'].split('/')[1:]:
            current=os.open(component,os.O_PATH|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=root)
            os.close(root);root,current=current,None
        for item in value['directories']:
            fd=os.open(item['name'],os.O_PATH|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=root)
            try:
                metadata=os.fstat(fd)
                actual={'device':metadata.st_dev,'inode':metadata.st_ino,'uid':metadata.st_uid,'mode':stat.S_IMODE(metadata.st_mode)}
                if actual!={k:item[k] for k in actual}:raise ValueError('C_PERMISSION_FIXTURE_GENERATION_CHANGED')
                # Original helper creates/removes only its own exclusive harmless
                # sentinel. A stable parent FD prevents path-ancestor replacement.
                result=helper.sentinel('/proc/self/fd/'+str(root)+'/'+item['name'],value['session'])
                after=os.stat(item['name'],dir_fd=root,follow_symlinks=False)
                if (after.st_dev,after.st_ino,after.st_uid,stat.S_IMODE(after.st_mode))!=(metadata.st_dev,metadata.st_ino,metadata.st_uid,stat.S_IMODE(metadata.st_mode)):
                    raise ValueError('C_PERMISSION_FIXTURE_GENERATION_CHANGED')
                rows.append({'name':item['name'],'expected':item['expected'],'outcome':result,'directory_identity':actual})
            finally:os.close(fd)
    finally:
        if root is not None:os.close(root)
        if current is not None:os.close(current)
    after=helper.context()
    if after!=before:raise ValueError('C_PERMISSION_REAL_PROCESS_CHANGED')
    canonical=lambda v:json.dumps(v,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()
    return {'schema':'guard-sglang-permission-effects/1','session':value['session'],'context':before,
        'input_sha256':digest(canonical(value)),'helper_sha256':value['helper_sha256'],
        'agent_sha256':digest(Path(__file__).read_bytes()),'started_monotonic_ns':started,'finished_monotonic_ns':time.monotonic_ns(),
        'effects':rows,'probe_process_is_engine_worker_verified':False,'producer_authenticated':False,
        'whole_permission_scope_verified':False,'normal_inference_verified':False,'whole_check_verified':False}
