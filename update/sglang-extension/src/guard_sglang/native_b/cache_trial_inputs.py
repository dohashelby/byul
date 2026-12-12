"""Explicit isolated normal cold/warm inputs; never operate or clear a cache.

Approval and launch environment digests are independently supplied by Main.
The native find_prebuilt path may touch mtime; a warm trial is not readonly.
"""
from copy import deepcopy
from pathlib import PurePosixPath
import os
import stat
from guard.models import canonical_json, sha256_hex, DataOrigin
from . import inventory, supply, ancestry_journal_observation as journal
from .startup_inputs import BINDINGS as SCOPE
from .config_replay import _original
from .recording import _hash


def _root(path, *, for_launch=False):
    if (type(path) is not str or not 1 < len(path) <= 512 or '\x00' in path
            or not path.startswith('/') or for_launch and not path.startswith('/cache/')
            or str(PurePosixPath(path)) != path
            or any(p in ('.','..') for p in path.split('/')[1:])):
        raise ValueError('SGLANG_CACHE_TRIAL_ROOT_UNVERIFIED')
    return path


def prepare_cache_trial_inputs(env, *, approval_raw, approval_sha256, normal_environment, **scope):
    if (env.engine.name != 'sglang' or env.engine.version not in ('0.5.22','0.5.23') or not env.hash_ok()
            or (env.model.id,env.model.revision) != inventory.MODEL
            or set(scope) != set(SCOPE) or any(not _hash(scope[k]) for k in SCOPE)
            or scope['environment_sha256'] != env.ref().sha256):
        raise ValueError('SGLANG_CACHE_TRIAL_SCOPE_UNVERIFIED')
    a = _original(approval_raw, approval_sha256, 262144)
    keys = {'schema','version','data_origin','scope','cache_root','normal_environment_sha256',
        'planned_environment_sha256','cold_attempt_sha256','warm_attempt_sha256'}
    if (type(a) is not dict or set(a) != keys or a['schema'] != 'guard-sglang-cache-trial-approval/1'
            or a['version'] != env.engine.version or a['data_origin'] != 'EXAMPLE' or a['scope'] != scope
            or any(not _hash(a[k]) for k in ('normal_environment_sha256','planned_environment_sha256',
                'cold_attempt_sha256','warm_attempt_sha256'))
            or len({scope['attempt_sha256'],a['cold_attempt_sha256'],a['warm_attempt_sha256']}) != 3):
        raise ValueError('SGLANG_CACHE_TRIAL_APPROVAL_UNVERIFIED')
    root = _root(a['cache_root'], for_launch=True)
    if (type(normal_environment) is not dict or len(normal_environment) > 256
            or any(type(k) is not str or not 0 < len(k) <= 256 or '=' in k or '\0' in k
                or type(v) is not str or len(v) > 8192 or '\0' in v for k,v in normal_environment.items())
            or len(canonical_json(normal_environment)) > 65536
            or sha256_hex(canonical_json(normal_environment)) != a['normal_environment_sha256']):
        raise ValueError('SGLANG_CACHE_TRIAL_NORMAL_ENVIRONMENT_UNVERIFIED')
    selected = {**normal_environment,'SGLANG_JIT_CACHE_DIR':root}
    if sha256_hex(canonical_json(selected)) != a['planned_environment_sha256']:
        raise ValueError('SGLANG_CACHE_TRIAL_PLANNED_ENVIRONMENT_UNVERIFIED')
    sources = supply.release(env.engine.version)['sources']
    receipt = {'schema':'guard-sglang-cache-trial-inputs/1','version':env.engine.version,
        'scope':deepcopy(scope),'approval_sha256':approval_sha256,'cache_root':root,
        'normal_environment_sha256':a['normal_environment_sha256'],
        'planned_environment_sha256':a['planned_environment_sha256'],
        'required_sources':{p:deepcopy(sources[p]) for p in (
            'sglang/kernels/jit/utils/compile/cache.py','sglang/kernels/jit/utils/compile/loader.py')},
        'cases':[{'case':'cold','attempt_sha256':a['cold_attempt_sha256'],'preflight':'empty approved private root',
                'required_originals':['actual selected root/key/build/dependency/publication/loader recording',
                    'independent approved source/file/writer policy and normal inference original']},
            {'case':'warm','attempt_sha256':a['warm_attempt_sha256'],'preflight':'same retained owned root, fresh interpreter',
                'required_originals':['same approved inputs/environment and actual hit/selected-file/loader recording',
                    'actual dependency/file content at use and policy decision, not a later hash sample alone']}],
        'requires_fresh_interpreter':True,'native_cache_hit_may_touch_mtime':True,
        'shared_cache_mutation_authorized':False,'execution_authorized':False,
        'producer_authenticated':False,'whole_check_verified':False}
    # Never return or archive normal environment values (which can be secret).
    return {'receipt':receipt,'launch_environment_delta':{'SGLANG_JIT_CACHE_DIR':root}}


def inspect_cache_trial_root(path, *, base_module, base_source):
    """Bounded directory metadata only; no create, delete, cache load or GPU call.

    This is a precondition sample, not exclusive mount/writer authority, actual
    cache use, publication, content validation or normal/refusal policy effect.
    """
    path = _root(path); journal._base(base_module, base_source)
    if os.name != 'posix': raise ValueError('SGLANG_CACHE_TRIAL_PREFLIGHT_REQUIRES_POSIX')
    start = base_module.time.monotonic_ns(); before_context = base_module._context()
    fd = base_module._open_directory(path)
    identity = lambda s: (s.st_dev,s.st_ino,s.st_uid,s.st_mode,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
    try:
        before = os.fstat(fd)
        if before.st_uid != os.geteuid() or stat.S_IMODE(before.st_mode) != 0o700:
            raise ValueError('SGLANG_CACHE_TRIAL_PREFLIGHT_PRIVATE_ROOT_UNVERIFIED')
        count = 0; bound = False; symlinks = 0
        with os.scandir(fd) as entries:
            for e in entries:
                if count == 128: bound = True; break
                count += 1; symlinks += int(e.is_symlink())
        after_context = base_module._context(); current = base_module._open_directory(path)
        try: same = identity(before) == identity(os.fstat(fd)) == identity(os.fstat(current))
        finally: os.close(current)
        if not same or before_context != after_context:
            raise ValueError('SGLANG_CACHE_TRIAL_PREFLIGHT_GENERATION_CHANGED')
        return {'schema':'guard-sglang-cache-trial-root/1','path_sha256':sha256_hex(path.encode()),
            'context':before_context,'started_ns':start,'finished_ns':base_module.time.monotonic_ns(),
            'directory_identity':list(identity(before)),'entries_observed':count,'entry_bound_reached':bound,
            'symlinks_observed':symlinks,'empty_at_sample':count == 0 and not bound,
            'exclusive_mount_or_writer_verified':False,'actual_cache_use_verified':False,
            'producer_authenticated':False,'whole_check_verified':False}
    finally: os.close(fd)
