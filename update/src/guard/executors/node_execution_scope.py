"""SUP-04 execution-code scope observed on the node (2026-12-04 user decision "남은 PASS 경로 세 갈래를 연다").

The image digest covers every lower layer, so code inside the approved image is approved
through the existing containerd ancestry proof (`node_image_proof`). What remains is code
that reaches the running processes from outside the lower layers, observed here directly:

1. code-like files in the container's writable upper layer;
2. import and library paths on mounts: `PYTHONPATH` entries, the user site (unless
   `PYTHONNOUSERSITE`), the Hugging Face dynamic module cache;
3. every container process's command line and environment (names; values only as SHA-256);
4. executable mappings (`/proc/<pid>/maps`) that come from neither the image root nor a
   classified mount;
5. the launch against the enterprise-approved launch (`approved_launch`), not against the
   target's own declaration.

Classification is exact and closed:
- `declared_overlay`: a file whose container path and SHA-256 are both in the hashed
  target's `guard_overlay_code` declaration (guard's own trace, sitecustomize and
  middleware code). Only an exact (path, SHA-256) match counts; a name never does.
- `runtime_compile_artifact`: a file under a compile cache directory the process
  environment names, owned by the engine UID, changed after the container started and of
  a Triton/Inductor artifact form. Recorded as unverified runtime-generated code.
- code the engine's own UID wrote after the container started (outside those caches) is
  `unattributed_runtime_code`: it may be the engine's own runtime output, so it blocks PASS
  and is never a violation.
- `runtime_injected_driver_files`: upper-layer files the GPU runtime injection writes (root,
  before the container start), bound to the OCI spec runc executed (the task bundle): the
  empty placeholder at the exact destination of a read-only driver library bind mount, live
  read-only at that point; a root-owned driver library symlink whose target chain ends at such
  a destination; and
  `/etc/ld.so.cache` when a toolkit hook that regenerates it ran. A file name alone never
  counts. Recorded as unverified runtime code, never approved code.
- everything else on a code path (present before the start, or written by another UID) is
  `execution_code_unapproved` (a confirmed fact).
Mappings from mounts outside these classes (for example runtime-injected driver
libraries the declarations do not name) are a scope gap, never a violation.

The reader runs as a fixed stdlib program (`sudo -n python3 -I -S -B`) on the node, the
same read-only place the SUP-04 image proof already runs. It never writes, never stores
environment values in its output and is bounded in files, bytes and time. Its result is
evidence for `lab: false` targets with origin DECLARED at most.
"""
from __future__ import annotations

import json
import posixpath
import re
import stat
from pathlib import PurePosixPath

from guard.models import canonical_json, sha256_hex
from guard.runtime.bounded import capture_pipes, strict_json

from . import launch_arg_forms

SCHEMA = 'guard-node-execution-scope/1'
OVERLAY_CODE_SCHEMA = 'guard-overlay-code/1'
LAUNCH_POLICY_KEY = 'approved_launch'
MAX_OVERLAY_FILES = 4096
MAX_PROCESSES = 64
MAX_LISTED_FILES = 4096
MAX_HASH_BYTES = 16 * 1024 * 1024
READER_OUTPUT_LIMIT = 8 * 1024 * 1024
_SHA = re.compile(r'[0-9a-f]{64}')
_ABS = re.compile(r'/[^\x00]{0,1023}')
# Code-like files on a code path (the Python loader, native loader and site hooks).
CODE_SUFFIXES = ('.py', '.pyc', '.pth', '.so', '.pyd')
CODE_NAMES = ('sitecustomize.py', 'usercustomize.py')
# Environment names that select code or loaders at process start; any present and not
# approved is a launch item outside the approved launch.
CODE_LOADER_ENV = frozenset({'LD_PRELOAD', 'LD_AUDIT', 'PYTHONSTARTUP', 'PYTHONHOME', 'PYTHONINSPECT',
                             'PYTHONEXECUTABLE', 'PYTHONPLATLIBDIR', 'PYTHONUSERBASE'})
# Compile cache directories a process may name; files under them are runtime artifacts only
# when every narrow condition holds (critique A-8).
COMPILE_CACHE_ENV = ('VLLM_CACHE_ROOT', 'TORCHINDUCTOR_CACHE_DIR', 'TRITON_CACHE_DIR')
# Code forms a compiler writes into its cache (Triton kernels and launchers, Inductor and vLLM
# compiled Python). Other cache files are data, not code, and are not listed as code.
ARTIFACT_SUFFIXES = ('.so', '.py', '.pyc', '.cubin', '.ptx', '.hsaco')
_ARTIFACT_NAME = re.compile(r'[0-9A-Za-z_.-]{1,200}')
# Driver libraries a GPU container runtime bind-mounts as single files. Allowed only when the
# mount destination is in the containerd container spec (bound to the runtime, not to a name).
_DRIVER_LIBRARY = re.compile(r'/usr/lib(?:64)?(?:/x86_64-linux-gnu)?/lib(?:cuda|cudadebugger|nvidia-[a-z0-9-]+|nvcuvid|'
                             r'nvoptix|nvidia)\.so(?:\.[0-9]+)*')
# The OCI spec runc actually executed for a containerd (runc v2 shim) task: the bundle the GPU
# runtime wrapper (`nvidia-container-runtime`) rewrites before it calls runc. Its CDI/JIT-CDI
# edits (driver library bind mounts, `nvidia-cdi-hook` hooks, `NVIDIA_CTK_LIBCUDA_DIR`) are
# applied to this file only, never to the container record `ctr containers info` returns.
RUNTIME_BUNDLE_ROOT = '/run/containerd/io.containerd.runtime.v2.task/k8s.io'
RUNTIME_SPEC_LIMIT = 2 * 1024 * 1024
LD_CACHE = '/etc/ld.so.cache'
# GPU container toolkit hook programs (CDI hook CLI and the legacy prestart hook).
_TOOLKIT_CDI_HOOKS = frozenset({'nvidia-cdi-hook', 'nvidia-ctk'})
_TOOLKIT_LEGACY_HOOK = 'nvidia-container-runtime-hook'
_HOOK_STAGES = ('prestart', 'createRuntime', 'createContainer', 'startContainer')
MAX_SYMLINK_HOPS = 8
# Kubernetes reports a container start time in whole seconds.
START_RESOLUTION_NS = 1_000_000_000


class NodeScopeError(ValueError):
    pass


def overlay_code(target):
    """`{path: sha256}` of the hashed overlay code declaration, or None when absent.

    The declaration is closed: absolute container paths, SHA-256 values, the declared
    middleware argument list equal to the target's own overlay middleware arguments.
    """
    declared = target.get('guard_overlay_code') if type(target) is dict else None
    if declared is None:
        return None
    from .kubernetes_normal_startup_load import sensor_overlay
    try:
        if (type(declared) is not dict or set(declared) != {'schema', 'files', 'args'}
                or declared['schema'] != OVERLAY_CODE_SCHEMA or type(declared['files']) is not list
                or not 0 < len(declared['files']) <= MAX_OVERLAY_FILES or type(declared['args']) is not list):
            raise ValueError
        files = {}
        for row in declared['files']:
            if (type(row) is not dict or set(row) != {'path', 'sha256'} or type(row['path']) is not str
                    or not _ABS.fullmatch(row['path']) or '..' in row['path'].split('/')
                    or type(row['sha256']) is not str or not _SHA.fullmatch(row['sha256']) or row['path'] in files):
                raise ValueError
            files[row['path']] = row['sha256']
        _, overlay_args = sensor_overlay(target)
        if declared['args'] != overlay_args[:2]:
            raise ValueError
        return files
    except (KeyError, TypeError, ValueError):
        raise NodeScopeError('SUP04_OVERLAY_CODE_DECLARATION_INVALID') from None


def _argv(value):
    return type(value) is list and bool(value) and all(type(item) is str and item for item in value)


def validate_launch_policy(value):
    """`approved_launch`: the approved entrypoint(s) and the approved code-selection items (closed).

    Two closed shapes: one approved Pod command (`entrypoint`, Pack@41 2026-12-04), or more than
    one (`entrypoints`, a list of distinct Pod commands; VE-NURI 2026-12-13 amendment, when the
    enterprise approves more than one engine's launch). A running Pod command matches only an
    exact listed command.
    """
    keys = set(value) if type(value) is dict else set()
    single = keys == {'entrypoint', 'code_selection_args', 'code_selection_env'}
    several = keys == {'entrypoints', 'code_selection_args', 'code_selection_env'}
    if (not (single or several)
            or single and not _argv(value['entrypoint'])
            or several and (type(value['entrypoints']) is not list or not value['entrypoints']
                            or not all(_argv(item) for item in value['entrypoints'])
                            or len({tuple(item) for item in value['entrypoints']}) != len(value['entrypoints']))
            or any(type(value[key]) is not list or any(type(item) is not str or not item for item in value[key])
                   or len(set(value[key])) != len(value[key]) for key in ('code_selection_args', 'code_selection_env'))):
        raise ValueError('approved_launch must be {entrypoint: [str] or entrypoints: [[str]], '
                         'code_selection_args: [str], code_selection_env: [str]}')
    return value


def approved_entrypoints(launch):
    """The approved Pod commands of a validated `approved_launch`, in policy order."""
    return [list(item) for item in launch['entrypoints']] if 'entrypoints' in launch else [list(launch['entrypoint'])]


def surface(env):
    """The code-selection surface of this engine version, or None (adapter data only)."""
    from guard.adapters import code_selection_surface
    try:
        value = code_selection_surface.lookup(env.engine.name, env.engine.version)
    except Exception:
        return None
    if (type(value) is not dict or set(value) != {'source_reviewed', 'args', 'env', 'secondary_args', 'secondary_env'}
            or type(value['source_reviewed']) is not bool
            or any(type(value[key]) is not list or any(type(v) is not str for v in value[key])
                   for key in ('args', 'env', 'secondary_args', 'secondary_env'))):
        return None
    # The parser spellings of this release (adapter data); absent or malformed, the consumers
    # keep exact matching and report the forms unavailable (`launch_arg_forms`).
    try:
        forms = launch_arg_forms.validate(code_selection_surface.arg_forms(env.engine.name, env.engine.version))
    except Exception:
        forms = None
    if forms is not None:
        value = {**value, 'arg_forms': forms}
    return value


# ---------------------------------------------------------------------------
# The fixed node reader. Input on stdin: {"pid": int, "dirs": [container paths]}. It reads
# /proc of the selected container task, its cgroup siblings and the listed directories
# through /proc/<pid>/root. Output: processes (argv, environ for in-process use by guard,
# executable mappings), the root mount (upperdir host path) and file rows.
READER = r'''
import hashlib,json,os,re,stat,sys
req=json.loads(sys.stdin.buffer.read(65537))
pid=int(req["pid"]);dirs=req["dirs"][:64];maxf=4096;maxb=16*1024*1024
if pid<1:raise ValueError()
def rd(p,cap):
    with open(p,"rb") as f:raw=f.read(cap+1)
    if len(raw)>cap:raise ValueError()
    return raw
group=rd("/proc/%d/cgroup"%pid,16384).decode().strip().splitlines()
path=[l.split(":",2)[2] for l in group if l.startswith("0::")]
if len(path)!=1:raise ValueError()
procs=sorted(int(v) for v in rd("/sys/fs/cgroup"+path[0]+"/cgroup.procs",65536).split())[:64]
def ticks(p):
    t=rd("/proc/%d/stat"%p,8192).decode();return int(t[t.rfind(")")+2:].split()[19])
def mounts(p):
    out=[]
    for line in rd("/proc/%d/mountinfo"%p,262144).decode().splitlines():
        parts=line.split();sep=parts.index("-")
        out.append({"point":parts[4],"options":parts[5],"type":parts[sep+1],"source":parts[sep+2],"super":parts[sep+3]})
    return out
plist=[]
for p in procs:
    try:
        argv=[a.decode("utf-8","replace") for a in rd("/proc/%d/cmdline"%p,131072).split(b"\0")[:-1]]
        env={}
        for item in rd("/proc/%d/environ"%p,262144).split(b"\0"):
            k,s,v=item.partition(b"=")
            if s:env[k.decode("utf-8","replace")]=v.decode("utf-8","replace")
        maps=set()
        for line in rd("/proc/%d/maps"%p,8388608).decode("utf-8","replace").splitlines():
            parts=line.split(None,5)
            if len(parts)==6 and parts[1][2]=="x" and parts[5].startswith("/"):maps.add(parts[5].removesuffix(" (deleted)"))
        st=os.stat("/proc/%d"%p)
        plist.append({"pid":p,"start_ticks":ticks(p),"uid":st.st_uid,"argv":argv,"environ":env,"maps":sorted(maps)[:4096]})
    except FileNotFoundError:continue
root="/proc/%d/root"%pid
files=[];truncated=False
def emit(cpath,full,st):
    row={"path":cpath,"size":st.st_size,"uid":st.st_uid,"mode":st.st_mode,"ctime_ns":st.st_ctime_ns,"sha256":None}
    if stat.S_ISREG(st.st_mode) and st.st_size<=maxb:
        fd=os.open(full,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        try:
            h=hashlib.sha256()
            with os.fdopen(fd,"rb",closefd=False) as s:
                while c:=s.read(1048576):h.update(c)
            a=os.fstat(fd)
            if (a.st_size,a.st_mtime_ns,a.st_ctime_ns)==(st.st_size,st.st_mtime_ns,st.st_ctime_ns):row["sha256"]=h.hexdigest()
        finally:os.close(fd)
    files.append(row)
for d in dirs:
    if not d.startswith("/") or ".." in d.split("/"):continue
    base=root+d
    try:top=os.stat(base,follow_symlinks=False)
    except OSError:continue
    if not stat.S_ISDIR(top.st_mode):continue
    for cur,subdirs,names in os.walk(base,followlinks=False):
        subdirs.sort()
        for n in sorted(names):
            if len(files)>=maxf:truncated=True;break
            full=os.path.join(cur,n);st=os.stat(full,follow_symlinks=False)
            emit(full[len(root):],full,st)
        if truncated:break
upper=[];utrunc=False
rootmount=[m for m in mounts(pid) if m["point"]=="/"]
if len(rootmount)==1 and rootmount[0]["type"]=="overlay":
    opts=dict(o.partition("=")[::2] for o in rootmount[0]["super"].split(","))
    up=opts.get("upperdir","")
    if up.startswith("/") and os.path.isdir(up):
        for cur,subdirs,names in os.walk(up,followlinks=False):
            subdirs.sort()
            for n in sorted(names):
                if len(upper)>=maxf:utrunc=True;break
                full=os.path.join(cur,n);st=os.stat(full,follow_symlinks=False)
                upper.append({"path":full[len(up):],"size":st.st_size,"uid":st.st_uid,"mode":st.st_mode,"ctime_ns":st.st_ctime_ns,
                              "whiteout":stat.S_ISCHR(st.st_mode) and st.st_rdev==0,
                              "link":os.readlink(full)[:4096] if stat.S_ISLNK(st.st_mode) else None})
            if utrunc:break
print(json.dumps({"task_pid":pid,"task_start_ticks":ticks(pid),"processes":plist,"mounts":mounts(pid),
                  "root_mount_type":rootmount[0]["type"] if len(rootmount)==1 else None,"upper":upper,"upper_truncated":utrunc,
                  "files":files,"files_truncated":truncated},sort_keys=True))
'''
READER_SHA256 = sha256_hex(READER.encode())


def run_reader(pid, dirs, *, runner=None, timeout=20):
    """One bounded read through the fixed reader; raises NodeScopeError on any failure."""
    if type(pid) is not int or pid < 1 or type(dirs) is not list or len(dirs) > 64:
        raise NodeScopeError('SUP04_NODE_SCOPE_REQUEST_INVALID')
    run = runner or capture_pipes
    try:
        result = run(['sudo', '-n', 'python3', '-I', '-S', '-B', '-c', READER],
                     timeout=timeout, env_extra={}, max_stdout_bytes=READER_OUTPUT_LIMIT, max_stderr_bytes=4096,
                     input_bytes=json.dumps({'pid': pid, 'dirs': dirs}).encode())
        capture = result.get('capture', {})
        raw = result.get('stdout_bytes')
        if (result.get('returncode') != 0 or type(raw) is not bytes or capture.get('complete') is not True
                or capture.get('truncated') is not False or capture.get('timed_out') is not False):
            raise ValueError
        value = strict_json(raw, limit=READER_OUTPUT_LIMIT)
        if (type(value) is not dict or value.get('task_pid') != pid or type(value.get('processes')) is not list
                or type(value.get('files')) is not list or type(value.get('upper')) is not list
                or type(value.get('mounts')) is not list):
            raise ValueError
        return value
    except NodeScopeError:
        raise
    except Exception:
        raise NodeScopeError('SUP04_NODE_SCOPE_READ_UNAVAILABLE') from None


def _is_code(path):
    name = PurePosixPath(path).name
    return (name in CODE_NAMES or name.endswith(CODE_SUFFIXES) or name.endswith(ARTIFACT_SUFFIXES)
            or '.so.' in name)


def _runtime_artifact(path, row, cache_dirs, engine_uid, started_ns):
    """Narrow runtime class: under a named compile cache, engine UID, changed after start, artifact form."""
    roots = [PurePosixPath(c) for c in cache_dirs if _under(path, [c])]
    if not roots:
        return False
    parts = PurePosixPath(path).relative_to(max(roots, key=lambda r: len(str(r)))).parts
    return (bool(parts) and all(_ARTIFACT_NAME.fullmatch(part) for part in parts)
            and parts[-1].endswith(ARTIFACT_SUFFIXES)
            and type(engine_uid) is int and row.get('uid') == engine_uid
            and type(started_ns) is int and type(row.get('ctime_ns')) is int and row['ctime_ns'] >= started_ns)


def _under(path, roots):
    value = PurePosixPath(path)
    return any(value == PurePosixPath(root) or value.is_relative_to(PurePosixPath(root)) for root in roots)


def _mount_for(path, mounts):
    best = None  # Longest point; at equal points the later mount (mountinfo order) covers the earlier.
    for mount in mounts:
        point = mount.get('point')
        if type(point) is str and _under(path, [point]) and (best is None or len(point) >= len(best['point'])):
            best = mount
    return best


def code_dirs(processes):
    """Import/library directories named by the processes' environment (values used, never stored)."""
    dirs = set()
    for process in processes:
        env = process.get('environ') if type(process.get('environ')) is dict else {}
        for entry in (env.get('PYTHONPATH') or '').split(':'):
            if entry.startswith('/'):
                dirs.add(entry)
        home = env.get('HOME')
        if home and home.startswith('/') and 'PYTHONNOUSERSITE' not in env:
            dirs.add(home.rstrip('/') + '/.local/lib')
        hf = env.get('HF_MODULES_CACHE') or ((env.get('HF_HOME') or (home or '') + '/.cache/huggingface') + '/modules')
        if hf.startswith('/'):
            dirs.add(hf)
        for name in COMPILE_CACHE_ENV:
            value = env.get(name)
            if value and value.startswith('/'):
                dirs.add(value)
    return sorted(dirs)[:64]


def runtime_spec_evidence(spec):
    """Driver binding evidence of one executed OCI spec (pure), or None when it is not a spec.

    `driver_mounts`: destinations of read-only single-file bind mounts of a driver library whose
    source is an absolute path of the same file name (the GPU runtime's library injection).
    `toolkit_hooks`: GPU container toolkit hooks (stage, program path, arguments; no environment).
    `ldcache_hook`: a toolkit hook that regenerates the dynamic linker cache ran (CDI
    `update-ldcache`, or the legacy prestart hook whose CLI runs ldconfig).
    """
    if type(spec) is not dict or type(spec.get('mounts')) is not list:
        return None
    mounts = set()
    for row in spec['mounts']:
        if type(row) is not dict:
            continue
        dest, source, options = row.get('destination'), row.get('source'), row.get('options')
        if (type(dest) is not str or type(source) is not str or type(options) is not list
                or any(type(option) is not str for option in options)):
            continue
        if (_DRIVER_LIBRARY.fullmatch(dest) and source.startswith('/') and '..' not in source.split('/')
                and PurePosixPath(source).name == PurePosixPath(dest).name
                and 'ro' in options and 'rw' not in options
                and ('bind' in options or 'rbind' in options or row.get('type') == 'bind')):
            mounts.add(dest)
    hooks, ldcache, hooks_value = [], False, spec.get('hooks') or {}
    if type(hooks_value) is not dict:
        hooks_value = {}
    for stage in _HOOK_STAGES:
        for hook in hooks_value.get(stage) or []:
            if type(hook) is not dict or type(hook.get('path')) is not str or not hook['path'].startswith('/'):
                continue
            args = hook.get('args') if type(hook.get('args')) is list else []
            args = [arg for arg in args if type(arg) is str][:64]
            program = PurePosixPath(hook['path']).name
            if program in _TOOLKIT_CDI_HOOKS:
                if 'update-ldcache' in args and stage != 'startContainer':
                    ldcache = True
            elif program == _TOOLKIT_LEGACY_HOOK:
                if stage == 'prestart' and 'prestart' in args:
                    ldcache = True
            else:
                continue
            hooks.append({'stage': stage, 'path': hook['path'], 'args': [arg[:1024] for arg in args]})
    return {'driver_mounts': sorted(mounts), 'toolkit_hooks': hooks, 'ldcache_hook': ldcache}


def _injected_driver_files(upper, mounts, evidence, started_ns):
    """{path: {'kind', 'path', 'bound_to'}} for upper-layer rows bound to the GPU runtime injection.

    Only root-owned rows changed before the container started (the runtime hooks run while the
    task is created, before its start; `started_ns` is the start time floored to the second, so
    the bound is the end of that second). Only these, never a name alone:
    - `bind_mount_target`: an empty root-owned regular file at the exact destination of a
      read-only driver library bind mount of the executed spec, with that read-only mount live
      at exactly that point (the placeholder runc creates for the mount);
    - `driver_symlink`: a root-owned symlink with a driver library name, a toolkit hook in the
      spec, whose target chain (through other such symlinks) ends at such a bound destination;
    - `ld_cache`: a root-owned regular `/etc/ld.so.cache` when a toolkit hook that regenerates
      it ran and at least one driver library is bound.
    """
    if evidence is None or type(started_ns) is not int:
        return {}
    # The last mount at a point in mountinfo order is the one the container sees.
    top = {}
    for mount in mounts:
        if type(mount.get('point')) is str:
            top[mount['point']] = mount
    bound = {dest for dest in evidence['driver_mounts']
             if dest in top and 'ro' in str(top[dest].get('options', '')).split(',')}
    before_start = started_ns + START_RESOLUTION_NS
    rows = {row['path']: row for row in upper
            if not row.get('whiteout') and type(row.get('path')) is str and row.get('uid') == 0
            and type(row.get('ctime_ns')) is int and row['ctime_ns'] < before_start}

    def mode(row):
        return row.get('mode') if type(row.get('mode')) is int else 0

    out = {}
    for path, row in rows.items():
        if row.get('uid') != 0:
            continue
        if path in bound and stat.S_ISREG(mode(row)) and row.get('size') == 0:
            out[path] = {'kind': 'bind_mount_target', 'path': path, 'bound_to': path}
    for path, row in rows.items():
        if (row.get('uid') != 0 or not stat.S_ISLNK(mode(row)) or not _DRIVER_LIBRARY.fullmatch(path)
                or not evidence['toolkit_hooks']):
            continue
        current, seen = row, {path}
        for _ in range(MAX_SYMLINK_HOPS):
            link = current.get('link')
            if type(link) is not str or not link:
                break
            target = posixpath.normpath(link if link.startswith('/') else
                                        posixpath.join(posixpath.dirname(current['path']), link))
            if target in bound:
                out[path] = {'kind': 'driver_symlink', 'path': path, 'bound_to': target}
                break
            following = rows.get(target)
            if (following is None or target in seen or following.get('uid') != 0
                    or not stat.S_ISLNK(mode(following)) or not _DRIVER_LIBRARY.fullmatch(target)):
                break
            seen.add(target)
            current = following
    ld = rows.get(LD_CACHE)
    if (ld is not None and ld.get('uid') == 0 and stat.S_ISREG(mode(ld)) and evidence['ldcache_hook'] and bound):
        out[LD_CACHE] = {'kind': 'ld_cache', 'path': LD_CACHE, 'bound_to': None}
    return out


def classify(raw, *, overlay, launch, surface_value, overlay_args, engine_uid, started_ns, pod_command,
             spec_mounts=None, runtime_spec=None):
    """Classify one reader result; pure. Returns the evidence document (no environment values).

    `overlay` is `overlay_code(target)` ({path: sha256} or None). `launch` is the validated
    `approved_launch`. `surface_value` is the reviewed code-selection surface (or None).
    `runtime_spec` is `runtime_spec_evidence()` of the OCI spec the runtime executed (None when
    it was not read). `spec_mounts` is a set of spec mount destinations (None when not read);
    when absent it is the read-only driver bind mounts of `runtime_spec`. A single-file driver
    library mapping, and the upper-layer files the GPU runtime injection writes (mount
    placeholders, their symlinks, the regenerated linker cache), are classified only against them.
    """
    gaps, unapproved, overlay_seen, runtime = set(), [], [], []
    processes = raw['processes']
    if not processes or len(processes) > MAX_PROCESSES:
        gaps.add('SUP04_NODE_SCOPE_PROCESSES_UNAVAILABLE')
    if raw.get('files_truncated') or raw.get('upper_truncated'):
        gaps.add('SUP04_NODE_SCOPE_TRUNCATED')
    if raw.get('root_mount_type') != 'overlay':
        gaps.add('SUP04_NODE_SCOPE_ROOT_MOUNT_UNCLASSIFIED')
    if surface_value is None:
        gaps.add('SUP04_CODE_SELECTION_SURFACE_UNAVAILABLE')
    elif surface_value['source_reviewed'] is not True:
        gaps.add('SUP04_CODE_SELECTION_SURFACE_UNREVIEWED')
    if overlay is None:
        gaps.add('SUP04_OVERLAY_CODE_UNDECLARED')
    overlay = overlay or {}
    dirs = code_dirs(processes)
    cache_dirs = sorted({p['environ'][name] for p in processes for name in COMPILE_CACHE_ENV
                         if type(p.get('environ')) is dict and str(p['environ'].get(name, '')).startswith('/')})
    def written_by_this_run(row):
        # Code the engine's own UID wrote after the container started may be the engine's own
        # runtime output; it is not attributed to a supplier, so it blocks PASS without a FAIL.
        return (type(engine_uid) is int and row.get('uid') == engine_uid and type(started_ns) is int
                and type(row.get('ctime_ns')) is int and row['ctime_ns'] >= started_ns)

    unattributed = []
    if spec_mounts is None and runtime_spec is not None:
        spec_mounts = set(runtime_spec['driver_mounts'])
    injected = _injected_driver_files(raw['upper'], raw['mounts'], runtime_spec, started_ns)
    # 1. writable upper layer: every code-like or executable file is outside the approved image,
    # except files bound to the GPU runtime injection evidence (recorded in their own list).
    for row in raw['upper']:
        if row.get('whiteout'):
            continue
        if _is_code(row['path']) or (type(row.get('mode')) is int and stat.S_ISREG(row['mode']) and row['mode'] & 0o111):
            if row['path'] in injected:
                continue
            if written_by_this_run(row):
                unattributed.append(row['path'])
            else:
                unapproved.append({'kind': 'upper_layer_code', 'path': row['path']})
    # 2. code-like files on import paths and compile caches (container view).
    listed = {}
    for row in raw['files']:
        path = row['path']
        listed[path] = row
        if not _is_code(path):
            continue  # Data files (configs, weights, caches of data) are not code.
        if overlay.get(path) is not None:
            if row.get('sha256') == overlay[path]:
                overlay_seen.append(path)
                continue
            if row.get('sha256') is None:
                gaps.add('SUP04_OVERLAY_FILE_UNHASHED')
                continue
        if _runtime_artifact(path, row, cache_dirs, engine_uid, started_ns):
            runtime.append(path)
            continue
        if written_by_this_run(row):
            unattributed.append(path)
            continue
        unapproved.append({'kind': 'import_path_code', 'path': path, 'sha256': row.get('sha256')})
    if unattributed:
        gaps.add('SUP04_RUNTIME_CODE_UNATTRIBUTED')
    # Declared overlay files on a listed import path must be present with their bytes.
    for path in overlay:
        if _under(path, dirs) and path not in overlay_seen and path in listed:
            gaps.add('SUP04_OVERLAY_FILE_CHANGED')
    # 3. process launch items against the approved launch.
    surface_args = set((surface_value or {}).get('args', []))
    surface_env = set((surface_value or {}).get('env', []))
    approved_args = set(launch['code_selection_args'])
    approved_env = set(launch['code_selection_env'])
    declared_args = list(overlay_args[:2])
    launch_items, env_names = [], {}
    # Parser spellings of this release (`launch_arg_forms`): underscores, dotted keys and short
    # aliases fold onto a listed name; an argument file or an abbreviation of a listed name is not
    # read from argv, so it keeps the scope incomplete instead of becoming a launch fact.
    forms = (surface_value or {}).get('arg_forms')
    if surface_value is not None and forms is None:
        gaps.add('SUP04_LAUNCH_ARG_FORMS_UNAVAILABLE')
    for process in processes:
        argv = process.get('argv') if type(process.get('argv')) is list else []
        if forms is not None:
            selections, unresolved = launch_arg_forms.match(argv, surface_args, forms)
            if unresolved:
                gaps.add('SUP04_LAUNCH_ARG_FORM_UNRESOLVED')
        else:
            selections = [(index, a.partition('=')[0]) for index, a in enumerate(argv)
                          if type(a) is str and a.startswith('--') and a.partition('=')[0] in surface_args]
        middleware = [index for index, option in selections if option == '--middleware']
        for index, option in selections:
            if option not in approved_args:
                # The declared overlay pair is excused only as the one --middleware item, in its
                # exact two-item spelling; any other spelling or a second one stays a launch item.
                if (option == '--middleware' and declared_args and declared_args[0] == '--middleware'
                        and middleware == [index] and argv[index:index + 2] == declared_args):
                    continue
                launch_items.append({'kind': 'code_selection_arg', 'name': option, 'pid': process['pid']})
        env = process.get('environ') if type(process.get('environ')) is dict else {}
        for name, value in env.items():
            env_names.setdefault(name, set()).add(sha256_hex(value.encode('utf-8', 'replace')))
            if (name in surface_env or name in CODE_LOADER_ENV) and name not in approved_env:
                launch_items.append({'kind': 'code_selection_env', 'name': name, 'pid': process['pid']})
    if type(pod_command) is not list:
        # No explicit Pod command (the image entrypoint, covered by the digest) or an unread
        # spec: not a launch fact, so the scope stays incomplete instead of a confirmed item.
        gaps.add('SUP04_LAUNCH_COMMAND_UNAVAILABLE')
    elif pod_command not in approved_entrypoints(launch):
        launch_items.append({'kind': 'entrypoint', 'name': 'command'})
    unapproved.extend({key: value for key, value in item.items() if key != 'pid'} for item in launch_items)
    # 4. executable mappings outside the image root and the classified files.
    unclassified, drivers = set(), set()
    for process in processes:
        for path in process.get('maps') or []:
            mount = _mount_for(path, raw['mounts'])
            if mount is None:
                unclassified.add(path)
            elif mount['point'] == '/':
                continue  # lower layers (image digest) or the upper layer listed above
            elif path in overlay_seen or path in runtime or path in unattributed:
                continue
            elif path in listed and any(item.get('path') == path for item in unapproved):
                continue
            elif (mount['point'] == path and _DRIVER_LIBRARY.fullmatch(path)
                  and 'ro' in str(mount.get('options', '')).split(',')
                  and spec_mounts is not None and path in spec_mounts):
                drivers.add(path)
            else:
                unclassified.add(path)
    if unclassified:
        gaps.add('SUP04_EXECUTABLE_MAPPING_UNCLASSIFIED')
    unique = []
    for item in unapproved:
        if item not in unique:
            unique.append(item)
    return {'schema': SCHEMA, 'reader_sha256': READER_SHA256,
            'processes': [{'pid': p['pid'], 'start_ticks': p['start_ticks'], 'uid': p.get('uid'),
                           'argv_options': sorted({a.partition('=')[0] for a in p.get('argv', []) if str(a).startswith('--')}),
                           'environment_names': sorted(p.get('environ', {}))} for p in processes],
            'environment_value_sha256': {name: sorted(values) for name, values in sorted(env_names.items())},
            'code_dirs': dirs, 'compile_cache_dirs': cache_dirs,
            'declared_overlay_files': sorted(set(overlay_seen)),
            'runtime_compile_artifacts': sorted(set(runtime)),
            'runtime_injected_driver_libraries': sorted(drivers),
            'runtime_injected_driver_files': [injected[path] for path in sorted(injected)],
            'runtime_spec': runtime_spec,
            'unattributed_runtime_code': sorted(set(unattributed))[:256],
            'unclassified_mappings': sorted(unclassified)[:256],
            'execution_code_unapproved': sorted(unique, key=canonical_json),
            'gaps': sorted(gaps)}


def stable_identity(raw):
    """Process identity facts compared before and after (no values stored)."""
    return sorted((p['pid'], p['start_ticks'], sha256_hex(canonical_json(p.get('argv'))),
                   sha256_hex(canonical_json(p.get('environ'))), sha256_hex(canonical_json(p.get('maps'))))
                  for p in raw['processes'])


def executed_runtime_spec(container_id, task_pid, *, runner=None, timeout=5):
    """`runtime_spec_evidence()` of the OCI spec runc executed for this task, or None.

    The spec is the task bundle's `config.json`, bound to the proved task by the bundle's own
    `init.pid`. The container record (`ctr containers info`) is not used: a GPU runtime wrapper
    (`nvidia-container-runtime`, CDI or JIT-CDI mode) applies its driver library mounts and
    hooks to the bundle only, so the record never names them.
    """
    run = runner or capture_pipes
    try:
        if (type(container_id) is not str or re.fullmatch(r'[0-9a-f]{64}', container_id) is None
                or type(task_pid) is not int or task_pid < 1):
            raise ValueError
        bundle = f'{RUNTIME_BUNDLE_ROOT}/{container_id}'

        def read(name, limit):
            result = run(['sudo', '-n', 'cat', '--', f'{bundle}/{name}'], timeout=timeout, env_extra={},
                         max_stdout_bytes=limit, max_stderr_bytes=4096)
            capture = result.get('capture', {})
            raw = result.get('stdout_bytes')
            if (result.get('returncode') != 0 or type(raw) is not bytes or capture.get('complete') is not True
                    or capture.get('truncated') is not False):
                raise ValueError
            return raw

        if read('init.pid', 64).decode('ascii').strip() != str(task_pid):
            raise ValueError
        return runtime_spec_evidence(strict_json(read('config.json', RUNTIME_SPEC_LIMIT), limit=RUNTIME_SPEC_LIMIT))
    except Exception:
        return None


def collect(task, *, target, launch, surface_value, engine_uid, started_ns, pod_command, container_id=None,
            runner=None, timeout=20):
    """Before/after reads of one container task, classified. Returns the evidence document.

    `task` is `{'pid', 'start_ticks'}` from the verified node image proof receipt; the
    reader's own task start ticks must equal it on every read. `complete` is True only
    when the reads agree, nothing is truncated or unclassified and every gap is absent.
    """
    from .kubernetes_normal_startup_load import sensor_overlay
    try:
        overlay = overlay_code(target)
        _, overlay_args = sensor_overlay(target)
    except ValueError as error:
        overlay, overlay_args = None, []
        early = [str(error) if str(error).startswith('SUP04_') else 'SUP04_OVERLAY_CODE_DECLARATION_INVALID']
    else:
        early = []
    before = run_reader(task['pid'], [], runner=runner, timeout=timeout)
    dirs = code_dirs(before['processes'])
    first = run_reader(task['pid'], dirs, runner=runner, timeout=timeout)
    after = run_reader(task['pid'], dirs, runner=runner, timeout=timeout)
    runtime_spec = (executed_runtime_spec(container_id, task['pid'], runner=runner)
                    if container_id is not None else None)
    if engine_uid is None:
        # The engine UID is the selected task's own process UID, never a declared value.
        engine_uid = next((p.get('uid') for p in first['processes'] if p.get('pid') == task['pid']), None)
    document = classify(first, overlay=overlay, launch=launch, surface_value=surface_value, overlay_args=overlay_args,
                        engine_uid=engine_uid, started_ns=started_ns, pod_command=pod_command, runtime_spec=runtime_spec)
    gaps = set(document['gaps']) | set(early)
    if container_id is not None and runtime_spec is None:
        gaps.add('SUP04_RUNTIME_SPEC_UNAVAILABLE')
    if any(value['task_start_ticks'] != task['start_ticks'] for value in (before, first, after)):
        gaps.add('SUP04_NODE_SCOPE_TASK_CHANGED')
    if not (stable_identity(before) == stable_identity(first) == stable_identity(after)):
        gaps.add('SUP04_NODE_SCOPE_PROCESSES_CHANGED')
    if sha256_hex(canonical_json(first['files'])) != sha256_hex(canonical_json(after['files'])) \
            or sha256_hex(canonical_json(first['upper'])) != sha256_hex(canonical_json(after['upper'])):
        gaps.add('SUP04_NODE_SCOPE_FILES_CHANGED')
    document['gaps'] = sorted(gaps)
    document['complete'] = not gaps
    return document
