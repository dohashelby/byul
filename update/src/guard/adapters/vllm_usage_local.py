"""vLLM local usage-report profile (OBS-04·OBS-05 local observation path).

Engine data moved here from `executors/kubernetes_usage_report.py` on 2026-12-13 with the same
values and the same reader bytes: the opt-out environment names, the report paths the reviewed
reader may stat, the effective report path per report root and the fixed stdlib reader itself.
`VllmProvider.evidence_contract("local_usage_profile")` answers `profile()` for every vLLM
release; an engine without such a reviewed profile answers None and the executor keeps settings
and reports uncollected. The reader runs in the engine container as PID 1's sibling and never
reads environment values other than the selected names.
"""
from copy import deepcopy

OPTOUT_SETTINGS = ("VLLM_NO_USAGE_STATS", "DO_NOT_TRACK")
REPORT_PATHS = frozenset({"/root/usage.jsonl", "/root/.config/vllm/usage_stats.json", "/home/guard/.config/vllm/usage_stats.json"})
EFFECTIVE_PATHS = {"cache-xdg": "/cache/config/vllm/usage_stats.json",
                   "root-default": "/root/.config/vllm/usage_stats.json",
                   "guard-default": "/home/guard/.config/vllm/usage_stats.json"}
# The stock usage source files a cache-xdg report root must match (`usage_report_source`).
SOURCE_ROOT = "/usr/local/lib/python3.12/dist-packages/vllm"
SOURCE_FILES = ("envs.py", "usage/usage_lib.py")
READER = (f"REPORT_PATHS = {sorted(REPORT_PATHS)!r}\nEFFECTIVE_PATHS = {EFFECTIVE_PATHS!r}\n"
          f"OPTOUTS = {OPTOUT_SETTINGS!r}\n" + r'''
import hashlib,json,os,stat,sys

def identity(info):
    return (info.st_dev, info.st_ino)

def checked_row(row, opened, missing=None):
    chain = []
    for parent, (name, fd) in enumerate(opened):
        selected = os.fstat(fd)
        if parent and identity(os.stat(name, dir_fd=opened[parent-1][1], follow_symlinks=False)) != identity(selected):
            return dict(path=row['path'], exists=None, readable=False)
        chain.append(hashlib.sha256(('%d:%d' % identity(selected)).encode('ascii')).hexdigest())
    if missing is not None:
        try:
            os.stat(missing, dir_fd=opened[-1][1], follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            return dict(path=row['path'], exists=None, readable=False)
    return dict(row, directory_chain=chain)

def file_metadata(path):
    row = dict(path=path, exists=None, readable=False)
    parts = path.lstrip('/').split('/')
    opened = [('/', os.open('/', os.O_DIRECTORY | os.O_RDONLY))]
    try:
        for name in parts[:-1]:
            try:
                child = os.open(name, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW, dir_fd=opened[-1][1])
            except FileNotFoundError:
                return checked_row(dict(path=path, exists=False, readable=True), opened, missing=name)
            except PermissionError:
                return dict(row, access='permission_denied')
            opened.append((name, child))
        directory = opened[-1][1]
        try:
            metadata = os.stat(parts[-1], dir_fd=directory, follow_symlinks=False)
        except FileNotFoundError:
            return checked_row(dict(path=path, exists=False, readable=True), opened, missing=parts[-1])
        except PermissionError:
            return dict(row, access='permission_denied')
        if not stat.S_ISREG(metadata.st_mode):
            return row
        fd = os.open(parts[-1], os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=directory)
        with os.fdopen(fd, 'rb') as stream:
            before = os.fstat(stream.fileno())
            if not stat.S_ISREG(before.st_mode) or (before.st_dev, before.st_ino) != (metadata.st_dev, metadata.st_ino):
                return row
            limit = 4 * 1024 * 1024
            raw = stream.read(limit + 1)
            end = os.fstat(stream.fileno())
            if (before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (end.st_size, end.st_mtime_ns, end.st_ctime_ns):
                return row
            if len(raw) > limit or len(raw) != end.st_size:
                return row
        current = os.stat(parts[-1], dir_fd=directory, follow_symlinks=False)
        if (current.st_dev, current.st_ino, current.st_ctime_ns) != (end.st_dev, end.st_ino, end.st_ctime_ns):
            return row
        return checked_row(dict(path=path, exists=True, readable=True, bytes=len(raw), lines=raw.count(b'\n'),
                                sha256=hashlib.sha256(raw).hexdigest()), opened)
    except OSError:
        return row
    finally:
        for _, fd in reversed(opened):
            os.close(fd)

def start_ticks():
    with open('/proc/1/stat', 'rb') as stream:
        return int(stream.read(4096).rsplit(b')', 1)[1].split()[19])

def selected_environment():
    with open('/proc/1/environ', 'rb') as stream:
        environment = stream.read(1048577)
    if len(environment) > 1048576:
        raise ValueError('usage process profile unavailable')
    names = (b'HOME', b'XDG_CONFIG_HOME', b'VLLM_CONFIG_ROOT', *(name.encode() for name in OPTOUTS))
    selected = {}
    for item in environment.split(b'\0'):
        name, sep, value = item.partition(b'=')
        if name not in names:
            continue
        if not sep or name in selected or name == b'VLLM_CONFIG_ROOT':
            raise ValueError('usage process profile unavailable')
        selected[name] = value
    return selected

def report_root(environment):
    home, xdg = environment.get(b'HOME'), environment.get(b'XDG_CONFIG_HOME')
    if home == b'/cache/home' and xdg == b'/cache/config':
        return 'cache-xdg'
    if home == b'/root' and xdg in (None, b'/root/.config'):
        return 'root-default'
    if home == b'/home/guard' and xdg in (None, b'/home/guard/.config'):
        return 'guard-default'
    raise ValueError('usage process profile unavailable')

allow_cache, *paths = sys.argv[2:]
if (sys.argv[1] != ','.join(OPTOUTS) or allow_cache not in ('0', '1')
        or not paths or not set(paths) <= set(REPORT_PATHS)):
    raise ValueError('usage report paths unavailable')
started = start_ticks()
environment = selected_environment()
root = report_root(environment)
settings = {name: environment.get(name.encode()) == b'1' for name in OPTOUTS}
effective = EFFECTIVE_PATHS[root]
files = [file_metadata(path) if path != effective or root != 'cache-xdg' or allow_cache == '1'
         else dict(path=path, exists=None, readable=False) for path in dict.fromkeys([*paths, effective])]
if selected_environment() != environment or start_ticks() != started:
    raise ValueError('usage process changed')
print(json.dumps(dict(files=files, settings=settings, process_start_ticks=started, report_root=root)))
''')


def profile():
    """The reviewed local usage-report profile (a fresh copy)."""
    return {"reader": READER, "optout_settings": list(OPTOUT_SETTINGS), "report_paths": sorted(REPORT_PATHS),
            "effective_paths": deepcopy(EFFECTIVE_PATHS), "source_root": SOURCE_ROOT,
            "source_files": list(SOURCE_FILES)}
