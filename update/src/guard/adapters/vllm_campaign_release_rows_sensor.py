"""One native lifecycle install over one catalog release's rows, composed from SPEC.

The /8 base and the release rows of one catalog release (rendered release-rows
template) carry the observers listed in SPEC['members'], each configured with that
release's exact rows, in list order:
- campaign variants (/41, /42; 2026-11-30 user decision A): initialization (/14),
  profiler (/15), termination (/23) and the REQ-12 output delivery member last, the
  0.31.0 /38 stacking order. The output member adds no source pin (its rows are empty):
  the release row already pins vllm.v1.engine.output_processor;
- stream variants (/43, /44): the /12 stream observer alone, as 0.31.0 runs /12 over /8.
Each member file is installed unchanged and loaded from its exact pinned bytes listed
in SPEC['files']. The shipped /37·/38 composite bytes are not touched. No engine
imports or installation occur on module import.
"""
from __future__ import annotations

import hashlib
import os
import stat
import types

SPEC = None
ROOT = '/guard-lifecycle'
MEMBER_FILES = {'initialization': 'guard_lifecycle_initialization.py', 'profiler': 'guard_lifecycle_profiler.py',
                'termination': 'guard_lifecycle_termination.py', 'stream': 'guard_lifecycle_stream.py',
                'output': 'guard_lifecycle_output.py'}
_BASE = None


def _read(name):
    directory = os.open(ROOT, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    finally:
        os.close(directory)
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= 262144:
            raise ValueError('CAMPAIGN_LIFECYCLE_DEPENDENCY_UNAVAILABLE')
        with os.fdopen(fd, 'rb', closefd=False) as stream:
            raw = stream.read(262145)
        after = os.fstat(fd)
        identity = lambda s: (s.st_dev, s.st_ino, s.st_mode, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
        if (len(raw) != before.st_size or identity(before) != identity(after)
                or hashlib.sha256(raw).hexdigest() != SPEC['files'][name]):
            raise ValueError('CAMPAIGN_LIFECYCLE_DEPENDENCY_UNAVAILABLE')
        return raw
    finally:
        os.close(fd)


def _load(filename, tag):
    module = types.ModuleType('_guard_campaign_release_' + tag)
    module.__file__ = ROOT + '/' + filename
    exec(compile(_read(filename), module.__file__, 'exec', dont_inherit=True, optimize=0), module.__dict__)
    return module


def _private_base():
    base = _load('guard_lifecycle_base.py', 'base')
    release = _load('guard_lifecycle_release.py', 'release')
    members = [(name, _load(MEMBER_FILES[name], name)) for name in SPEC['members']]
    release.configure(base)
    for name, member in members:
        rows = SPEC['rows'][name]
        if set(member.SOURCE_ADDITIONS) != set(rows):
            raise ValueError(name.upper() + '_RELEASE_ROWS_UNAVAILABLE')
        member.SOURCE_ADDITIONS = dict(rows)
    for _, member in members:
        member.configure(base)
    base.PROFILE, base.SCHEMA, base.COMMIT = SPEC['profile'], SPEC['schema'], SPEC['commit']
    base.__file__ = ROOT + '/guard_lifecycle_sensor.py'
    return base


def install(path=None):
    global _BASE
    if _BASE is not None:
        return False
    try:
        base = _private_base()
        installed = base.install(path, open_sink=True) if SPEC['open_sink'] else base.install(path)
        if not installed:
            return False
        _BASE = base
        return True
    except BaseException:
        return False


class Middleware:
    """Middleware entry kept identical to the shipped composites."""
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if _BASE is None:
            return await self.app(scope, receive, send)
        return await _BASE.Middleware(self.app)(scope, receive, send)


def seal(path='/guard-lifecycle/settings.json'):
    return (_BASE if _BASE is not None else _private_base()).seal(path)


def main():
    import sys
    if sys.argv[1:] != ['--seal']:
        raise SystemExit('CAMPAIGN_LIFECYCLE_SEAL_ARGUMENTS_REQUIRED')
    try:
        seal()
    except Exception:
        raise SystemExit('CAMPAIGN_LIFECYCLE_SEAL_UNAVAILABLE') from None
