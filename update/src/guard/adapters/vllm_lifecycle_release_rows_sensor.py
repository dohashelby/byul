"""Release rows for the immutable native /8 base, supplied as rendered data (SPEC).

Same configuration as the 0.30.0 release profile (/25), but the profile, schema,
commit and exact rows come from the catalog row appended as SPEC
(`vllm_lifecycle_release_catalog.render_source`). One template serves every
catalog release; no observation code is added or copied per release. Modules
without a reviewed row keep the previous pin, so the base records them as
unverified and leaves them uninstrumented. No engine imports or installation
occur on module import.
"""
from __future__ import annotations
import hashlib
import os
import stat
import sys
import types

SPEC = None
_BASE = None


def source_rows(base_sources):
    """The base table with this release's reviewed rows; every other module keeps its previous pin."""
    rows = SPEC['rows']
    if set(rows) - set(base_sources):
        raise ValueError("LIFECYCLE_RELEASE_ROWS_UNAVAILABLE")
    return {**base_sources, **rows}


def _dependency():
    directory = os.open('/guard-lifecycle', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fd = os.open('guard_lifecycle_base.py', os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    finally:
        os.close(directory)
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= 262144:
            raise ValueError('LIFECYCLE_RELEASE_BASE_UNAVAILABLE')
        with os.fdopen(fd, 'rb', closefd=False) as stream:
            raw = stream.read(262145)
        after = os.fstat(fd)
        fields = ('st_dev', 'st_ino', 'st_mode', 'st_size', 'st_mtime_ns', 'st_ctime_ns')
        if (any(getattr(before, k) != getattr(after, k) for k in fields) or len(raw) != before.st_size
                or hashlib.sha256(raw).hexdigest() != SPEC['base_sha256']):
            raise ValueError('LIFECYCLE_RELEASE_BASE_UNAVAILABLE')
        return raw
    finally:
        os.close(fd)


def configure(base):
    """Configure only a private exact-byte /8 module; the installed /8 stays unchanged."""
    if sys.implementation.name != 'cpython' or sys.version_info[:2] != (3, 12) or sys.flags.optimize != 0:
        raise ValueError('LIFECYCLE_RELEASE_RUNTIME_UNAVAILABLE')
    base.SOURCE_SHA = source_rows(base.SOURCE_SHA)
    base.PROFILE, base.SCHEMA, base.COMMIT = SPEC['profile'], SPEC['schema'], SPEC['commit']
    base.__file__ = __file__
    return base


def _private_base():
    raw = _dependency()
    base = types.ModuleType('_guard_lifecycle_release_rows_private_base')
    base.__file__ = '/guard-lifecycle/guard_lifecycle_base.py'
    exec(compile(raw, base.__file__, 'exec', dont_inherit=True, optimize=0), base.__dict__)
    return base


def install(path=None):
    global _BASE
    if _BASE is not None:
        return False
    try:
        base = configure(_private_base())
        if not base.install(path):
            return False
        _BASE = base
        return True
    except Exception:
        return False


class Middleware:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if _BASE is None:
            return await self.app(scope, receive, send)
        return await _BASE.Middleware(self.app)(scope, receive, send)


def seal(path='/guard-lifecycle/settings.json'):
    return (_BASE if _BASE is not None else _private_base()).seal(path)


def main():
    if sys.argv[1:] != ['--seal']:
        raise SystemExit('NATIVE_SENSOR_SEAL_ARGUMENTS_REQUIRED')
    try:
        seal()
    except Exception:
        raise SystemExit('NATIVE_SENSOR_SEAL_UNAVAILABLE') from None
