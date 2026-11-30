"""One native lifecycle install for every campaign check of one engine version.

2026-11-30 user decision A: one engine Pod per version carries one lifecycle
session shared by LIF-07, LIF-10, LIF-12, LIF-14, REQ-05 and REQ-12. Each member
sensor is installed unchanged next to this file and loaded from its exact pinned
bytes; its own `configure(base)` stacks its observer over the previous one, as
/26 already does for the initialization rows. Code contracts cover each member's
own functions only, so stacking keeps every member's contract. Instrumented
modules do not overlap (initialization: multiproc executor; profiler: wrapper,
gpu worker, API router; termination: PEP 669 monitoring of scheduler and runner).

Profiles:
- /38 (vLLM 0.31.0): /8 base + /14 initialization + /15 profiler + /23 termination
  (the termination writer brings CHECKPOINT rows for prefix reads without sealing).
"""
from __future__ import annotations

import hashlib
import os
import stat
import types

CAMPAIGN_031_PROFILE = 'vllm-native-lifecycle-metadata/38'
CAMPAIGN_031_SCHEMA = 'guard-native-lifecycle-events/38'
PROFILES = {CAMPAIGN_031_PROFILE: CAMPAIGN_031_SCHEMA}
BASE8_SHA256 = 'e537d1d1b19813f171aa30b9344c1dbb49139eed3dea60bfa6dc71744d0d4f39'
# Installed member files (exact adapter bytes) and the profile each one stands for.
MEMBER_FILES = {
    'guard_lifecycle_initialization.py': ('vllm-native-lifecycle-metadata/14',
                                          '654b22da19bd6ff8cd0e72edb29fa705afa6c01e6fb3616cef9a091e17e9977f'),
    'guard_lifecycle_profiler.py': ('vllm-native-lifecycle-metadata/15',
                                    '97f920da0ca9ab9ed41b814ab0e08b3af99833cb3a680686c9ffc07d552e1291'),
    'guard_lifecycle_termination.py': ('vllm-native-lifecycle-metadata/23',
                                       '1cc33dbfb078b3489f8b8ee7dfa9b251dfa851252b9a2daee4f1ec0cac862d00'),
}
# Configure order: termination last, so its writer (CHECKPOINT) wraps the final writer.
ORDER = ('guard_lifecycle_initialization.py', 'guard_lifecycle_profiler.py', 'guard_lifecycle_termination.py')
MEMBERS = {CAMPAIGN_031_PROFILE: frozenset({'vllm-native-lifecycle-metadata/8',
                                             *(MEMBER_FILES[name][0] for name in ORDER)})}
ROOT = '/guard-lifecycle'
_BASE = None


def _read(name, digest):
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
        if len(raw) != before.st_size or identity(before) != identity(after) or hashlib.sha256(raw).hexdigest() != digest:
            raise ValueError('CAMPAIGN_LIFECYCLE_DEPENDENCY_UNAVAILABLE')
        return raw
    finally:
        os.close(fd)


def _module(name, filename, raw):
    module = types.ModuleType(name)
    module.__file__ = ROOT + '/' + filename
    exec(compile(raw, module.__file__, 'exec', dont_inherit=True, optimize=0), module.__dict__)
    return module


def _private_base():
    base = _module('_guard_campaign_base', 'guard_lifecycle_base.py', _read('guard_lifecycle_base.py', BASE8_SHA256))
    for index, name in enumerate(ORDER):
        member = _module(f'_guard_campaign_member_{index}', name, _read(name, MEMBER_FILES[name][1]))
        member.configure(base)
    base.PROFILE, base.SCHEMA = CAMPAIGN_031_PROFILE, CAMPAIGN_031_SCHEMA
    base.__file__ = ROOT + '/guard_lifecycle_sensor.py'
    return base


def install(path=None):
    global _BASE
    if _BASE is not None:
        return False
    try:
        base = _private_base()
        if not base.install(path, open_sink=True):
            return False
        _BASE = base
        return True
    except BaseException:
        return False


class Middleware:
    """LIF-14 profiler middleware entry (`--middleware guard_lifecycle_sensor.Middleware`)."""
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if _BASE is None:
            return await self.app(scope, receive, send)
        return await _BASE.Middleware(self.app)(scope, receive, send)


def seal(path='/guard-lifecycle/settings.json'):
    return (_BASE if _BASE is not None else _private_base()).seal(path)
