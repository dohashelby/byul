"""One native lifecycle install for every campaign check of one engine version.

2026-11-30 user decision A: one engine Pod per version carries one lifecycle
session shared by LIF-07, LIF-10, LIF-12, LIF-14, REQ-05 and REQ-12. Each member
sensor is installed unchanged next to this file and loaded from its exact pinned
bytes; its own `configure(base)` stacks its observer over the previous one, as
/26 already does for the initialization rows. Code contracts cover each member's
own functions only, so stacking keeps every member's contract. Instrumented
modules do not overlap (initialization: multiproc executor; profiler: wrapper,
gpu worker, API router; termination: PEP 669 monitoring of scheduler and runner).

Profiles (the rendered source fixes the variant):
- /37 (vLLM 0.30.0): /8 base + /25 release rows + /14 initialization with the /26
  release row + /15 profiler with the /30 release rows. The /23 file supplies only
  its checkpoint writer (no termination observation: its rows are 0.31.0 sources).
  Request IDs stay plain SHA-256 like the /25 and /15 paths it combines.
  RELEASE030_LIFECYCLE_ROWS adds 0.30.0 installed-byte rows for base modules /25 left
  unreviewed; none of them carries a point of any /37 member (review:
  docs/dev-1/campaign030-lifecycle-v2-review.json). RELEASE030_LOADER_ROWS pins the 0.30.0
  default_loader bytes together with PreparedWeights030Observation, the reader of that
  release's 3-value `_prepare_weights` return (same review, decision "reader").
- /38 (vLLM 0.31.0): /8 base + /14 initialization + /15 profiler + /23 termination.
Both variants also carry the REQ-12 output delivery member (`vllm_output_delivery_sensor`,
OUTPUT_DELIVERY rows, 2026-12-07 user decision): it wraps only output_processor points no other
member instruments (the base keeps its add_request row inside the member wrapper) and adds no
source pin; the module is already pinned by the base (0.31.0) or /25 release (0.30.0) row.
Both write CHECKPOINT rows about every second for prefix reads without sealing.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import stat
import sys
import types

CAMPAIGN_030_PROFILE = 'vllm-native-lifecycle-metadata/37'
CAMPAIGN_030_SCHEMA = 'guard-native-lifecycle-events/37'
CAMPAIGN_031_PROFILE = 'vllm-native-lifecycle-metadata/38'
CAMPAIGN_031_SCHEMA = 'guard-native-lifecycle-events/38'
PROFILES = {CAMPAIGN_030_PROFILE: CAMPAIGN_030_SCHEMA, CAMPAIGN_031_PROFILE: CAMPAIGN_031_SCHEMA}
BASE8_SHA256 = 'e537d1d1b19813f171aa30b9344c1dbb49139eed3dea60bfa6dc71744d0d4f39'
RELEASE25_SHA256 = '0b8a824f5347b37c8c78f1064f1ab1722c931539a4fa1a96ad1404b077f98a46'
INITIALIZATION14_SHA256 = '654b22da19bd6ff8cd0e72edb29fa705afa6c01e6fb3616cef9a091e17e9977f'
PROFILER15_SHA256 = '97f920da0ca9ab9ed41b814ab0e08b3af99833cb3a680686c9ffc07d552e1291'
TERMINATION23_SHA256 = '1cc33dbfb078b3489f8b8ee7dfa9b251dfa851252b9a2daee4f1ec0cac862d00'
OUTPUT_DELIVERY_SHA256 = '1bca1245792dc06d2ab60f12abc24c8f730e75e2bc05fd70cc1e95e561befcf8'
# 0.30.0 release rows already reviewed for /26 (multiproc executor) and /30 (profiler).
RELEASE030_INITIALIZATION_ROWS = {'vllm.v1.executor.multiproc_executor':
                                  '3ed0149a8a8e1550c4f062af40e645d1b734e70f99981bc5bf15f0360507648a'}
RELEASE030_PROFILER_ROWS = {
    'vllm.profiler.wrapper': 'b1d3fff5035031d86ead1925d541cd07f084b6711875b592401b5528e3f730f4',
    'vllm.v1.worker.gpu_worker': '6994436e4547c0996ab555b3e814e8ccea26b650dfc1b378b97d640745309347',
    'vllm.entrypoints.serve.profile.api_router': 'b943c3a2201134e2d0b38bfa86d00e8b5685f5be6a54f6c7178dee784c1b78e5',
}
# 0.30.0 installed bytes (pre-boot preboot-88db0972383d) of /8 base modules without a /25 row. No /37
# member wraps a point there; the base reads only KVCacheCoordinator.single_type_managers. Function
# review: docs/dev-1/campaign030-lifecycle-v2-review.json. default_loader carries base points and is
# pinned separately (RELEASE030_LOADER_ROWS) with its 0.30.0 reader.
RELEASE030_LIFECYCLE_ROWS = {
    'vllm.entrypoints.openai.completion.serving': '75d05ddddf303734a078a3e42fcb173fef58ea56da09bc0b5c7525cb9bbbf527',
    'vllm.entrypoints.serve.utils.api_utils': '555b3a999237e1cd8d6313eb9aaa3f2f4ad8d040bf80563c01557da7a451d1ed',
    'vllm.v1.engine.core_client': 'fd6ca0cb7499b3086eef2fc57674b7ace56ef1c648f09e92e144b255b79018f8',
    'vllm.v1.core.kv_cache_coordinator': 'bf342f79f2bc8d6acb69d3becefb334509e84cae888d42bbd421a8dc8ca9eca3',
}
# 0.30.0 default_loader (same pre-boot export and review, decision "reader"). The three base points
# differ from 0.31.0, yet what the base reads there is the same (load_weights model/model_config,
# _prepare_weights model_name_or_path/revision arguments, _get_weights_iterator source fields and
# returned generator) except the _prepare_weights return: 0.30.0 returns (hf_folder, hf_weights_files,
# use_safetensors) and keeps index_file local; 0.31.0 also returns index_file. The base reads its
# prepared fields only from a 4-value return, so this row comes only with PreparedWeights030Observation.
LOADER = 'vllm.model_executor.model_loader.default_loader'
PREPARE_WEIGHTS = 'DefaultModelLoader._prepare_weights'
RELEASE030_LOADER_ROWS = {LOADER: '9c9d54b1b650bf5affc924ebb8b8c73711e187ae7486cadd9f737bb1279cc7b8'}


class PreparedWeights030Observation:
    """0.30.0 `_prepare_weights` reader, selected by the RELEASE030_LOADER_ROWS pin.

    Only when the running default_loader was verified with exactly those bytes does a 3-value return
    (hf_folder, hf_weights_files, use_safetensors) take the base's 4-value reading; the index name
    that release never returns stays unobserved (null), it is not inferred. Any other shape or
    module identity keeps the base reading (prepared fields null), so a 0.31.0 pin is never widened.
    """
    def weight_metadata(self, point, args, kwargs, result, returned):
        verified = self.modules.get(LOADER) if type(self.modules) is dict else None
        if (point == PREPARE_WEIGHTS and returned and type(result) is tuple and len(result) == 3
                and type(verified) is dict and verified.get('source_sha256') == RELEASE030_LOADER_ROWS[LOADER]):
            result = (*result, None)  # Observation copy only; the native return is unchanged.
        return super().weight_metadata(point, args, kwargs, result, returned)


# Installed files of each variant (exact adapter bytes) besides the composite itself.
FILES = {
    CAMPAIGN_030_PROFILE: {'guard_lifecycle_base.py': BASE8_SHA256, 'guard_lifecycle_release.py': RELEASE25_SHA256,
                           'guard_lifecycle_initialization.py': INITIALIZATION14_SHA256,
                           'guard_lifecycle_profiler.py': PROFILER15_SHA256,
                           'guard_lifecycle_termination.py': TERMINATION23_SHA256,
                           'guard_lifecycle_output.py': OUTPUT_DELIVERY_SHA256},
    CAMPAIGN_031_PROFILE: {'guard_lifecycle_base.py': BASE8_SHA256,
                           'guard_lifecycle_initialization.py': INITIALIZATION14_SHA256,
                           'guard_lifecycle_profiler.py': PROFILER15_SHA256,
                           'guard_lifecycle_termination.py': TERMINATION23_SHA256,
                           'guard_lifecycle_output.py': OUTPUT_DELIVERY_SHA256},
}
# Profiles whose observations each variant carries (consumers select their own rows).
MEMBERS = {CAMPAIGN_030_PROFILE: frozenset({'vllm-native-lifecycle-metadata/25', 'vllm-native-lifecycle-metadata/26',
                                             'vllm-native-lifecycle-metadata/30'}),
           CAMPAIGN_031_PROFILE: frozenset({'vllm-native-lifecycle-metadata/8', 'vllm-native-lifecycle-metadata/14',
                                             'vllm-native-lifecycle-metadata/15', 'vllm-native-lifecycle-metadata/23'})}
ROOT = '/guard-lifecycle'
VARIANT = None  # The rendered source replaces this assignment with a literal.
_BASE = None


def render_source(profile):
    if profile not in PROFILES:
        raise ValueError('CAMPAIGN_LIFECYCLE_PROFILE_UNAVAILABLE')
    return Path(__file__).read_bytes() + ('\nVARIANT = ' + repr(profile) + '\n'
        "if __name__ == '__main__':\n"
        "    if sys.argv[1:] != ['--seal']:\n"
        "        raise SystemExit('CAMPAIGN_LIFECYCLE_SEAL_ARGUMENTS_REQUIRED')\n"
        "    try: seal()\n"
        "    except Exception: raise SystemExit('CAMPAIGN_LIFECYCLE_SEAL_UNAVAILABLE') from None\n").encode()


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


def _load(profile, filename, tag):
    return _module('_guard_campaign_' + tag, filename, _read(filename, FILES[profile][filename]))


def _private_base(profile=None):
    profile = VARIANT if profile is None else profile
    if profile not in PROFILES:
        raise ValueError('CAMPAIGN_LIFECYCLE_PROFILE_UNAVAILABLE')
    base = _load(profile, 'guard_lifecycle_base.py', 'base')
    initialization = _load(profile, 'guard_lifecycle_initialization.py', 'initialization')
    profiler = _load(profile, 'guard_lifecycle_profiler.py', 'profiler')
    termination = _load(profile, 'guard_lifecycle_termination.py', 'termination')
    delivery = _load(profile, 'guard_lifecycle_output.py', 'output')
    if profile == CAMPAIGN_030_PROFILE:
        release = _load(profile, 'guard_lifecycle_release.py', 'release')
        release.configure(base)
        pinned = {**RELEASE030_LIFECYCLE_ROWS, **RELEASE030_LOADER_ROWS}
        if (set(pinned) - set(base.SOURCE_SHA) or set(pinned) & set(release.RELEASE_ROWS)
                or set(RELEASE030_LIFECYCLE_ROWS) & set(RELEASE030_LOADER_ROWS)):
            raise ValueError('LIFECYCLE_RELEASE_ROWS_UNAVAILABLE')
        owner, method = PREPARE_WEIGHTS.split('.')
        if (method not in base.POINTS.get(LOADER, {}).get(owner, ()) or PREPARE_WEIGHTS not in base.WEIGHT_POINTS
                or not callable(getattr(base.Observer, 'weight_metadata', None))):
            raise ValueError('LIFECYCLE_LOADER_READER_UNAVAILABLE')
        base.SOURCE_SHA = {**base.SOURCE_SHA, **pinned}
        base.Observer = type('PreparedWeights030Observer', (PreparedWeights030Observation, base.Observer), {})
        for member, rows, error in ((initialization, RELEASE030_INITIALIZATION_ROWS, 'INITIALIZATION'),
                                    (profiler, RELEASE030_PROFILER_ROWS, 'PROFILER')):
            if set(member.SOURCE_ADDITIONS) != set(rows):
                raise ValueError(error + '_RELEASE_ROWS_UNAVAILABLE')
            member.SOURCE_ADDITIONS = dict(rows)
        initialization.configure(base)
        profiler.configure(base)
        writer = base.Writer

        class CheckpointWriter(termination.CheckpointWriterMixin, writer):
            _checkpoint_directory = staticmethod(base._open_directory)
        base.Writer = CheckpointWriter
        base.COMMIT = release.COMMIT
    else:
        initialization.configure(base)
        profiler.configure(base)
        termination.configure(base)
    # REQ-12 output delivery rows (2026-12-07): last, over every other member of either variant.
    delivery.configure(base)
    base.PROFILE, base.SCHEMA = profile, PROFILES[profile]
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

