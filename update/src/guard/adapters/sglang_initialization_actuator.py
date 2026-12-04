"""Explicit one-shot startup delay, separate from the read-only observer.

Only the prepared scheduler boundary and spawn rank can wait. Expiry or missing
control resumes the original function and records an unverified experiment;
neither is a readiness/security success or a synthetic native exception.
"""
import functools
import hashlib
import importlib.metadata
import inspect
import json
import os
from pathlib import Path
import re
import stat
import threading
import time
import types

PROFILE = 'sglang-initialization-delay-candidate/1'
SCHEMA = 'guard-sglang-initialization-delay-events/1'
ROOT = Path('/guard-lifecycle')
SETTINGS = '/guard-lifecycle/initialization-delay-settings.json'
PLAN = 'initialization-delay-plan.json'
SCHEDULER = 'sglang.srt.managers.scheduler'
POINTS = {'model-load': 'Scheduler.init_tp_model_worker', 'worker-ready': 'Scheduler.get_init_info'}
BASE_SHA256 = 'e537d1d1b19813f171aa30b9344c1dbb49139eed3dea60bfa6dc71744d0d4f39'
CATALOG_SHA256 = 'b17f411ce4a822c3610f9074b5394685cc36aaa03da7e7497f694e5e9a462465'
HELPER_SHA256 = '095d6a6857ea51431f6cef1da5a5089e7d8dfe810387d44a4f329c3aa0c5cd5c'
INIT_SENSOR_SHA256 = '09110a81b988951e29d5c74dd060dd054375d63484b858a98ee4fea8b955b0b9'
SEALED_HELPER_SHA256 = '8d278ced5f63e746efb6790e33e89490181be1e99f264b082d34f43fc82b0db1'
_BASE = None


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode()


def _pairs(items):
    value = {}
    for key, item in items:
        if key in value: raise ValueError('INITIALIZATION_DELAY_DUPLICATE_KEY')
        value[key] = item
    return value


def validate_plan(plan):
    if (type(plan) is not dict or set(plan) != {'schema', 'session', 'initialization_session', 'stage',
            'point', 'tp_rank', 'pp_rank', 'max_hold_ms', 'source_sha256', 'source_commit'}
            or plan['schema'] != 'guard-sglang-initialization-delay-plan/1'
            or any(type(plan[k]) is not str or re.fullmatch('[0-9a-f]{32}', plan[k]) is None
                   for k in ('session', 'initialization_session'))
            or plan['session'] == plan['initialization_session']
            or type(plan['stage']) is not str or plan['stage'] not in POINTS
            or plan['point'] != POINTS[plan['stage']]
            or any(type(plan[k]) is not int or plan[k] != 0 for k in ('tp_rank', 'pp_rank'))
            or type(plan['max_hold_ms']) is not int or not 1 <= plan['max_hold_ms'] <= 300000
            or type(plan['source_sha256']) is not str or re.fullmatch('[0-9a-f]{64}', plan['source_sha256']) is None
            or type(plan['source_commit']) is not str or re.fullmatch('[0-9a-f]{40}', plan['source_commit']) is None):
        raise ValueError('SGLANG_INITIALIZATION_DELAY_PLAN_INVALID')
    return plan


def _identity(value):
    return (value.st_dev, value.st_ino, value.st_uid, value.st_mode, value.st_size, value.st_mtime_ns, value.st_ctime_ns)


def validate_hold(hold, plan):
    validate_plan(plan)
    context_keys = {'pid', 'start_ticks', 'uid', 'boot_sha256', 'pid_namespace', 'time_namespace', 'time_offsets_sha256'}
    if (type(hold) is not dict or set(hold) != {'schema', 'session', 'initialization_session', 'plan_sha256',
            'point', 'tp_rank', 'pp_rank', 'context', 'max_hold_ms', 'entered_ns'}
            or hold['schema'] != 'guard-sglang-initialization-hold/1'
            or any(type(hold[k]) is not type(plan[k]) or hold[k] != plan[k]
                   for k in ('session', 'initialization_session', 'point', 'tp_rank', 'pp_rank', 'max_hold_ms'))
            or hold['plan_sha256'] != hashlib.sha256(canonical(plan)).hexdigest()
            or type(hold['entered_ns']) is not int or not 0 <= hold['entered_ns'] < 2**63
            or type(hold['context']) is not dict or set(hold['context']) != context_keys
            or any(type(hold['context'][k]) is not int or not (0 if k == 'uid' else 1) <= hold['context'][k] < 2**63
                   for k in ('pid', 'start_ticks', 'uid', 'pid_namespace', 'time_namespace'))
            or any(type(hold['context'][k]) is not str or re.fullmatch('[0-9a-f]{64}', hold['context'][k]) is None
                   for k in ('boot_sha256', 'time_offsets_sha256'))):
        raise ValueError('SGLANG_INITIALIZATION_HOLD_INVALID')
    return hold


class Directory:
    """Fixed relative control names in one immutable-opened private directory."""
    def __init__(self, base):
        if os.name != 'posix' or not hasattr(os, 'geteuid'):
            raise ValueError('INITIALIZATION_DELAY_LINUX_REQUIRED')
        self.base, self.fd = base, None
        self.fd = base._open_directory(base._OBSERVER.config['output_dir'])
        try:
            self.owner = os.fstat(self.fd)
            if (not stat.S_ISDIR(self.owner.st_mode) or self.owner.st_uid != os.geteuid()
                    or stat.S_IMODE(self.owner.st_mode) != 0o700):
                raise ValueError('INITIALIZATION_DELAY_DIRECTORY_UNVERIFIED')
        except BaseException:
            self.close()
            raise

    def stable(self):
        reopened = self.base._open_directory(self.base._OBSERVER.config['output_dir'])
        try:
            key = lambda s: (s.st_dev, s.st_ino, s.st_uid, s.st_mode)
            if len({key(s) for s in (self.owner, os.fstat(self.fd), os.fstat(reopened))}) != 1:
                raise ValueError('INITIALIZATION_DELAY_DIRECTORY_CHANGED')
        finally:
            os.close(reopened)

    def claim(self, hold):
        self.stable()
        raw = canonical(hold)
        if not 0 < len(raw) <= 4096: raise ValueError('INITIALIZATION_DELAY_HOLD_BOUND')
        fd = os.open('HOLD.json', os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_NONBLOCK,
                     0o600, dir_fd=self.fd)
        try:
            os.fchmod(fd, 0o600)
            status = os.fstat(fd)
            if not stat.S_ISREG(status.st_mode) or status.st_uid != self.owner.st_uid:
                raise ValueError('INITIALIZATION_DELAY_HOLD_UNVERIFIED')
            view = memoryview(raw)
            while view:
                written = os.write(fd, view)
                if written <= 0: raise OSError('INITIALIZATION_DELAY_HOLD_WRITE_UNAVAILABLE')
                view = view[written:]
            os.fsync(fd)
            after = os.fstat(fd)
            current = os.stat('HOLD.json', dir_fd=self.fd, follow_symlinks=False)
            if (after.st_size != len(raw) or stat.S_IMODE(after.st_mode) != 0o600
                    or (status.st_dev, status.st_ino, status.st_uid) != (after.st_dev, after.st_ino, after.st_uid)
                    or _identity(after) != _identity(current)):
                raise ValueError('INITIALIZATION_DELAY_HOLD_CHANGED')
        finally:
            os.close(fd)
        self.stable()
        return hashlib.sha256(raw).hexdigest()

    def read(self, name):
        if name not in {'RELEASE.json', 'SEALED'}: raise ValueError('INITIALIZATION_DELAY_CONTROL_NAME_INVALID')
        self.stable()
        try:
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=self.fd)
        except FileNotFoundError:
            return None
        try:
            before = os.fstat(fd)
            if (not stat.S_ISREG(before.st_mode) or before.st_uid != self.owner.st_uid
                    or stat.S_IMODE(before.st_mode) != 0o600 or not 0 <= before.st_size <= 4096):
                raise ValueError('INITIALIZATION_DELAY_CONTROL_UNVERIFIED')
            raw = os.read(fd, 4097)
            current = os.stat(name, dir_fd=self.fd, follow_symlinks=False)
            if len(raw) != before.st_size or len({_identity(s) for s in (before, os.fstat(fd), current)}) != 1:
                raise ValueError('INITIALIZATION_DELAY_CONTROL_CHANGED')
        finally:
            os.close(fd)
        self.stable()
        if name == 'SEALED' and raw != b'': raise ValueError('INITIALIZATION_DELAY_SEAL_INVALID')
        return raw

    def close(self):
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None


def wait_for_release(directory, hold, *, live, clock=time.monotonic_ns, sleep=time.sleep):
    digest = directory.claim(hold)
    started = hold['entered_ns']
    deadline = started + hold['max_hold_ms'] * 1000000
    def finish(reason, observed):
        finished = clock()
        if finished < observed or finished < started:
            raise ValueError('INITIALIZATION_DELAY_CLOCK_CHANGED')
        if reason == 'controller_release' and finished >= deadline:
            reason = 'budget_expired'
        return digest, started, finished, reason
    while True:
        now = clock()
        if now < started: raise ValueError('INITIALIZATION_DELAY_CLOCK_CHANGED')
        if not live(): return finish('observer_unavailable', now)
        if directory.read('SEALED') is not None: return finish('observer_sealed', now)
        raw = directory.read('RELEASE.json')
        if raw is not None:
            packet = json.loads(raw, object_pairs_hook=_pairs)
            if (type(packet) is not dict or set(packet) != {'schema', 'session', 'hold_sha256', 'reason'}
                    or packet != {'schema': 'guard-sglang-initialization-release/1', 'session': hold['session'],
                                  'hold_sha256': digest, 'reason': 'controller_release'}):
                raise ValueError('INITIALIZATION_DELAY_RELEASE_UNVERIFIED')
            return finish('controller_release', now)
        if now >= deadline: return finish('budget_expired', now)
        sleep(min(0.02, (deadline - now) / 1000000000))


def configure(base, release, plan, initialization_sensor, helper):
    validate_plan(plan)
    if (base.PROFILE != 'vllm-native-lifecycle-metadata/8' or base.SCHEMA != 'guard-native-lifecycle-events/8'
            or release.get('source_status') != 'TAG_SOURCE_CANDIDATE'
            or plan['source_sha256'] != release['sources'][SCHEDULER.replace('.', '/') + '.py']['sha256']
            or plan['source_commit'] != release['source_commit']):
        raise ValueError('SGLANG_INITIALIZATION_DELAY_SOURCE_UNVERIFIED')
    helper._dependency(base.__file__, BASE_SHA256)
    helper._dependency(initialization_sensor.__file__, INIT_SENSOR_SHA256)
    if (not inspect.isfunction(initialization_sensor._rank_context)
            or initialization_sensor._rank_context.__code__.co_filename != initialization_sensor.__file__
            or initialization_sensor._BASE is None
            or initialization_sensor._BASE._OBSERVER.config['session'] != plan['initialization_session']):
        raise ValueError('SGLANG_INITIALIZATION_DELAY_OBSERVER_UNVERIFIED')
    base.PROFILE, base.SCHEMA, base.COMMIT = PROFILE, SCHEMA, release['source_commit']
    base.CONFIG_PATH, base.SOURCE_SHA = SETTINGS, {SCHEDULER: plan['source_sha256']}
    method = plan['point'].split('.')[1]
    base.POINTS, base.FUNCTION_POINTS, base.HANDLER_POINTS = {SCHEDULER: {'Scheduler': (method,)}}, {}, {}
    base.MAX_ROWS, base.MAX_BYTES, base.__file__ = 256, 262144, __file__
    parent, writer = base.Observer, base.Writer
    plan_sha = hashlib.sha256(canonical(plan)).hexdigest()

    class Writer(writer):
        def write(self, event, payload):
            if event == 'START': payload = {**payload, 'plan_sha256': plan_sha}
            return super().write(event, payload)

    class Observer(parent):
        def __init__(self, config, config_sha):
            if config['session'] != plan['session']: raise ValueError('INITIALIZATION_DELAY_SESSION_INVALID')
            super().__init__(config, config_sha)
            self._claim_pid, self._used, self._claim_lock = os.getpid(), False, threading.Lock()

        def emit(self, event, payload):
            if event == 'MODULE' and payload.get('verified') is False:
                self.modules.pop(payload.get('module'), None)
            return super().emit(event, payload)

        def record(self, event, payload):
            try: self.emit(event, payload)
            except Exception: pass

        def wrap(self, module, point, original):
            if (module != SCHEDULER or point != plan['point'] or not inspect.isfunction(original)
                    or inspect.iscoroutinefunction(original) or inspect.isgeneratorfunction(original)
                    or inspect.isasyncgenfunction(original)):
                raise ValueError('INITIALIZATION_DELAY_POINT_INVALID')
            observer = self
            @functools.wraps(original)
            def delayed(*args, **kwargs):
                selected, directory = False, None
                try:
                    rank = initialization_sensor._rank_context()
                    if (module in observer.modules and module in initialization_sensor._BASE._OBSERVER.modules
                            and rank is not None and rank['tp_rank'] == plan['tp_rank'] and rank['pp_rank'] == plan['pp_rank']):
                        if observer._claim_pid != os.getpid():
                            observer._claim_pid, observer._used, observer._claim_lock = os.getpid(), False, threading.Lock()
                        with observer._claim_lock:
                            selected = not observer._used
                            observer._used = True
                    if selected:
                        sink = observer._writer()
                        if sink.closed or sink.fd is None: raise ValueError('INITIALIZATION_DELAY_RECORDING_UNAVAILABLE')
                        hold = {'schema': 'guard-sglang-initialization-hold/1', 'session': plan['session'],
                            'initialization_session': plan['initialization_session'], 'plan_sha256': plan_sha,
                            'point': point, 'tp_rank': rank['tp_rank'], 'pp_rank': rank['pp_rank'],
                            'context': sink.context, 'max_hold_ms': plan['max_hold_ms'], 'entered_ns': time.monotonic_ns()}
                        validate_hold(hold, plan)
                        directory = Directory(base)
                        # Claim/write is deliberately separate from native observation.
                        observer.record('SG_INIT_DELAY', {'phase': 'ENTER', 'plan_sha256': plan_sha,
                            'source_verified': module in observer.modules, 'point': point, 'entered_ns': hold['entered_ns']})
                        digest, start, end, reason = wait_for_release(directory, hold, live=observer.active)
                        observer.record('SG_INIT_DELAY', {'phase': 'RELEASE', 'plan_sha256': plan_sha,
                            'source_verified': module in observer.modules, 'point': point,
                            'hold_sha256': digest, 'started_ns': start, 'released_ns': end, 'reason': reason})
                except Exception:
                    if selected:
                        observer.record('SG_INIT_DELAY', {'phase': 'UNAVAILABLE', 'plan_sha256': plan_sha,
                            'source_verified': module in observer.modules, 'point': point})
                finally:
                    if directory is not None:
                        try: directory.close()
                        except Exception:
                            observer.record('SG_INIT_DELAY', {'phase': 'UNAVAILABLE', 'plan_sha256': plan_sha,
                                'source_verified': module in observer.modules, 'point': point})
                return original(*args, **kwargs)
            return delayed

    base.Observer, base.Writer = Observer, Writer
    return base


def install(*, helper, initialization_sensor, expected_plan_sha256, allow_sealed=False):
    global _BASE
    if _BASE is not None or type(allow_sealed) is not bool: return False
    try:
        helper._dependency(helper.__file__, HELPER_SHA256)
        catalog = json.loads(helper._dependency(ROOT / 'sglang_serving_sources.json', CATALOG_SHA256))
        rows = [r for r in catalog['releases'] if r['version'] == importlib.metadata.version('sglang')]
        if len(rows) != 1: return False
        plan = json.loads(helper._dependency(ROOT / PLAN, expected_plan_sha256), object_pairs_hook=_pairs)
        raw = helper._dependency(ROOT / 'guard_lifecycle_base.py', BASE_SHA256)
        base = types.ModuleType('_guard_sglang_initialization_actuator_base8')
        base.__file__ = str(ROOT / 'guard_lifecycle_base.py')
        exec(compile(raw, base.__file__, 'exec', dont_inherit=True, optimize=0), vars(base))
        base = configure(base, rows[0], plan, initialization_sensor, helper)
        if allow_sealed:
            raw = helper._dependency(ROOT / 'guard_sealed_session.py', SEALED_HELPER_SHA256)
            sealed = types.ModuleType('_guard_sglang_initialization_actuator_sealed')
            exec(compile(raw, str(ROOT / 'guard_sealed_session.py'), 'exec', dont_inherit=True, optimize=0), vars(sealed))
            installed = sealed.install_observer(base, SETTINGS)
        else:
            installed = base.install(SETTINGS, open_sink=True)
            base.SESSION_SEALED = False
        if installed:
            _BASE = base
            return True
    except Exception:
        pass
    return False
