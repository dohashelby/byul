"""Virtual control I/O and clock; never pause or import an actual engine."""
from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import types

import pytest

from guard.adapters import sglang_initialization_actuator as actor
from guard.adapters import sglang_initialization_sensor as initialization
from guard.adapters import sglang_request_identity_sensor as helper
from guard.adapters.sglang_initialization_preparation import candidate_session, validate_session
from guard.adapters.sglang_serving_sources import source_profile

ROOT = Path(__file__).resolve().parents[1]
OPTIONS = {'stage': 'model-load', 'tp_rank': 0, 'pp_rank': 0, 'max_hold_ms': 100}


class Clock:
    def __init__(self): self.now, self.sleeps = 0, []
    def read(self): return self.now
    def sleep(self, seconds):
        self.sleeps.append(seconds)
        self.now += round(seconds * 1000000000)


class Files:
    def __init__(self, clock, mode='release'):
        self.clock, self.mode, self.hold, self.closed, self.claims = clock, mode, None, False, 0
    def claim(self, hold):
        if self.mode == 'claim-error': raise OSError('EXAMPLE-private-control-error')
        self.hold, self.claims = deepcopy(hold), self.claims + 1
        return hashlib.sha256(actor.canonical(hold)).hexdigest()
    def read(self, name):
        if name == 'SEALED': return b'' if self.mode == 'sealed' else None
        if self.mode == 'release' and self.clock.now >= 40000000 or self.mode in {'foreign', 'duplicate'}:
            digest = hashlib.sha256(actor.canonical(self.hold)).hexdigest()
            if self.mode == 'foreign': digest = '0' * 64
            packet = {'schema': 'guard-sglang-initialization-release/1', 'session': self.hold['session'],
                'hold_sha256': digest, 'reason': 'controller_release'}
            raw = actor.canonical(packet)
            return raw[:-1] + b',"reason":"controller_release"}' if self.mode == 'duplicate' else raw
        return None
    def close(self):
        self.closed = True
        if self.mode == 'close-error': raise OSError('EXAMPLE-private-close-error')


def configured(monkeypatch, version, mode='release', stage='model-load'):
    assets, _, prepared = candidate_session(version, delay={**OPTIONS, 'stage': stage})
    base = types.ModuleType('_EXAMPLE_delay_base8')
    path = ROOT / 'src/guard/adapters/vllm_lifecycle_sensor.py'
    base.__file__ = str(path)
    exec(compile(path.read_bytes(), str(path), 'exec', dont_inherit=True, optimize=0), vars(base))
    def dependency(path, digest):
        raw = Path(path).read_bytes()
        assert hashlib.sha256(raw).hexdigest() == digest
        return raw
    monkeypatch.setattr(helper, '_dependency', dependency)
    init_observer = types.SimpleNamespace(config={'session': prepared['session']}, modules={actor.SCHEDULER: {}})
    monkeypatch.setattr(initialization, '_BASE', types.SimpleNamespace(_OBSERVER=init_observer))
    actor.configure(base, source_profile(version), prepared['delay'], initialization, helper)
    observer = base.Observer({'session': prepared['delay']['session']}, 'a' * 64)
    observer.modules[actor.SCHEDULER] = {}
    events = []
    observer.emit = lambda event, payload: events.append((event, payload))
    observer.writer = types.SimpleNamespace(closed=False, fd=1, context={'pid': os.getpid(), 'uid': 1000,
        'start_ticks': 7, 'boot_sha256': 'a' * 64, 'pid_namespace': 1, 'time_namespace': 2, 'time_offsets_sha256': 'b' * 64})
    observer._writer = lambda: observer.writer
    base._OBSERVER = observer
    clock, original_wait = Clock(), actor.wait_for_release
    files = Files(clock, mode)
    monkeypatch.setattr(actor, 'Directory', lambda base: files)
    monkeypatch.setattr(actor.time, 'monotonic_ns', clock.read)
    monkeypatch.setattr(actor, 'wait_for_release', lambda directory, hold, **kw:
        original_wait(directory, hold, clock=clock.read, sleep=clock.sleep, **kw))
    return observer, events, files, prepared, clock


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
@pytest.mark.parametrize('stage', ['model-load', 'worker-ready'])
def test_only_one_prepared_boundary_waits_then_preserves_native_result(monkeypatch, version, stage):
    observer, events, files, prepared, clock = configured(monkeypatch, version, stage=stage)
    result, calls = object(), []
    def native(self, value=None): calls.append(value); return result
    wrapped = observer.wrap(actor.SCHEDULER, prepared['delay']['point'], native)
    token = initialization._RANK.set({'pid': os.getpid(), 'operation': 1, 'tp_rank': 0, 'pp_rank': 0, 'dp_rank': None})
    try:
        assert wrapped(object(), value='EXAMPLE-private-input') is result
        assert wrapped(object(), value='EXAMPLE-private-again') is result
    finally: initialization._RANK.reset(token)
    assert files.claims == 1 and files.closed and calls == ['EXAMPLE-private-input', 'EXAMPLE-private-again']
    assert [p['phase'] for e, p in events] == ['ENTER', 'RELEASE']
    release = events[-1][1]
    assert release['reason'] == 'controller_release' and release['released_ns'] - release['started_ns'] == 40000000
    assert clock.sleeps and 'EXAMPLE-private' not in repr(events)
    assert prepared['worker_delay_integrated'] is True and prepared['delay_proves_service_gate'] is False


@pytest.mark.parametrize('mode,reason', [('expiry', 'budget_expired'), ('sealed', 'observer_sealed'),
    ('foreign', None), ('duplicate', None), ('claim-error', None), ('close-error', 'budget_expired')])
def test_missing_foreign_or_expired_control_never_synthesizes_native_failure(monkeypatch, mode, reason):
    observer, events, files, prepared, clock = configured(monkeypatch, '0.5.23', mode=mode)
    error = RuntimeError('EXAMPLE-private-native-error')
    def native(self): raise error
    wrapped = observer.wrap(actor.SCHEDULER, prepared['delay']['point'], native)
    token = initialization._RANK.set({'pid': os.getpid(), 'operation': 1, 'tp_rank': 0, 'pp_rank': 0, 'dp_rank': None})
    try:
        with pytest.raises(RuntimeError) as caught: wrapped(object())
        assert caught.value is error
    finally: initialization._RANK.reset(token)
    releases = [p for e, p in events if p['phase'] == 'RELEASE']
    if reason is None:
        assert not releases and any(p['phase'] == 'UNAVAILABLE' for e, p in events)
    else:
        assert releases[0]['reason'] == reason
    assert clock.now <= prepared['delay']['max_hold_ms'] * 1000000
    assert 'EXAMPLE-private' not in repr(events)


@pytest.mark.parametrize('mode', ['rank', 'source', 'init-source', 'foreign-pid', 'no-context'])
def test_unselected_or_unverified_context_does_not_claim_a_delay(monkeypatch, mode):
    observer, events, files, prepared, clock = configured(monkeypatch, '0.5.23')
    if mode == 'source': observer.modules.clear()
    if mode == 'init-source': initialization._BASE._OBSERVER.modules.clear()
    rank = {'pid': os.getpid(), 'operation': 1, 'tp_rank': 1 if mode == 'rank' else 0, 'pp_rank': 0}
    if mode == 'foreign-pid': rank['pid'] += 1
    token = initialization._RANK.set(None if mode == 'no-context' else rank)
    try:
        def native(self): return 'EXAMPLE-original'
        assert observer.wrap(actor.SCHEDULER, prepared['delay']['point'], native)(object()) == 'EXAMPLE-original'
    finally: initialization._RANK.reset(token)
    assert files.claims == 0 and events == [] and clock.now == 0


@pytest.mark.parametrize('field,value', [('stage', 'arbitrary'), ('point', 'Scheduler.arbitrary'), ('tp_rank', True),
    ('pp_rank', 1), ('max_hold_ms', 0), ('max_hold_ms', 300001), ('source_sha256', 'bad'), ('session', '../bad')])
def test_plan_is_closed_and_bound_to_the_known_source(field, value):
    assets, private, receipt = candidate_session('0.5.22', delay=OPTIONS)
    assert validate_session(json.loads(json.dumps(receipt))) == assets
    changed = deepcopy(receipt)
    changed['delay'][field] = value
    with pytest.raises(ValueError): validate_session(changed)
    assert set(private) == {'request-identity-lif07-key.json'}
