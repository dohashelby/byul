"""Closed-session state and read-only FD contracts; virtual Linux metadata."""
from copy import copy
import hashlib
from pathlib import Path
import sys
import types

import pytest

from guard.adapters import sglang_sealed_session as helper


def info(*, directory=False):
    return types.SimpleNamespace(st_dev=1, st_ino=2 if directory else 3, st_uid=1000,
        st_mode=0o40700 if directory else 0o100600, st_size=4096 if directory else 0,
        st_mtime_ns=1, st_ctime_ns=1)


@pytest.mark.parametrize('damage', [None, 'symlink', 'directory', 'mode', 'uid', 'nonempty', 'replaced', 'changed'])
def test_only_stable_owned_empty_private_regular_marker_is_accepted(damage):
    before = info()
    after, current = copy(before), copy(before)
    if damage == 'symlink': before.st_mode = 0o120600
    if damage == 'directory': before.st_mode = 0o40600
    if damage == 'mode': before.st_mode = 0o100644
    if damage == 'uid': before.st_uid = 2000
    if damage == 'nonempty': before.st_size = 1
    if damage == 'replaced': current.st_ino += 1
    if damage == 'changed': after.st_ctime_ns += 1
    if damage is None:
        helper.validate_marker(before, after, current, 1000)
    else:
        with pytest.raises(ValueError, match='MARKER_UNVERIFIED'):
            helper.validate_marker(before, after, current, 1000)


def virtual(monkeypatch, *, marker=True, damage=None):
    owner, sealed = info(directory=True), info()
    calls = {'opened': [], 'closed': [], 'context': 0}
    if damage == 'owner': owner.st_uid = 2000
    if damage == 'readable-directory': owner.st_mode = 0o40755
    if damage == 'readable-marker': sealed.st_mode = 0o100644
    if damage == 'nonempty': sealed.st_size = 1
    def opening(name, flags, *, dir_fd):
        assert name == 'SEALED' and dir_fd == 10 and flags == 7
        calls['opened'].append(name)
        if not marker: raise FileNotFoundError
        return 20
    def fstat(fd):
        assert fd in {10, 11, 20}
        value = copy(sealed if fd == 20 else owner)
        if damage == 'directory-replaced' and fd == 11: value.st_ino += 1
        return value
    def stat(name, *, dir_fd, follow_symlinks):
        assert name == 'SEALED' and dir_fd == 10 and follow_symlinks is False
        value = copy(sealed)
        if damage == 'marker-replaced': value.st_ino += 1
        return value
    mock_os = types.SimpleNamespace(O_RDONLY=1, O_NOFOLLOW=2, O_NONBLOCK=4,
        open=opening, fstat=fstat, stat=stat, read=lambda fd, count: b'x' if damage == 'nonempty' else b'',
        close=lambda fd: calls['closed'].append(fd))
    monkeypatch.setattr(helper, 'os', mock_os)
    class Observer:
        def __init__(self, config, digest): self.modules, self.writer = {}, None
    paths = []
    def directory(path):
        assert path == '/guard-lifecycle/data/' + 'a' * 32
        paths.append(path)
        return 10 if len(paths) == 1 else 11
    def context():
        calls['context'] += 1
        return {'uid': 1000}
    base = types.SimpleNamespace(CONFIG_PATH='/guard-lifecycle/settings.json', _OBSERVER=None, SOURCE_SHA={},
        sys=types.SimpleNamespace(modules={}, meta_path=[]), _context=context, _open_directory=directory,
        load_settings=lambda path: ({'session': 'a' * 32, 'output_dir': '/guard-lifecycle/data/' + 'a' * 32}, 'b' * 64),
        Observer=Observer, Finder=lambda observer: ('EXAMPLE-source-finder', observer))
    return base, calls


@pytest.mark.parametrize('marker', [False, True])
def test_fd_protocol_never_creates_or_reopens_recordings(monkeypatch, marker):
    base, calls = virtual(monkeypatch, marker=marker)
    assert helper.install_if_sealed(base, base.CONFIG_PATH) is marker
    if marker:
        assert base.SESSION_SEALED is True and base._OBSERVER.writer is None
        assert base._OBSERVER.active() is True
        value = object()
        assert base._OBSERVER.wrap('module', 'point', value) is value
        base._OBSERVER.emit('EXAMPLE-event', {'private': 'EXAMPLE-private'})
        base._OBSERVER.close()
        assert base._OBSERVER.writer is None and len(base.sys.meta_path) == 1
        assert calls['closed'] == [11, 20, 10]
    else:
        assert base._OBSERVER is None and base.sys.meta_path == []
        assert calls['closed'] == [10]
    assert calls['opened'] == ['SEALED'] and calls['context'] == 1


@pytest.mark.parametrize('damage', ['owner', 'readable-directory', 'readable-marker', 'nonempty', 'marker-replaced', 'directory-replaced'])
def test_malformed_or_replaced_seal_is_not_a_reason_to_silently_disable_observation(monkeypatch, damage):
    base, calls = virtual(monkeypatch, damage=damage)
    with pytest.raises(ValueError): helper.install_if_sealed(base, base.CONFIG_PATH)
    assert base._OBSERVER is None and base.sys.meta_path == []
    assert 10 in calls['closed']


@pytest.mark.parametrize('mode', ['presealed', 'open', 'seal-race', 'unavailable'])
def test_installation_distinguishes_an_owned_seal_from_an_unrelated_failure(monkeypatch, mode):
    answers = iter([True] if mode == 'presealed' else [False, mode == 'seal-race'])
    checks, installs = [], []
    def sealed(base, path):
        checks.append(path)
        return next(answers)
    monkeypatch.setattr(helper, 'install_if_sealed', sealed)
    base = types.SimpleNamespace(install=lambda path, **kw: installs.append((path, kw)) is None and mode == 'open')
    assert helper.install_observer(base, '/EXAMPLE/settings') is (mode != 'unavailable')
    assert len(installs) == (0 if mode == 'presealed' else 1)
    assert all(kw == {'open_sink': True} for _, kw in installs)
    assert len(checks) == (2 if mode in {'seal-race', 'unavailable'} else 1)
    if mode == 'open': assert base.SESSION_SEALED is False


@pytest.mark.parametrize('version,kind,allow_sealed', [(v, k, flag) for v in ('0.5.22', '0.5.23')
    for k in ('profiler', 'request') for flag in (False, True)])
def test_sensor_install_uses_only_the_explicit_closed_session_path(monkeypatch, version, kind, allow_sealed):
    from guard.adapters import sglang_profiler_sensor, sglang_request_identity_sensor
    from guard.adapters import sglang_profiler_preparation, sglang_request_identity_preparation
    if kind == 'profiler':
        sensor = sglang_profiler_sensor
        assets, receipt = sglang_profiler_preparation.candidate_session(version)
        dependency_name = '_artifact'
        path = '/guard-lifecycle/profiler-settings.json'
    else:
        sensor = sglang_request_identity_sensor
        assets, private, receipt = sglang_request_identity_preparation.candidate_session(version, slot='lif10')
        dependency_name = '_dependency'
        path = '/guard-lifecycle/request-identity-lif10-settings.json'
        monkeypatch.setattr(sensor, '_read_key', lambda base, filename: private[filename])
    monkeypatch.setattr(sys, 'meta_path', list(sys.meta_path))
    monkeypatch.setattr(sensor, '_BASE', None)
    monkeypatch.setattr(sensor.importlib.metadata, 'version', lambda name: version)
    def dependency(path, expected):
        raw = assets[Path(path).name]
        assert hashlib.sha256(raw).hexdigest() == expected
        return raw
    monkeypatch.setattr(sensor, dependency_name, dependency)
    configured, called = [], []
    original = sensor.configure
    def configure(*args, **kwargs):
        base = original(*args, **kwargs)
        def native_install(given, *, open_sink):
            assert given == path and open_sink is True and allow_sealed is False
            called.append('native')
            return True
        base.install = native_install
        configured.append(base)
        return base
    monkeypatch.setattr(sensor, 'configure', configure)
    def closed_install(base, given):
        assert given == path and allow_sealed is True
        called.append('sealed')
        helper.activate_source_only(base, {'session': receipt['session']}, 'b' * 64)
        return True
    monkeypatch.setattr(sensor, '_sealed_helper', lambda: types.SimpleNamespace(install_observer=closed_install))
    kwargs = {'allow_sealed': allow_sealed}
    if kind == 'request': kwargs['slot'] = 'lif10'
    assert sensor.install(path, **kwargs) is True
    assert called == ['sealed' if allow_sealed else 'native']
    assert sensor._BASE is configured[0] and sensor._BASE.SESSION_SEALED is allow_sealed
    if allow_sealed:
        assert sensor._BASE._OBSERVER.writer is None


@pytest.mark.parametrize('kind', ['profiler', 'request'])
def test_sealed_helper_is_an_exact_pinned_dependency(kind, monkeypatch):
    from guard.adapters import sglang_profiler_preparation as profiler
    from guard.adapters import sglang_request_identity_preparation as request
    original = Path.read_bytes
    def changed(path):
        return b'EXAMPLE-changed-helper' if path.name == 'sglang_sealed_session.py' else original(path)
    monkeypatch.setattr(Path, 'read_bytes', changed)
    with pytest.raises(ValueError, match='SOURCE_CHANGED|ASSETS_CHANGED'):
        (profiler if kind == 'profiler' else request).candidate_session('0.5.23')
