"""/39(0.32.0)·/40(0.33.0): 카탈로그 행으로 기반 /8을 설정한다. /25와 같은 방식이며 판본을 섞지 않는다."""
import hashlib
import json
from pathlib import Path
import threading
import types
from types import SimpleNamespace

import pytest

from guard.adapters import engine_profiles
from guard.adapters import vllm_lifecycle_profiles as profiles
from guard.adapters import vllm_lifecycle_release_catalog as catalog
from guard.adapters import vllm_lifecycle_release_sensor as release25
from guard.adapters import vllm_lifecycle_sensor as legacy
from guard.collectors import lifecycle
from guard.executors import lifecycle_capture as capture
from guard.executors.registry import resolve_executor
from tests.test_lifecycle_capture import external  # noqa: F401  (fixture)
from tests.test_lifecycle_sensor import CONTEXT, FakeOS, SilentThread

REPO = Path(__file__).resolve().parents[2]
P032, P033 = 'vllm-native-lifecycle-metadata/39', 'vllm-native-lifecycle-metadata/40'
RELEASES = {P032: '0.32.0', P033: '0.33.0'}
# /8 대상 함수가 0.31.0과 달라 행을 두지 않은 모듈: 바뀐 함수는 모두 검토해 reviews에 근거를 두고 열었다.
CHANGED = {P032: set(), P033: set()}
REVIEWED = {P032: {'vllm.v1.worker.gpu_model_runner', 'vllm.model_executor.model_loader.base_loader',
                   'vllm.model_executor.model_loader.default_loader', 'vllm.model_executor.model_loader.weight_utils'}}
REVIEWED[P033] = REVIEWED[P032] | {'vllm.v1.core.sched.scheduler', 'vllm.v1.core.block_pool',
                                   'vllm.v1.core.single_type_kv_cache_manager', 'vllm.v1.engine.output_processor'}


def _rendered(profile, path='/guard-lifecycle/guard_lifecycle_sensor.py'):
    module = types.ModuleType('_release_rows_fixture')
    module.__file__ = str(path)
    exec(compile(catalog.render_source(profile), module.__file__, 'exec', dont_inherit=True, optimize=0),
         module.__dict__)
    return module


@pytest.mark.parametrize('profile', sorted(RELEASES))
def test_catalog_rows_replace_only_code_equal_modules(profile):
    assert catalog.PROFILES == frozenset(RELEASES)
    assert catalog.BASE_SHA256 == release25.BASE_SHA256 == hashlib.sha256(Path(legacy.__file__).read_bytes()).hexdigest()
    row = catalog.row(profile)
    assert row['version'] == RELEASES[profile] and row['profile'] == profile
    assert set(row['rows']) < set(legacy.SOURCE_SHA) and not set(row['rows']) & CHANGED[profile]
    merged = profiles.source_hashes(profile)
    assert merged == {**legacy.SOURCE_SHA, **row['rows']}
    for module in CHANGED[profile]:
        assert merged[module] == legacy.SOURCE_SHA[module]
    assert profiles.points(profile) == legacy.POINTS
    assert profiles.point_sources(profile) == profiles.point_sources(release25.PROFILE)
    assert profiles.public_commit(profile) == row['commit'] != legacy.COMMIT
    assert profiles.SCHEMAS[profile] == row['schema']
    module = _rendered(profile)
    assert module.SPEC == catalog.spec(profile)
    assert profiles.asset_supported(profile, catalog.render_source(profile))
    assert not profiles.asset_supported(profile, catalog.render_source(sorted(set(RELEASES) - {profile})[0]))
    with pytest.raises(ValueError, match='LIFECYCLE_RELEASE_ROWS_UNAVAILABLE'):
        module.source_rows({k: v for k, v in legacy.SOURCE_SHA.items() if k not in row['rows']})


@pytest.mark.parametrize('profile', sorted(RELEASES))
def test_catalog_rows_are_the_image_bytes_of_the_compare_report(profile):
    report = json.loads((REPO / 'update/docs/dev-1/vllm-032-033/pin-compare-031-032-033.json').read_text())
    side = {'0.32.0': 'v0320', '0.33.0': 'v0330'}[RELEASES[profile]]
    files = {row['module']: row['sides'][side]['file'] for row in report['modules']}
    for module, digest in catalog.row(profile)['rows'].items():
        assert files[module]['sha256'] == digest
        assert report['modules'][[r['module'] for r in report['modules']].index(module)]['sides'][side]['pin_kind'] == 'image_pin'


@pytest.fixture(params=sorted(RELEASES))
def world(request, external, monkeypatch):  # noqa: F811
    profile = request.param
    prepared = lifecycle.prepare_assets(external / 'assets', REPO, profile=profile)
    assert lifecycle.load_prepared(external / 'assets/manifest.json') == prepared
    base = types.ModuleType('_release_rows_base_fixture')
    base.__file__ = legacy.__file__
    exec(compile(Path(legacy.__file__).read_bytes(), legacy.__file__, 'exec', dont_inherit=True, optimize=0), base.__dict__)
    fake = FakeOS()
    base.os = fake
    base._context = lambda: dict(CONTEXT)
    base._open_directory = lambda p: 10
    base.threading = SimpleNamespace(RLock=threading.RLock, Thread=SilentThread, Event=threading.Event)
    # The base records the installed sensor bytes; use the prepared asset file.
    _rendered(profile, external / 'assets/guard_lifecycle_sensor.py').configure(base)
    settings = json.loads((external / 'assets/settings.json').read_text())
    writer = base.Writer(settings, prepared['assets']['settings.json']['sha256'], dict(CONTEXT))
    return SimpleNamespace(profile=profile, prepared=prepared, base=base, writer=writer, fake=fake, root=external)


def test_prepared_catalog_profile_ships_the_exact_base_and_rendered_rows(world):
    prepared, row = world.prepared, catalog.row(world.profile)
    assert prepared['profile'] == world.profile
    assert set(prepared['assets']) == {'guard_lifecycle_sensor.py', 'sitecustomize.py', 'settings.json', 'guard_lifecycle_base.py'}
    assert prepared['assets']['guard_lifecycle_base.py']['sha256'] == catalog.BASE_SHA256
    assert prepared['assets']['guard_lifecycle_sensor.py']['sha256'] == hashlib.sha256(catalog.render_source(world.profile)).hexdigest()
    assert prepared['source_sha256'] == profiles.source_hashes(world.profile)
    assert world.base.PROFILE == world.profile and world.base.SCHEMA == row['schema'] and world.base.COMMIT == row['commit']
    assert legacy.PROFILE == 'vllm-native-lifecycle-metadata/8'


def _recording(world, rows):
    for event, payload in rows:
        world.writer.write(event, payload)
    world.writer.close('SEALED')
    return bytes(world.fake.data)


def test_catalog_module_rows_parse_and_other_release_bytes_are_rejected(world):
    module = 'vllm.v1.engine.core'
    row = catalog.row(world.profile)['rows']
    raw = _recording(world, [('MODULE', {'module': module, 'verified': True, 'source_sha256': row[module],
                                         'code_sha256': 'c' * 64}),
                             ('MODULE', {'module': 'vllm.v1.worker.gpu_model_runner', 'verified': False})])
    rows, summary = capture.parse_recording(raw, world.prepared)
    assert rows[0]['payload']['profile'] == world.profile and summary['source_profile_modules'] == [module]


def test_catalog_profile_does_not_admit_previous_release_bytes(world):
    module = 'vllm.v1.engine.core'
    raw = _recording(world, [('MODULE', {'module': module, 'verified': True,
                                         'source_sha256': legacy.SOURCE_SHA[module], 'code_sha256': 'c' * 64})])
    with pytest.raises(ValueError, match='LIFECYCLE_RECORDING_MODULE_HASH_INVALID'):
        capture.parse_recording(raw, world.prepared)


def test_executors_accept_catalog_profiles_like_release25():
    from guard.executors.kubernetes_native_route import KubernetesNativeRouteExecutor as R
    from guard.executors.kubernetes_request_termination import KubernetesRequestTerminationExecutor as T
    from guard.executors.kubernetes_request_attempts import KubernetesRequestAttemptsExecutor as A
    from guard.executors.kubernetes_observation_state import KubernetesObservationStateExecutor as O
    for executor in (T, A, O, R):
        assert {release25.PROFILE, P032, P033} <= executor.supported_native_profiles


def test_catalog_releases_open_only_base_row_features():
    for version in ('0.32.0', '0.33.0'):
        assert engine_profiles.resolve('vllm', version, 'lifecycle_release_rows').profile == 'vllm-lifecycle-release-rows/2'
        for executor in ('request_termination', 'observation_state', 'native_route', 'initialization', 'profiler_observation'):
            assert resolve_executor(executor, 'kubernetes', engine='vllm', version=version) is not None
        for feature in ('scoped_consumption', 'rank_failure'):
            assert not engine_profiles.supports('vllm', version, feature)
        for feature in ('native_lifecycle', 'unix_ipc', 'response_error', 'runner_capture', 'sampling', 'native_input',
                        'request_input_checks'):
            assert engine_profiles.supports('vllm', version, feature)
    for version in ('0.31.0', 'EXAMPLE-future'):
        assert not engine_profiles.supports('vllm', version, 'lifecycle_release_rows')


@pytest.mark.parametrize('profile', sorted(RELEASES))
def test_session_binding_admits_only_the_catalogued_image(profile):
    row = catalog.row(profile)
    def env(version, image, commit=None):
        return SimpleNamespace(engine=SimpleNamespace(name='vllm', version=version, image_digest=image,
                                                      source_commit=commit))
    other = sorted(set(RELEASES) - {profile})[0]
    with pytest.raises(ValueError, match='LIFECYCLE_RELEASE_ENGINE_UNSUPPORTED'):
        lifecycle.validate_session_binding(env(row['version'], catalog.row(other)['images'][0]), None, None,
                                           {'profile': profile})
    with pytest.raises(ValueError, match='LIFECYCLE_RELEASE_ENGINE_UNSUPPORTED'):
        lifecycle.validate_session_binding(env(row['version'], row['images'][0], '0' * 40), None, None,
                                           {'profile': profile})
    with pytest.raises(ValueError, match='LIFECYCLE_RELEASE_ENGINE_UNSUPPORTED'):
        lifecycle.validate_session_binding(env('0.31.0', row['images'][0]), None, None, {'profile': profile})


CAMPAIGNS = {'vllm-native-lifecycle-metadata/41': P032, 'vllm-native-lifecycle-metadata/42': P033}


@pytest.mark.parametrize('campaign', sorted(CAMPAIGNS))
def test_campaign_variant_combines_release_rows_and_initialization_row(campaign):
    from guard.adapters import vllm_campaign_lifecycle_sensor as campaign31
    from guard.adapters import vllm_initialization_sensor as init14
    from guard.adapters import vllm_profiler_sensor as profiler15
    release = CAMPAIGNS[campaign]
    row = catalog.row(release)
    assert catalog.CAMPAIGN_PROFILES == frozenset(CAMPAIGNS) and catalog.campaign_release(campaign) == release
    assert catalog.campaign_for_version(row['version']) == campaign
    files = catalog.campaign_files(campaign)
    assert files['guard_lifecycle_base.py'] == catalog.BASE_SHA256
    assert files['guard_lifecycle_release.py'] == hashlib.sha256(catalog.render_source(release)).hexdigest()
    assert files['guard_lifecycle_initialization.py'] == campaign31.INITIALIZATION14_SHA256 == hashlib.sha256(
        Path(init14.__file__).read_bytes()).hexdigest()
    assert files['guard_lifecycle_profiler.py'] == campaign31.PROFILER15_SHA256 == hashlib.sha256(
        Path(profiler15.__file__).read_bytes()).hexdigest()
    # REQ-12 output delivery member: the exact /37·/38 file, configured last as in /38, no release rows.
    from guard.adapters import vllm_output_delivery_sensor as delivery
    assert catalog.composite_members(campaign) == ('initialization', 'profiler', 'termination', 'output')
    assert files['guard_lifecycle_output.py'] == campaign31.OUTPUT_DELIVERY_SHA256 == hashlib.sha256(
        Path(delivery.__file__).read_bytes()).hexdigest()
    assert catalog.member_rows(campaign, 'output') == {} == delivery.SOURCE_ADDITIONS
    assert profiles.source_hashes(campaign)[delivery.MODULE] == row['rows'][delivery.MODULE]
    assert set(row['profiler_rows']) == set(profiler15.SOURCE_ADDITIONS)
    assert all(row['profiler_rows'][m] != profiler15.SOURCE_ADDITIONS[m] for m in profiler15.SOURCE_ADDITIONS)
    assert set(row['initialization_rows']) == set(init14.SOURCE_ADDITIONS)
    assert row['initialization_rows'][init14.MP] != init14.SOURCE_ADDITIONS[init14.MP]
    merged = profiles.source_hashes(campaign)
    assert merged == {**profiles.source_hashes(release), **row['initialization_rows'], **row['profiler_rows'],
                      **row['termination_rows']}
    assert profiles.SCHEMAS[campaign] == row['campaign']['schema'] and profiles.public_commit(campaign) == row['commit']
    assert profiles.point_sources(campaign) == profiles.point_sources(release25.PROFILE)
    assert profiles.asset_supported(campaign, catalog.render_campaign(campaign))
    assert not profiles.asset_supported(campaign, catalog.render_campaign(sorted(set(CAMPAIGNS) - {campaign})[0]))
    # The shipped /37·/38 composite bytes stay untouched.
    assert set(campaign31.PROFILES) == {'vllm-native-lifecycle-metadata/37', 'vllm-native-lifecycle-metadata/38'}


@pytest.mark.parametrize('campaign', sorted(CAMPAIGNS))
def test_campaign_variant_prepares_exact_member_files(campaign, external):  # noqa: F811
    prepared = lifecycle.prepare_assets(external / 'assets', REPO, profile=campaign)
    assert lifecycle.load_prepared(external / 'assets/manifest.json') == prepared
    files = catalog.campaign_files(campaign)
    assert set(prepared['assets']) == {'guard_lifecycle_sensor.py', 'sitecustomize.py', 'settings.json', *files}
    for name, digest in files.items():
        assert prepared['assets'][name]['sha256'] == digest
    assert prepared['assets']['guard_lifecycle_sensor.py']['sha256'] == hashlib.sha256(catalog.render_campaign(campaign)).hexdigest()
    assert prepared['source_sha256'] == profiles.source_hashes(campaign)


def test_campaign_variants_are_accepted_where_release_composite_037_is():
    from guard.executors.kubernetes_request_termination import KubernetesRequestTerminationExecutor as T
    from guard.executors import kubernetes_profiler_control as profiler_control
    from guard.executors import kubernetes_initialization as initialization
    assert set(CAMPAIGNS) <= T.supported_native_profiles
    assert profiler_control.RELEASE_CAMPAIGN_PROFILES == initialization.RELEASE_CAMPAIGN_PROFILES == frozenset(CAMPAIGNS)


@pytest.mark.parametrize('campaign', sorted(CAMPAIGNS))
def test_profiler_samples_validate_against_the_release_rows(campaign):
    from guard.adapters import vllm_profiler_metadata as metadata
    from guard.adapters import vllm_profiler_sensor as profiler15
    rows = catalog.row(CAMPAIGNS[campaign])['profiler_rows']
    assert set(rows) == set(profiler15.SOURCE_ADDITIONS)
    source = Path(metadata.__file__).read_text()
    assert 'release_catalog.is_campaign(recorded)' in source


@pytest.mark.parametrize('release', sorted(RELEASES))
def test_release_source_bytes_qualify_every_profiler_and_initialization_point(release, monkeypatch):
    """태그 원본(이미지 bytes와 같음)으로 /15·/14 관측기의 정확 bytes 자격을 판본 행으로 통과한다."""
    from guard.adapters import vllm_initialization_sensor as init14
    from guard.adapters import vllm_profiler_sensor as profiler15
    row = catalog.row(release)
    root = REPO / 'update/tests/fixtures' / ('vllm-' + row['version'])

    def module(name):
        value = types.ModuleType(name)
        value.__file__ = str(root / (name.replace('.', '/') + '.py.txt'))
        return value

    monkeypatch.setattr(profiler15, 'SOURCE_ADDITIONS', dict(row['profiler_rows']))
    for name, classes in profiler15.TARGETS.items():
        codes = profiler15.checked_codes(module(name), legacy)
        assert {f'{cls}.{method}' for cls, methods in classes.items() for method in methods} <= set(codes)
    router = profiler15.checked_codes(module(profiler15.ROUTER), legacy)
    assert set(profiler15.API_POINTS.values()) <= set(router)
    monkeypatch.setattr(init14, 'SOURCE_ADDITIONS', dict(row['initialization_rows']))
    assert init14.POINTS <= set(init14.checked_codes(module(init14.MP), legacy))
    # 이전 판본 고정값으로는 같은 bytes가 자격을 얻지 못한다.
    monkeypatch.setattr(init14, 'SOURCE_ADDITIONS', {init14.MP: legacy.SOURCE_SHA.get(init14.MP, '0' * 64)})
    with pytest.raises(ValueError):
        init14.checked_codes(module(init14.MP), legacy)


@pytest.mark.parametrize('release', sorted(RELEASES))
def test_release_source_bytes_qualify_every_termination_point(release, monkeypatch):
    from guard.adapters import vllm_termination_sensor as termination23
    row = catalog.row(release)
    root = REPO / 'update/tests/fixtures' / ('vllm-' + row['version'])
    assert set(row['termination_rows']) == set(termination23.SOURCE_ADDITIONS)
    monkeypatch.setattr(termination23, 'SOURCE_ADDITIONS', dict(row['termination_rows']))
    for name, classes in termination23.TARGETS.items():
        module = types.ModuleType(name)
        module.__file__ = str(root / (name.replace('.', '/') + '.py.txt'))
        codes = termination23.checked_codes(module, legacy)
        assert {f'{cls}.{method}' for cls, methods in classes.items() for method in methods} <= set(codes)
    # /8 기반 행과 겹치는 모듈은 같은 설치 bytes다(판본 혼합 없음).
    assert all(row['rows'][m] == sha for m, sha in row['termination_rows'].items() if m in row['rows'])


def test_reviewed_changed_base_functions_are_recorded():
    for profile in (P032, P033):
        reviews = catalog.row(profile)['reviews']
        assert set(reviews) == REVIEWED[profile] and set(reviews) <= set(catalog.row(profile)['rows'])
        assert all(text for module in reviews.values() for text in module.values())


STREAMS = {'vllm-native-lifecycle-metadata/43': P032, 'vllm-native-lifecycle-metadata/44': P033}


@pytest.mark.parametrize('variant', sorted(STREAMS))
def test_stream_variant_puts_the_unchanged_12_observer_over_the_release_rows(variant):
    """0.31.0이 /8 위에 /12를 쓰듯 /39·/40 위에 /12를 얹는다. uvicorn 원본 3개는 0.31.0 고정값과 같은 bytes다."""
    from guard.adapters import vllm_release_observation_sensor as release_observation
    from guard.adapters import vllm_stream_buffer_sensor as stream12
    release = STREAMS[variant]
    row = catalog.row(release)
    assert catalog.STREAM_PROFILES == frozenset(STREAMS) and catalog.stream_release(variant) == release
    assert catalog.stream_for_version(row['version']) == variant and not catalog.is_campaign(variant)
    assert catalog.COMPOSITE_PROFILES == frozenset(STREAMS) | frozenset(CAMPAIGNS)
    assert catalog.composite_members(variant) == ('stream',)
    upstream = json.loads((REPO / 'update/tests/fixtures/uvicorn-054/UPSTREAM.json').read_bytes())['files']
    assert row['stream_rows'] == stream12.SOURCE_ADDITIONS == {
        path.removesuffix('.py').replace('/', '.'): value['sha256'] for path, value in upstream.items()
        if path.startswith('uvicorn/protocols/http/')}
    files = catalog.campaign_files(variant)
    assert files == {'guard_lifecycle_base.py': catalog.BASE_SHA256,
                     'guard_lifecycle_release.py': hashlib.sha256(catalog.render_source(release)).hexdigest(),
                     'guard_lifecycle_stream.py': release_observation.STREAM_SHA256}
    assert release_observation.STREAM_SHA256 == hashlib.sha256(Path(stream12.__file__).read_bytes()).hexdigest()
    assert profiles.source_hashes(variant) == {**profiles.source_hashes(release), **row['stream_rows']}
    assert profiles.SCHEMAS[variant] == row['stream']['schema'] and profiles.public_commit(variant) == row['commit']
    assert profiles.point_sources(variant) == profiles.point_sources(release25.PROFILE)
    assert profiles.asset_supported(variant, catalog.render_campaign(variant))
    assert not profiles.asset_supported(variant, catalog.render_campaign(sorted(set(STREAMS) - {variant})[0]))
    assert not profiles.asset_supported(variant, catalog.render_campaign(row['campaign']['profile']))


@pytest.mark.parametrize('version', ('0.32.0', '0.33.0'))
def test_stream_buffer_opens_for_the_release_without_a_gap(version):
    from guard.adapters.engine_provider import get_provider
    assert engine_profiles.resolve('vllm', version, 'stream_buffer').profile == 'vllm-lifecycle-release-rows/2'
    assert resolve_executor('stream_buffer', 'kubernetes', engine='vllm', version=version) is not None
    assert get_provider('vllm').executor_gap(version, 'stream_buffer') is None


@pytest.mark.parametrize('variant', sorted(STREAMS) + sorted(CAMPAIGNS))
def test_composite_variant_composes_from_its_exact_prepared_members(variant, tmp_path):
    """준비 자산 그대로 합성 템플릿을 실행한다: 구성원 파일 bytes 대조, 판본 행 설정, profile·schema·commit."""
    from guard.adapters import vllm_stream_buffer_sensor as stream12
    prepared = lifecycle.prepare_assets(tmp_path / 'assets', REPO, profile=variant)
    assert lifecycle.load_prepared(tmp_path / 'assets/manifest.json') == prepared
    assert set(prepared['assets']) == {'guard_lifecycle_sensor.py', 'sitecustomize.py', 'settings.json',
                                       *catalog.campaign_files(variant)}
    source = tmp_path / 'assets/guard_lifecycle_sensor.py'
    module = types.ModuleType('_catalog_composite_fixture')
    module.__file__ = str(source)
    exec(compile(source.read_bytes(), str(source), 'exec', dont_inherit=True, optimize=0), module.__dict__)
    assert module.SPEC['members'] == list(catalog.composite_members(variant))
    assert module.SPEC['open_sink'] is catalog.is_campaign(variant)
    module.ROOT = str(tmp_path / 'assets')
    composed = module._private_base()
    assert (composed.PROFILE, composed.SCHEMA, composed.COMMIT) == (
        variant, profiles.SCHEMAS[variant], profiles.public_commit(variant))
    assert composed.SOURCE_SHA == prepared['source_sha256'] == profiles.source_hashes(variant)
    if catalog.is_stream(variant):
        assert (composed.MAX_ROWS, composed.MAX_BYTES) == (stream12.MAX_ROWS, stream12.MAX_BYTES)
        assert any(cls.__name__ == 'StreamObservation' for cls in composed.Observer.__mro__)
        assert not any(cls.__name__ == 'DeliveryObservation' for cls in composed.Observer.__mro__)
    else:
        # The output delivery member stacks last over the release rows (REQ-12, as /38 does).
        from guard.adapters import vllm_output_delivery_sensor as delivery
        assert composed.Observer.__name__ == 'DeliveryObserver'
        assert any(cls.__name__ == 'DeliveryObservation' for cls in composed.Observer.__mro__)
        table = composed.POINTS[delivery.MODULE]
        assert table['RequestState'] == ('make_request_output',)
        assert table['RequestOutputCollector'] == ('put', 'get', 'get_nowait')
        assert 'add_request' in table['OutputProcessor']
    # 바뀐 구성원 bytes는 합성하지 않는다.
    member = tmp_path / 'assets' / sorted(set(catalog.campaign_files(variant)) - {'guard_lifecycle_base.py'})[-1]
    member.write_bytes(member.read_bytes() + b'# changed')
    with pytest.raises(ValueError, match='CAMPAIGN_LIFECYCLE_DEPENDENCY_UNAVAILABLE'):
        module._private_base()


def test_stream_variants_are_accepted_by_the_stream_and_capture_readers():
    from guard.executors import kubernetes_lifecycle_capture, kubernetes_stream_buffer
    for module in (kubernetes_stream_buffer, kubernetes_lifecycle_capture):
        assert 'release_catalog.STREAM_PROFILES' in Path(module.__file__).read_text()
    source = Path(kubernetes_lifecycle_capture.__file__).read_text()
    # 판본 합성(/41·/42)도 /37·/38처럼 확장 읽기·termination 한도를 쓴다.
    assert source.count('*campaign_sensor.PROFILES,*release_catalog.CAMPAIGN_PROFILES') == 2
