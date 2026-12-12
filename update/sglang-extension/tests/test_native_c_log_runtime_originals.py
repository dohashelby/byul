"""Selected OBS-03 input -> actual runtime originals, with cause-tagged FAIL."""
import json
from pathlib import Path

import pytest

from guard.models import Evidence, canonical_json, load_pack, sha256_hex
from guard.core.select import select
from guard.core.judge import judge_plan
from guard.core.report import build_report
from guard.store import Store
from guard.store.packs import put_pack
from tests.builders import environment, policy, ROOT, T0

import test_native_c_log_kubernetes_reader as kubernetes
import test_native_c_log_installed_execution as installed
from guard_sglang.native_c import log_installed_factory as factory
from guard_sglang.native_c.log_installed_execution import review_installed_file_log_report
from guard_sglang.native_c.log_kubernetes_reader import ARTIFACT as RECEIPTS, BINDING_ARTIFACT
from guard_sglang.native_c.log_runtime_originals import (
    INDEPENDENT_CLOCK_CAUSE, LOADED_EMITTER_CAUSE, MISSING, PROFILE,
    check_runtime_original_obligations, review_runtime_log_originals, runtime_original_declaration)


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_actual_kubernetes_receive_and_clock_originals_are_cause_tagged_without_companion(
        tmp_path, version):
    store, evd, result, report, calls = kubernetes.graph(tmp_path, version, 'complete')
    review = review_runtime_log_originals(store, report.ref(), evd.ref())
    assert review['schema'] == 'guard-sglang-obs03-runtime-original-join/1'
    assert review['originals']['receive_path']['state'] == 'BOUND'
    assert review['originals']['receive_path']['binding_original_correlated'] is True
    assert review['originals']['receive_path']['all_returned_sources_complete'] is True
    assert review['originals']['clock']['state'] == 'BOUND'
    assert review['originals']['clock']['window'] == {'since': '2026-12-06T00:00:00Z',
                                                     'until': '2026-12-06T00:00:03Z'}
    assert review['originals']['emitter']['state'] == 'MISSING'
    assert review['state'] == 'FAIL'
    assert MISSING['emitter'] in review['cause_tags']
    assert LOADED_EMITTER_CAUSE in review['cause_tags']
    assert INDEPENDENT_CLOCK_CAUSE in review['cause_tags']
    assert MISSING['receive_path'] not in review['cause_tags']
    assert MISSING['clock'] not in review['cause_tags']
    assert review['original_security_verdict'] == result.verdicts.security.value
    assert not review['whole_check_verified'] and not review['selected_input_connected']
    assert calls


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_missing_receive_and_clock_originals_are_fail_causes_not_aborted(tmp_path, version, monkeypatch):
    store, evd, _, report, _ = kubernetes.graph(tmp_path, version, 'complete')
    import guard_sglang.native_c.log_runtime_originals as runtime
    original = runtime._one
    def missing(store_arg, evidence_arg, name):
        if name in {RECEIPTS, BINDING_ARTIFACT}:
            return None
        return original(store_arg, evidence_arg, name)
    monkeypatch.setattr(runtime, '_one', missing)
    review = review_runtime_log_originals(store, report.ref(), evd.ref())
    assert review['originals']['receive_path']['state'] == 'MISSING'
    assert review['originals']['clock']['state'] == 'MISSING'
    assert MISSING['receive_path'] in review['cause_tags']
    assert MISSING['clock'] in review['cause_tags']
    assert review['state'] == 'FAIL'
    assert evd.execution.status.value == 'COMPLETED'
    assert not review['whole_check_verified']


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_inconsistent_receive_original_is_reported_without_rewriting_verdict(tmp_path, version, monkeypatch):
    store, evd, result, report, _ = kubernetes.graph(tmp_path, version, 'complete')
    import guard_sglang.native_c.log_runtime_originals as runtime
    original = runtime._one
    def changed(store_arg, evidence_arg, name):
        found = original(store_arg, evidence_arg, name)
        if name != RECEIPTS or found is None:
            return found
        packet = json.loads(found[0])
        packet['rows'][0]['binding_sha256'] = 'e' * 64
        return canonical_json(packet), found[1]
    monkeypatch.setattr(runtime, '_one', changed)
    review = review_runtime_log_originals(store, report.ref(), evd.ref())
    assert review['originals']['receive_path']['state'] == 'INCONSISTENT'
    assert 'C_LOG_RECEIVE_PATH_ORIGINAL_INCONSISTENT' in review['cause_tags']
    assert review['original_security_verdict'] == result.verdicts.security.value
    assert not review['whole_check_verified']


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_installed_selected_input_binds_companion_and_keeps_loaded_emitter_missing(
        tmp_path, version, monkeypatch):
    captured = {}
    original = installed.retained.graph
    def graph(*args, **kwargs):
        captured['value'] = original(*args, **kwargs)
        return captured['value']
    monkeypatch.setattr(installed.retained, 'graph', graph)
    installed.test_source_selection_is_preflighted_before_reads_and_replayed_with_same_Guard_graph(
        tmp_path, version, 'complete', monkeypatch)
    store, evd, result, report, *_ = captured['value']
    review = review_runtime_log_originals(store, report.ref(), evd.ref())
    assert review['originals']['emitter']['state'] == 'INSTALLED_SOURCE_METADATA_BOUND'
    assert review['originals']['emitter']['installed_source_metadata_bound'] is True
    assert review['originals']['emitter']['loaded_emitter_original_present'] is False
    assert review['originals']['receive_path']['state'] == 'BOUND'
    assert review['originals']['clock']['state'] == 'BOUND'
    assert review['selected_input']['artifact_sha256'] \
        == next(a.sha256 for a in evd.artifacts if a.name == 'sglang-log-installation-capture.json')
    assert review['state'] == 'FAIL'
    assert LOADED_EMITTER_CAUSE in review['cause_tags']
    assert INDEPENDENT_CLOCK_CAUSE in review['cause_tags']
    supplement = review_installed_file_log_report(store, report.ref(), evd.ref())
    assert supplement['runtime_originals_review']['state'] == 'FAIL'
    assert supplement['runtime_originals_review']['cause_tags'] == review['cause_tags']
    assert not supplement['actual_loaded_log_emitters_verified']
    assert not supplement['whole_check_verified']


class _Artifact:
    def __init__(self, name, path, body):
        self.name, self.path = name, path
        path.write_bytes(body)


class _Draft:
    def __init__(self, workdir, preparation, names):
        self.status = 'COMPLETED'
        self.data_origin = 'EXAMPLE'
        self.normal_control = {'attempted': True, 'succeeded': True}
        self.challenges = []
        self.observations = {}
        self.config = {'preparation': preparation}
        self.cleanup_errors = []
        workdir.mkdir(parents=True, exist_ok=True)
        self.artifacts = [_Artifact(name, workdir / name, name.encode()) for name in names]


def _prepared(env, attempt='EXAMPLE-runtime-originals'):
    return {'schema': 'guard-sglang-log-collection-preparation/1', 'check_id': 'OBS-03',
        'version': env.engine.version, 'environment_ref': env.ref().model_dump(mode='json'),
        'attempt_id': attempt, 'target_sha256': 'a' * 64, 'policy_values_sha256': 'b' * 64}


def test_runtime_input_declaration_is_published_and_obligations_are_fail_causes(tmp_path, monkeypatch):
    env = environment(engine={'name': 'sglang', 'version': '0.5.23'})
    prepared = _prepared(env)
    class FakeExecutor:
        def prepare(self, check, env_arg, values): return {}, [], prepared
    monkeypatch.setattr(factory, 'installed_file_log_executor', lambda *a, **k: FakeExecutor())
    capture = {'schema': 'guard-sglang-selected-log-source-collection/1',
        'preparation_sha256': 'c' * 64, 'config': {}, 'installation_envelope': {},
        'raw_stdout': b'{}', 'launch_argv_sha256': '8' * 64}
    selected = factory.prepare_selected_log_inputs({}, source_capture=capture, check=None, env=env,
        values={}, workdir=tmp_path / 'selected', runtime_originals=True)
    selection = selected['selection']
    assert selection['profile'] == PROFILE
    assert selection['runtime_originals'] == runtime_original_declaration(PROFILE)
    assert selected['runtime_original_state'] == 'DECLARED'
    assert not selected['whole_check_verified']

    required_names = {name for row in selection['runtime_originals'] for name in row['artifacts']}
    class RuntimeExecutor:
        def run(self, check, env_arg, values, adapter, workdir):
            return _Draft(Path(workdir), prepared, required_names - {RECEIPTS})
    executor = factory.SelectedInstalledLogExecutor(selection)
    monkeypatch.setattr(executor, '_executor', lambda: RuntimeExecutor())
    draft = executor.run(None, env, {}, None, tmp_path / 'run')
    obligations = next(a for a in draft.artifacts
                       if a.name == 'sglang-log-runtime-original-obligations.json')
    packet = json.loads(obligations.path.read_bytes())
    assert packet['required'] == runtime_original_declaration(PROFILE)
    assert packet['state'] == 'FAIL'
    assert packet['cause_tags'] == sorted(['C_LOG_RECEIVE_PATH_ORIGINAL_MISSING',
                                           'C_LOG_CLOCK_ORIGINAL_MISSING'])
    assert packet['missing_artifacts'] == sorted({RECEIPTS})
    assert draft.status == 'COMPLETED'  # missing originals are not an ABORTED selected run
    checked = check_runtime_original_obligations(selection['runtime_originals'], draft.artifacts,
        prepared=prepared, env=env)
    assert checked == packet


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_runtime_profile_engine_only_selection_reaches_existing_Guard_graph_and_review(
        tmp_path, version, monkeypatch):
    import json as json_module
    import test_native_c_log_collection as logs
    from test_native_c_log_installed_execution import source_capture
    from test_native_c_response_execution import example
    from guard_sglang.native_c.log_collection import prepare_log_collection
    from guard_sglang.native_c.log_installed_factory import (
        prepare_selected_log_inputs, selected_log_analysis_factory)
    pack = load_pack(ROOT / 'packs/PACK-BASELINE')
    monkeypatch.setattr(logs, 'baseline_pack', lambda: pack)
    old = logs.original_graph(tmp_path / 'seed', version)[-1]
    root = tmp_path / 'kube'; root.mkdir()
    env, _, _, _, world, cfg = example(root, version)
    target = json_module.loads(Path(cfg['upstream']['target']).read_bytes())
    values = old['policy'].values
    pol = policy(pack.ref(), scope={'include': ['OBS-03']}, values=values)
    plan = select(pack, [env], pol)
    sources = [{'id': 'engine', 'kind': 'kubernetes_pod_logs', 'role': 'engine',
        'container': target['kubernetes']['engine']['container']}]
    args = {**old, 'env': env, 'policy': pol, 'plan': plan, 'target': target, 'sources': sources}
    prepared = prepare_log_collection(**args)
    capture = source_capture(env, target, prepared, 'complete')
    config = {'profile': 'sglang-installed-kubernetes-log-collection/1',
              'attempt_id': args['attempt_id']}
    inputs = {'schema': 'guard-sglang-existing-log-file-inputs/1', 'sources': sources,
        'trial': args['trial'], 'originals': []}
    for name, doc in {'policy': pol.to_dict(), 'plan': plan.to_dict(), 'target': target,
            'inputs': inputs}.items():
        raw = canonical_json(doc); path = tmp_path / (name + '.json'); path.write_bytes(raw)
        config[name] = str(path); config[name + '_sha256'] = sha256_hex(raw)
    corr = args['trial']['correlation']
    events = [{'request_id': corr['normal'], 'event': 'normal'},
        {'request_id': corr['error'], 'event': 'error', 'exception': 'EXAMPLE-owned-private-dump'}]
    text = ''.join('2026-12-06T00:00:01Z ' + json_module.dumps(event) + '\n' for event in events)
    calls = []
    def runner(argv, **kwargs):
        if 'logs' in argv:
            calls.append(True)
            return {'returncode': 0, 'stdout_bytes': text.encode(), 'stderr_bytes': b'',
                'capture': {'bounded_at_source': True, 'complete': True, 'pipes_closed': True,
                    'timed_out': False, 'truncated': False, 'read_errors': []}}
        assert 'exec' not in argv and 'attach' not in argv
        return world.runner(argv, **kwargs)
    selected = prepare_selected_log_inputs(config, source_capture=capture,
        check=pack.checks['OBS-03'], env=env, values=pol.values['OBS-03'],
        workdir=tmp_path / 'selected', runner=runner, runtime_originals=True)
    executor = selected_log_analysis_factory({'log_analysis': selected['selection']})
    executor.runner = runner
    draft = executor.run(pack.checks['OBS-03'], env, pol.values['OBS-03'], None, tmp_path / 'capture')
    obligation = next(a for a in draft.artifacts
        if a.name == 'sglang-log-runtime-original-obligations.json')
    assert json_module.loads(obligation.path.read_bytes())['state'] == 'OBSERVED'
    store = Store(tmp_path / 'store'); put_pack(store, pack.path)
    for obj in (env, pol, plan):
        store.put(obj)
    artifacts = []
    for artifact in draft.artifacts:
        blob = store.put_artifact(artifact.path.read_bytes())
        artifacts.append({'name': artifact.name, 'path': blob.path, 'sha256': blob.sha256,
            'bytes': blob.bytes, 'collected_at': T0, 'collector': artifact.collector})
    evd = Evidence(id='EVD-EXAMPLE-runtime-originals', created_at=T0, data_origin='EXAMPLE',
        plan=plan.ref(), check_id='OBS-03', side='single', environment=env.ref(),
        execution={'status': draft.status, 'attempt_id': args['attempt_id']},
        normal_control=draft.normal_control, challenges=draft.challenges,
        observations=draft.observations, artifacts=artifacts).seal()
    store.put(evd)
    result, = judge_plan(store, pack, plan, as_of=T0, attempt_id=args['attempt_id'])
    report = build_report(store, pack, plan, as_of=T0, attempt_id=args['attempt_id']); store.put(report)
    review = review_installed_file_log_report(store, report.ref(), evd.ref())
    runtime = review['runtime_originals_review']
    assert runtime['originals']['emitter']['state'] == 'INSTALLED_SOURCE_METADATA_BOUND'
    assert runtime['originals']['receive_path']['state'] == 'BOUND'
    assert runtime['originals']['clock']['state'] == 'BOUND'
    assert runtime['runtime_original_obligations']['state'] == 'OBSERVED'
    assert runtime['state'] == 'FAIL'
    assert LOADED_EMITTER_CAUSE in runtime['cause_tags']
    assert INDEPENDENT_CLOCK_CAUSE in runtime['cause_tags']
    assert not review['actual_loaded_log_emitters_verified']
    assert not review['whole_check_verified']
    assert calls
