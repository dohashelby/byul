"""EXAMPLE retained copies, unchanged Guard EVD/RES/RPT; no live sender."""
from copy import deepcopy
import json
from pathlib import Path
import pytest

from guard.models import Evidence, canonical_json, sha256_hex
from guard.core.select import select
from guard.core.judge import judge_plan
from guard.core.report import build_report
from guard.store import Store
from guard.store.packs import put_pack
from tests.builders import policy, baseline_pack, T0
from test_native_c_log_collection import original_graph
from guard_sglang.native_c.log_collection import prepare_log_collection
from guard_sglang.native_c.log_file_reader import (ExistingLogFileReader,
    collect_existing_file_log_originals, review_existing_file_log_report, ARTIFACT)


def graph(tmp_path, version, state='complete', *, kubernetes=False):
    _, _, _, _, _, _, old = original_graph(tmp_path / 'base', version)
    pack = baseline_pack(); env = old['env']; trial = deepcopy(old['trial'])
    world = None
    if kubernetes:
        from test_native_c_response_execution import example
        root = tmp_path / 'kube'; root.mkdir()
        env, _, _, _, world, cfg = example(root, version)
        old['target'] = json.loads(Path(cfg['upstream']['target']).read_bytes())
        old['sources'][0]['container'] = old['target']['kubernetes']['engine']['container']
    values = deepcopy(old['policy'].values['OBS-03']); values['required_sources'] = ['engine', 'retained']
    pol = policy(pack.ref(), scope={'include': ['OBS-03']}, values={'OBS-03': values})
    plan = select(pack, [env], pol)
    corr = trial['correlation']
    events = [{'request_id': corr['normal'], 'event': 'normal'},
        {'request_id': corr['error'], 'event': 'error', 'exception': 'EXAMPLE-owned-private-dump'}]
    text = ''.join('2026-12-06T00:00:01Z ' + json.dumps(e) + '\n' for e in events)
    retained = text
    if state == 'historical':
        retained = retained.replace(corr['normal'], 'EXAMPLE-other-request').replace(corr['error'], 'EXAMPLE-other-error')
    if state == 'outside_window': retained = retained.replace('00:00:01Z', '00:00:04Z')
    if state == 'plain': retained = 'EXAMPLE-owned-private-unstructured\n'
    if state == 'no_dump': retained = retained.replace(', "exception": "EXAMPLE-owned-private-dump"', '')
    path = tmp_path / 'retained.jsonl'; path.write_bytes(retained.encode())
    if state == 'invalid_utf8': path.write_bytes(b'\xff\n')
    if state == 'truncated_json': path.write_bytes(retained[:-2].encode())
    if state == 'no_final_newline': path.write_bytes(retained.rstrip('\n').encode())
    expected = sha256_hex(path.read_bytes())
    source = {'id': 'retained', 'kind': 'container_file', 'role': 'copy', 'container': 'EXAMPLE-retained', 'path': str(path)}
    sources = [old['sources'][0], source]
    args = {**old, 'env': env, 'policy': pol, 'plan': plan, 'sources': sources, 'trial': trial}
    if state == 'missing': path.unlink()
    if state == 'wrong_digest': expected = '0' * 64
    if state == 'replaced_after_pin': path.write_bytes(b'{}\n')
    calls = []
    def engine(source, window, *, timeout):
        calls.append(source['id'])
        return {'source': source, 'window': window, 'text': text, 'returncode': 0,
            'source_complete': True, 'identity_stable': True, 'truncated': False, 'timed_out': False}
    # The unit engine callback is explicitly EXAMPLE. The local copy reader
    # cannot replace, authenticate, or imply an actual engine producer.
    # Use the generic stream here; Kubernetes delegation has its own tests.
    sources[0]['kind'] = 'kubernetes_pod_logs' if kubernetes else 'docker_logs'
    def runner(argv, **kwargs):
        if 'logs' in argv:
            calls.append('engine')
            return {'returncode': 0, 'stdout_bytes': text.encode(), 'stderr_bytes': b'',
                'capture': {'bounded_at_source': True, 'complete': True, 'pipes_closed': True,
                    'timed_out': False, 'truncated': False, 'read_errors': []}}
        assert 'exec' not in argv and 'attach' not in argv
        return world.runner(argv, **kwargs)
    draft = collect_existing_file_log_originals(**args, workdir=tmp_path / 'capture',
        originals=[{'source_id': 'retained', 'raw_sha256': expected}],
        additional_readers=None if kubernetes else {'engine': engine}, runner=runner if kubernetes else None)
    if kubernetes: assert not world.packets
    store = Store(tmp_path / 'store'); put_pack(store, pack.path)
    for obj in (env, pol, plan): store.put(obj)
    artifacts = []
    for a in draft.artifacts:
        if a.name == ARTIFACT and state == 'missing_receipt': continue
        raw = a.path.read_bytes()
        if a.name == ARTIFACT and state == 'wrong_attempt':
            packet = json.loads(raw); packet['preparation_sha256'] = '0' * 64; raw = canonical_json(packet)
        b = store.put_artifact(raw)
        artifacts.append({'name': a.name, 'path': b.path, 'sha256': b.sha256, 'bytes': b.bytes, 'collected_at': T0, 'collector': a.collector})
    evd = Evidence(id='EVD-EXAMPLE-retained-file', created_at=T0, data_origin='EXAMPLE', plan=plan.ref(), check_id='OBS-03',
        side='single', environment=env.ref(), execution={'status': draft.status, 'attempt_id': args['attempt_id']},
        normal_control=draft.normal_control, challenges=draft.challenges, observations=draft.observations, artifacts=artifacts).seal()
    store.put(evd)
    result, = judge_plan(store, pack, plan, as_of=T0, attempt_id=args['attempt_id'])
    report = build_report(store, pack, plan, as_of=T0, attempt_id=args['attempt_id']); store.put(report)
    return store, evd, result, report, args, expected, calls


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
@pytest.mark.parametrize('state', ['complete', 'historical', 'outside_window', 'plain', 'no_dump',
    'missing', 'wrong_digest', 'replaced_after_pin', 'invalid_utf8', 'truncated_json', 'no_final_newline'])
def test_retained_original_copy_flows_to_original_judge_and_report(tmp_path, version, state):
    store, evd, result, report, args, expected, calls = graph(tmp_path, version, state)
    review = review_existing_file_log_report(store, report.ref(), evd.ref())
    assert calls == ['engine']
    assert review['same_trial_source_reads_and_projection_verified']
    assert review['original_security_verdict'] == result.verdicts.security.value
    unread = state in {'missing', 'wrong_digest', 'replaced_after_pin', 'invalid_utf8'}
    assert review['same_attempt_copy_bytes_correlated'] is (not unread)
    assert review['projection_review']['analysis']['log_coverage_complete'] is (state in {'complete', 'no_final_newline'})
    if state not in {'complete', 'no_final_newline'}: assert result.verdicts.security.value != 'PASS'
    for key in ('producer_authenticated', 'independent_clock_verified', 'whole_check_verified', 'local_copy_identity_is_producer_identity'):
        assert review[key] is False
    for a in evd.artifacts:
        raw = (store.root / a.path).read_bytes()
        for secret in [*args['trial']['correlation'].values(), *args['trial']['markers'].values(),
                'EXAMPLE-owned-private-dump', 'EXAMPLE-owned-private-unstructured']:
            assert secret.encode() not in raw


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
@pytest.mark.parametrize('state', ['missing_receipt', 'wrong_attempt'])
def test_missing_or_wrong_attempt_original_never_qualifies(tmp_path, version, state):
    store, evd, _, report, *_ = graph(tmp_path, version, state)
    with pytest.raises(ValueError): review_existing_file_log_report(store, report.ref(), evd.ref())


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_reader_selected_scope_and_one_read_only(tmp_path, version):
    _, _, _, _, args, expected, _ = graph(tmp_path, version)
    prepared = prepare_log_collection(**args); source = args['sources'][1]
    reader = ExistingLogFileReader(args['env'], args['target'], prepared, source, {'source_id': 'retained', 'raw_sha256': expected})
    got = reader(source, args['trial']['window'], timeout=30)
    assert got['file_identity_stable'] and got['raw_retained_sha256'] == expected
    with pytest.raises(ValueError, match='ALREADY_USED'): reader(source, args['trial']['window'], timeout=30)
    changed = deepcopy(source); changed['role'] = 'engine'
    with pytest.raises(ValueError, match='SELECTED_COPY_REQUIRED'):
        ExistingLogFileReader(args['env'], args['target'], prepared, changed, {'source_id': 'retained', 'raw_sha256': expected})


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
@pytest.mark.parametrize('state', ['complete', 'missing'])
def test_copy_reader_reuses_existing_kubernetes_engine_reader_and_both_original_receipts(tmp_path, version, state):
    store, evd, result, report, *_ = graph(tmp_path, version, state, kubernetes=True)
    review = review_existing_file_log_report(store, report.ref(), evd.ref())
    assert review['same_attempt_generation_and_source_bytes_correlated']
    assert review['same_attempt_copy_bytes_correlated'] is (state == 'complete')
    assert review['projection_review']['analysis']['log_coverage_complete'] is (state == 'complete')
    if state == 'missing': assert result.verdicts.security.value != 'PASS'
    assert review['producer_authenticated'] is False


def test_cross_stat_api_ctime_is_not_compared_but_each_metadata_identity_remains_strict():
    from guard_sglang.native_c.log_file_reader import _same_file
    a = dict(dev=1, ino=2, mode=0o100600, size=3, mtime_ns=4, ctime_ns=5)
    assert _same_file(a, {**a, 'ctime_ns': 6})
    for k in ('dev', 'ino', 'mode', 'size', 'mtime_ns'):
        assert not _same_file(a, {**a, k: a[k] + 1})
