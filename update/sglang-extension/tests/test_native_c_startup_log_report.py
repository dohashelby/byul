"""Existing Guard EVD/RES/RPT with EXAMPLE metadata, no live failure or cleanup."""
from copy import deepcopy
import json

import pytest
from guard.models import Evidence, canonical_json, sha256_hex
from guard.core.select import select
from guard.core.judge import judge_plan
from guard.core.report import build_report
from guard.store import Store
from tests.builders import baseline_pack, environment, policy, T0
from test_native_c_startup_log_originals import inputs
from guard_sglang.native_c.trial_scope import MODEL_ID, MODEL_REVISION
from guard_sglang.native_c.startup_log_originals import review_retained_startup_error_log
from guard_sglang.native_c.startup_log_report import review_startup_error_report


def graph(tmp_path, monkeypatch, version, damage=None, omit_observations=False):
    raw, kwargs, message, key = inputs(tmp_path, monkeypatch, version)
    env = environment(engine={'name': 'sglang', 'version': version},
        model={'id': MODEL_ID, 'revision': MODEL_REVISION},
        runtime={'gpu_count': 1, 'gpu_model': 'L4', 'tp_size': 1, 'pp_size': 1, 'dp_size': 1})
    attempt = 'EXAMPLE-retained-error-log-report'
    target = {'lab': True, 'scope': 'EXAMPLE-owned-retained-log'}
    # Only bind fixture inputs before sealing; no live source/original is edited.
    updates = {'environment_sha256': env.content_sha256, 'attempt_sha256': sha256_hex(attempt.encode()),
               'target_sha256': sha256_hex(canonical_json(target))}
    kwargs['config']['watch'].update(updates)
    kwargs['envelope']['packet']['watch_packet'].update(updates)
    kwargs['envelope']['stdin_sha256'] = sha256_hex(canonical_json(kwargs['config']))
    kwargs['envelope']['packet']['input_sha256'] = kwargs['envelope']['stdin_sha256']
    review = review_retained_startup_error_log(raw, **kwargs)
    documents = {name: deepcopy(kwargs[name]) for name in ('config', 'receipt', 'envelope', 'read_metadata')}
    documents.update(review=deepcopy(review), target=target)
    if damage == 'review':
        documents['review']['actual_cleanup_effect_verified'] = True
    elif damage == 'attempt':
        documents['config']['watch']['attempt_sha256'] = '0' * 64
    elif damage == 'environment':
        documents['config']['watch']['environment_sha256'] = '0' * 64
    elif damage == 'target':
        documents['target']['scope'] = 'EXAMPLE-other-target'
    elif damage == 'version':
        documents['receipt']['version'] = '0.5.22' if version == '0.5.23' else '0.5.23'
    pack = baseline_pack()
    pol = policy(pack.ref(), scope={'include': ['OBS-02']})
    plan = select(pack, [env], pol)
    store = Store(tmp_path / 'store')
    for obj in (env, pol, plan):
        store.put(obj)
    names = {name: 'EXAMPLE-startup-' + name + '.json' for name in documents}
    artifacts = []
    for name, document in documents.items():
        if damage == 'missing-envelope' and name == 'envelope':
            continue
        body = canonical_json(document)
        assert message not in body and key not in body  # never persist these private values
        blob = store.put_artifact(body)
        artifacts.append({'name': names[name], 'path': blob.path, 'sha256': blob.sha256, 'bytes': blob.bytes,
                          'collected_at': T0, 'collector': 'EXAMPLE-declared-metadata-reader'})
    evd = Evidence(id='EVD-EXAMPLE-retained-error-log', created_at=T0, data_origin='EXAMPLE',
        plan=plan.ref(), check_id='OBS-02', side='single', environment=env.ref(),
        execution={'status': 'ABORTED', 'attempt_id': attempt, 'abort_reason': 'ACTUAL_CAUSE_AND_CLEANUP_UNVERIFIED'},
        normal_control={'attempted': False, 'succeeded': False},
        observations={} if omit_observations else review['observations'], artifacts=artifacts).seal()
    store.put(evd)
    result, = judge_plan(store, pack, plan, as_of=T0, attempt_id=attempt)
    report = build_report(store, pack, plan, as_of=T0, attempt_id=attempt)
    store.put(report)
    return store, evd, result, report, names, raw, key


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_exact_original_guard_graph_recomputes_c_and_b_review_without_upgrading_original_result(tmp_path, monkeypatch, version):
    store, evd, result, report, names, raw, key = graph(tmp_path, monkeypatch, version)
    before = [store.resolve(ref).content_sha256 for ref in (evd.ref(), result.ref(), report.ref())]
    value = review_startup_error_report(store, report.ref(), evd.ref(), originals=names, raw=raw, private_key_raw=key)
    assert value['review_recomputed'] and value['version'] == version
    assert value['original_result_ref'] == result.ref().model_dump(mode='json')
    assert value['original_security_verdict'] == result.verdicts.security.value != 'PASS'
    expected_functional = result.verdicts.functional.value if result.verdicts.functional is not None else 'NOT_OBSERVED'
    assert value['original_functional_verdict'] == expected_functional != 'PASS'
    assert value['evidence_observation_comparison']['activation_steps'] == 'EXACT_CONTRIBUTION'
    assert value['evidence_observation_comparison']['activation_violations'] == 'UNCOLLECTED'
    review = value['retained_log_review']
    assert review['historical_cause_review']['formatted_log_correspondences'][0]['unique_historical_formatted_message_correspondence']
    assert not value['official_report'] and not value['whole_check_verified']
    assert not value['actual_cleanup_effect_verified'] and not value['actual_log_writer_and_sink_authenticated']
    assert before == [store.resolve(ref).content_sha256 for ref in (evd.ref(), result.ref(), report.ref())]
    assert key.decode() not in json.dumps(value) and 'EXAMPLE-sensitive' not in json.dumps(value)


@pytest.mark.parametrize('damage', ['review', 'attempt', 'environment', 'target', 'version', 'missing-envelope'])
def test_changed_or_missing_saved_original_never_reaches_supplemental_success(tmp_path, monkeypatch, damage):
    store, evd, result, report, names, raw, key = graph(tmp_path, monkeypatch, '0.5.23', damage)
    with pytest.raises(ValueError):
        review_startup_error_report(store, report.ref(), evd.ref(), originals=names, raw=raw, private_key_raw=key)


def test_foreign_revision_private_raw_mismatch_duplicate_selection_and_missing_obs_remain_explicit(tmp_path, monkeypatch):
    store, evd, result, report, names, raw, key = graph(tmp_path, monkeypatch, '0.5.23', omit_observations=True)
    value = review_startup_error_report(store, report.ref(), evd.ref(), originals=names, raw=raw, private_key_raw=key)
    assert set(value['evidence_observation_comparison'].values()) == {'UNCOLLECTED'}
    changed = evd.model_copy(deep=True, update={'revision': evd.revision + 1}).seal()
    store.put(changed)
    with pytest.raises(ValueError, match='READER_OUTSIDE_REPORT'):
        review_startup_error_report(store, report.ref(), changed.ref(), originals=names, raw=raw, private_key_raw=key)
    with pytest.raises(ValueError, match='^C_STARTUP_LOG_'):
        review_startup_error_report(store, report.ref(), evd.ref(), originals=names, raw=raw + b' ', private_key_raw=key)
    duplicate = {**names, 'review': names['config']}
    with pytest.raises(ValueError, match='ORIGINAL_SELECTION_INVALID'):
        review_startup_error_report(store, report.ref(), evd.ref(), originals=duplicate, raw=raw, private_key_raw=key)
