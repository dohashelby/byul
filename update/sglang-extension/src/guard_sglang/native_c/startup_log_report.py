"""Recompute a retained-log review on its exact existing OBS-02 report graph.

Protected log bytes and the cause observation key stay caller-owned/in memory.
Only already stored metadata originals are read; no object or verdict is written.
Graph/byte agreement does not authenticate a writer, failure cause or cleanup.
"""
from guard.models import Kind, canonical_json, sha256_hex
from guard.runtime.bounded import strict_json
from .field_originals import _original, _report_graph, _reader_for_report, _result_for_report, original_functional_verdict
from .startup_log_originals import review_retained_startup_error_log
from .trial_scope import _scope

NAMES = frozenset({'review', 'config', 'receipt', 'envelope', 'read_metadata', 'target'})
LIMITS = {'review': 4 * 1024**2, 'config': 256 * 1024, 'receipt': 2 * 1024**2,
          'envelope': 4 * 1024**2, 'read_metadata': 16 * 1024, 'target': 256 * 1024}


def review_startup_error_report(store, report_ref, reader_evd_ref, *, originals, raw,
                                private_key_raw=None):
    """Supplement only: exact metadata artifacts + caller's retained protected raw.

    ``originals`` selects six distinct existing artifact names. The captured
    review is recomputed, not trusted. Config ENV/attempt/target and version must
    agree with this exact graph. A distinct binding SHA is preserved without
    pretending that this metadata review admitted a physical target generation.
    """
    if (type(originals) is not dict or set(originals) != NAMES
            or any(type(v) is not str for v in originals.values())
            or len(set(originals.values())) != len(NAMES)):
        raise ValueError('C_STARTUP_REPORT_ORIGINAL_SELECTION_INVALID')
    report, plan, results = _report_graph(store, report_ref)
    evidence = _reader_for_report(store, report, plan, reader_evd_ref)
    store.validate_object(evidence)
    if (evidence.check_id != 'OBS-02' or not plan.item('OBS-02').selected
            or evidence.environment not in plan.inputs.environments
            or type(evidence.execution.attempt_id) is not str or not evidence.execution.attempt_id):
        raise ValueError('C_STARTUP_REPORT_EVIDENCE_SCOPE_CHANGED')
    env = store.resolve(evidence.environment)
    _scope(env)
    result = _result_for_report(report, results, evidence)
    documents = {}
    digests = {}
    for key, name in originals.items():
        body, artifact = _original(store, evidence, name, LIMITS[key])
        documents[key] = strict_json(body, limit=LIMITS[key])
        digests[key] = {'name': name, 'sha256': artifact.sha256, 'bytes': artifact.bytes}
    if any(type(value) is not dict for value in documents.values()):
        raise ValueError('C_STARTUP_REPORT_METADATA_OBJECT_REQUIRED')
    config, receipt = documents['config'], documents['receipt']
    watch = config.get('watch')
    if (type(watch) is not dict or receipt.get('version') != env.engine.version
            or watch.get('environment_sha256') != env.content_sha256
            or watch.get('attempt_sha256') != sha256_hex(evidence.execution.attempt_id.encode())
            or watch.get('target_sha256') != sha256_hex(canonical_json(documents['target']))):
        raise ValueError('C_STARTUP_REPORT_ENV_ATTEMPT_TARGET_CHANGED')
    saved = documents['review']
    recomputed = review_retained_startup_error_log(raw,
        read_metadata=documents['read_metadata'], selections=saved.get('selected_record_spans'),
        envelope=documents['envelope'], config=config, receipt=receipt, private_key_raw=private_key_raw)
    if saved != recomputed:
        raise ValueError('C_STARTUP_REPORT_REVIEW_CHANGED')
    # Other original B contributions may also exist in the EVD. Compare, never
    # replace a union or claim that this one contributor is its whole scope.
    comparisons = {}
    for name, expected in recomputed['observations'].items():
        actual = evidence.observations.get(name)
        comparisons[name] = ('UNCOLLECTED' if actual is None or not actual.collected else
            'EXACT_CONTRIBUTION' if actual.value == expected['value'] and actual.collected == expected['collected']
            else 'DIFFERENT_DO_NOT_REPLACE')
    return {'schema': 'guard-sglang-startup-error-report-supplement/1',
        'source_report_ref': report.ref().model_dump(mode='json'),
        'source_plan_ref': plan.ref().model_dump(mode='json'),
        'reader_evidence_ref': evidence.ref().model_dump(mode='json'),
        'environment_ref': env.ref().model_dump(mode='json'),
        'original_result_ref': result.ref().model_dump(mode='json'),
        'side': evidence.side.value, 'attempt_id': evidence.execution.attempt_id,
        'version': env.engine.version, 'originals': digests,
        'captured_target_sha256': watch['target_sha256'], 'binding_sha256': watch['binding_sha256'],
        'review_recomputed': True, 'evidence_observation_comparison': comparisons,
        'original_security_verdict': result.verdicts.security.value,
        'original_functional_verdict': original_functional_verdict(result),
        'original_security_failure_tags': [tag.value for tag in result.security_failure_tags],
        'retained_log_review': recomputed, 'original_objects_and_verdicts_unchanged': True,
        'captured_target_generation_independently_verified': False,
        'actual_log_writer_and_sink_authenticated': False, 'actual_cleanup_effect_verified': False,
        'official_report': False, 'whole_check_verified': False}


def recipe_files():
    from pathlib import Path
    from . import field_originals, startup_log_originals
    return {Path(__file__)} | field_originals.recipe_files() | startup_log_originals.recipe_files()
