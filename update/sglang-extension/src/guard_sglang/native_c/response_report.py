"""Source/case consistency on original REQ-13 EVD/RES/RPT, no verdict rewrite."""
from guard.runtime.bounded import strict_json
import re
from guard.store.packs import get_pack
from .field_originals import _original, _report_graph, _reader_for_report, _result_for_report, original_functional_verdict
from .response_preparation import response_case_inputs


def review_response_report(store, report_ref, reader_evd_ref):
    report, plan, results = _report_graph(store, report_ref)
    evidence = _reader_for_report(store, report, plan, reader_evd_ref)
    store.validate_object(evidence)
    if evidence.check_id != 'REQ-13':
        raise ValueError('C_RESPONSE_REPORT_EVIDENCE_SCOPE_CHANGED')
    env = store.resolve(evidence.environment)
    policy = store.resolve(plan.inputs.policy)
    check = get_pack(store, plan.inputs.pack).checks['REQ-13']
    selected = {}
    pins = {}
    for key, name in [('prepared', 'sglang-response-case-inputs.json'),
                      ('protocol', 'sglang-response-protocol-source.py'), ('target', 'sglang-response-target.json')]:
        raw, artifact = _original(store, evidence, name, 256 * 1024)
        selected[key] = raw if key == 'protocol' else strict_json(raw, limit=256 * 1024)
        pins[key] = {'name': name, 'sha256': artifact.sha256, 'bytes': artifact.bytes}
    prepared = selected['prepared']
    if type(prepared) is not dict:
        raise ValueError('C_RESPONSE_REPORT_PREPARATION_REQUIRED')
    recomputed = response_case_inputs(env=env, policy=policy, plan=plan, check=check, target=selected['target'],
        attempt_id=evidence.execution.attempt_id, endpoint=prepared.get('endpoint'), protocol_raw=selected['protocol'])
    if prepared != recomputed:
        raise ValueError('C_RESPONSE_REPORT_PREPARATION_CHANGED')
    samples_raw, artifact = _original(store, evidence, 'response_samples.json', 256 * 1024)
    wrapper = strict_json(samples_raw, limit=256 * 1024)
    if (type(wrapper) is not dict or set(wrapper) != {'unredacted_capture_sha256', 'encoding', 'redaction', 'capture'}
            or wrapper['encoding'] != 'UTF-8; source CLI decoding may replace invalid bytes'
            or wrapper['redaction'] != 'configured authorization keys and labelled credential values'
            or type(wrapper['unredacted_capture_sha256']) is not str
            or re.fullmatch('[0-9a-f]{64}', wrapper['unredacted_capture_sha256']) is None):
        raise ValueError('C_RESPONSE_REPORT_CAPTURE_PROFILE_REQUIRED')
    sample = wrapper['capture']
    if (type(sample) is not dict or sample.get('artifact_profile') != 'response-content-projection/1'
            or type(sample.get('samples')) is not list or len(sample['samples']) > 256):
        raise ValueError('C_RESPONSE_REPORT_CAPTURE_PROFILE_REQUIRED')
    expected = {(row['target'], row['case']) for row in prepared['cases']}
    seen = set()
    capture_gaps = []
    for row in sample['samples']:
        if (type(row) is not dict or type(row.get('target')) is not str or type(row.get('case')) is not str
                or (row['target'], row['case']) not in expected or (row['target'], row['case']) in seen):
            raise ValueError('C_RESPONSE_REPORT_CASE_OUTSIDE_SELECTION')
        seen.add((row['target'], row['case']))
        outcome = row.get('outcome')
        capture = row.get('capture')
        safe_codes = {400, 413, 422}
        allowed = safe_codes if row['case'] == 'safe_error' else ({200} | safe_codes if row['case'].startswith('option:') else {200})
        if (type(outcome) is not int or outcome not in allowed or row.get('capture_error') is not None
                or type(capture) is not dict or capture.get('original_json_state') != 'valid'):
            capture_gaps.append(row['target'] + ':' + row['case'])
    missing = sorted(expected - seen)
    coverage = evidence.observations.get('response_coverage_complete')
    gaps = evidence.observations.get('response_coverage_gaps')
    if coverage is not None and coverage.collected and coverage.value is True and (
            missing or capture_gaps or prepared['preparation_gaps'] or type(sample.get('coverage_gaps')) is not list or sample['coverage_gaps']):
        raise ValueError('C_RESPONSE_REPORT_COMPLETE_WITH_MISSING_CASES')
    if gaps is not None and gaps.collected and gaps.value != sample.get('coverage_gaps'):
        raise ValueError('C_RESPONSE_REPORT_COVERAGE_GAPS_CHANGED')
    result = _result_for_report(report, results, evidence)
    return {'schema': 'guard-sglang-response-case-report-supplement/1',
        'source_report_ref': report.ref().model_dump(mode='json'), 'reader_evidence_ref': evidence.ref().model_dump(mode='json'),
        'original_result_ref': result.ref().model_dump(mode='json'), 'version': env.engine.version,
        'attempt_id': evidence.execution.attempt_id, 'source_originals': pins, 'case_preparation_recomputed': True,
        'response_samples_sha256': artifact.sha256, 'missing_cases': [{'target': t, 'case': c} for t, c in missing],
        'unredacted_capture_sha256_claim': wrapper['unredacted_capture_sha256'],
        'unredacted_capture_digest_recomputed': False,
        'capture_metadata_gaps': capture_gaps,
        'original_security_verdict': result.verdicts.security.value,
        'original_functional_verdict': original_functional_verdict(result),
        'original_security_failure_tags': [t.value for t in result.security_failure_tags],
        'private_response_values_replayed': False, 'response_semantics_recomputed': False, 'installed_source_verified': False,
        'actual_reader_or_actor_verified': False, 'whole_check_verified': False,
        'original_objects_and_verdicts_unchanged': True, 'official_report': False}


def recipe_files():
    from pathlib import Path
    from . import response_execution
    return response_execution.recipe_files() | {Path(__file__)}
