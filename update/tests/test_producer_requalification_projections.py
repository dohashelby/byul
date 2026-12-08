"""REQ-08·09 projection candidates of the producer re-qualification review (2026-12-08 user decision).

Every bundle here is a synthetic EXAMPLE in a temporary folder with an EXAMPLE image (its raise-site row
and the native-input lookup are stood in for that image only). Nothing here is a GPU fact or a
qualification: it fixes that the review recomputes every flag from the named facts, refuses an unbacked
flag, and checks a candidate only through the lookups' own `status(path=, assets=)` on a scratch copy.
"""
from __future__ import annotations

from copy import deepcopy
import hashlib
import json

import pytest

from guard.adapters import vllm_native_input_rejection as original
from guard.collectors import native_input
from guard.collectors import native_input_qualification
from guard.collectors import native_input_rejection_qualification as rejection
from guard.collectors import reused_input_qualification as reused
from tools import producer_requalification as tool

EXAMPLE_IMAGE = 'docker.io/example/requal-example@sha256:' + 'e' * 64
RUNTIME = 'cpython-3.12.3'
LABELS = ('before', 'challenge-0', 'after-0')


def _hash(value):
    return hashlib.sha256(str(value).encode()).hexdigest()


def window_facts(window, **changes):
    """EXAMPLE projection boot window facts: every value `window`, backed by one EXAMPLE engine startup line
    (kept verbatim with its SHA-256), an EXAMPLE engine log digest and an EXAMPLE projection run namespace."""
    line = f"INFO EXAMPLE engine config: model='/models', max_seq_len={window}, enforce_eager=False"
    facts = {**dict.fromkeys(tool.PROJECTION_WINDOW_KEYS, window), 'engine_log_values': [window],
             'engine_log_window_lines': [line], 'engine_log_window_lines_sha256': [_hash(line)],
             'engine_log_sha256': _hash('EXAMPLE engine log\n' + line), 'projection_run': 'EXAMPLE-root-baseline-projection'}
    facts.update(changes)
    return facts


@pytest.fixture
def example_image(tmp_path, monkeypatch):
    """An EXAMPLE raise-site row (the 0.30.0 sites, EXAMPLE image) and the native-input lookup stood in for it."""
    rows = json.loads(original.PROFILES.read_bytes())['profiles']
    row = deepcopy(next(p for p in rows if p['version'] == '0.30.0'))
    row['image'] = EXAMPLE_IMAGE
    profiles = tmp_path / 'EXAMPLE-profiles.json'
    profiles.write_text(json.dumps({'schema': 'guard-native-input-original-rejection-sites/1', 'profiles': [row]}))
    monkeypatch.setattr(original, 'PROFILES', profiles)
    real = native_input_qualification.status
    monkeypatch.setattr(native_input_qualification, 'status',
                        lambda engine, version, image, **kwargs: {'registered': True} if image == EXAMPLE_IMAGE
                        else real(engine, version, image, **kwargs))
    return row


def _admitted():
    return {'target_class': 'stock_sensor_overlay', 'stock_overlay_admission': {'admitted': True},
            'producer_registration': {'registered': True}}


def _draft():
    return {'status': 'COMPLETED', 'data_origin': 'DECLARED', 'cleanup_errors': []}


def rejection_run(values, source, site):
    from guard.input_matrix_policy import planned
    from guard.models import load_pack
    expected = planned(load_pack(tool.PACK).checks['REQ-09'], values)
    pairs = []
    for pair in values['allowed_input_pairs']:
        cases = ('token_id', 'length') if pair.endswith('|token_ids') else ('length',)
        labels = ['before', *[label for case in cases for label in (case, 'after_' + case)]]
        refs = {case: {**{key: site['cases'][case][key] for key in ('source_module', 'point', 'source_sha256', 'body_code_sha256')},
                       'exception_site': {'source_line': site['cases'][case]['source_line'],
                                          'code_offset': site['cases'][case]['code_offset'], 'direct_raise': True}}
                for case in cases}
        pairs.append({'pair': pair, 'child_draft': _draft(), 'target_facts': _admitted(),
                      'fixture_sha256': {label: _hash(pair + label) for label in labels},
                      'capture_cases': [{'case': label, 'request_fixture_sha256': _hash(pair + label), 'dispatched': True,
                                         'outcome': 400 if label in cases else 200} for label in labels],
                      'source_facts': {'projection': {'cases': {case: {'original_rejection_observed': True,
                                                                       'normal_returns_observed': True,
                                                                       'source_refs': [refs[case]]} for case in cases}},
                                       'current_fixture_links_verified': True, 'diagnostic_codes': []}})
    run = {'schema': tool.PROJECTION_RUN_SCHEMA, 'kind': 'native_input_rejection', 'check': 'REQ-09', 'values': values,
           'policy_source_sha256': source, 'error': None, 'draft': _draft(),
           # The projection boot window (2026-12-08 decision (A)): policy input limit + 1 output token.
           'engine_window': window_facts(tool.projection_window(values)),
           'tap': {'calls': len(pairs), 'expected': len(pairs), 'complete': True},
           'observations': {'input_matrix_planned': expected,
                            'input_matrix_cases': [{'case_id': case_id, 'outcome': '400', 'normal_controls_pass': True}
                                                   for case_id in expected]},
           'pairs': pairs}
    controls = {
        'tampered_projection_source_refused': {
            'cases': [{'case_id': case_id, 'intact_observed': True, 'record_source_flip_observed': False,
                       'record_body_flip_observed': False, 'spec_flip_observed': False} for case_id in expected],
            'producer': {'mirror_equals_current': True, 'flips': {'EXAMPLE-a': True, 'EXAMPLE-b': True},
                         'stale_row_registered': False, 'stale_row_error': None, 'intact_row_registered': False,
                         'intact_row_error': 'NATIVE_REJECTION_QUALIFICATION_INVALID'}},
        'missing_or_other_site_refused': {
            'cases': [{'case_id': case_id, 'intact_verified': True,
                       'damages': dict.fromkeys(tool.REJECTION_DAMAGES, False)} for case_id in expected],
            'files': [{'case_id': case_id, 'dropped': 'pid-1-1-2.json', 'added_gaps': ['EXAMPLE_GAP'],
                       'projection_codes': ['NATIVE_REJECTION_CAPTURE_INCOMPLETE'], 'intact_links': True,
                       'damaged_links': False} for case_id in expected]}}
    return run, controls


def reused_run(values, source):
    fields = values['reused_token_fields']

    def field_row(field):
        records = [{'label': label, 'request_hmac_sha256': _hash(field + label), 'request_fixture_sha256': _hash('fx' + label),
                    'response_tokens_hmac_sha256': _hash('normal') if label != 'challenge-0' else _hash('challenge'),
                    'fixture_tokens_hmac_sha256': _hash('fixture'), 'generation_shape_valid': True, 'status': 200,
                    'metadata_verified': True} for label in LABELS]
        source_cases = {label: {'current_root_verified': True, **dict.fromkeys(tool.REUSED_SOURCE_FACTS, True),
                                'source_refs': [{'request_hmac_sha256': _hash(field + label)}]} for label in LABELS}
        return {'field': field, 'endpoint': values['reused_field_endpoints'][field], 'child_draft': _draft(),
                'target_facts': _admitted(),
                'capture_cases': [{'case': label, 'request_fixture_sha256': _hash('fx' + label), 'dispatched': True,
                                   'outcome': 200} for label in LABELS],
                'facts': {'response_identity': records, 'source': {'complete': True, 'cases': source_cases},
                          'current_links_verified': True, 'control_fixture_distinct': True, 'diagnostic_codes': [],
                          'state': 'ignored'}}
    run = {'schema': tool.PROJECTION_RUN_SCHEMA, 'kind': 'reused_input', 'check': 'REQ-08', 'values': values,
           'policy_source_sha256': source, 'error': None, 'draft': _draft(),
           'tap': {'calls': len(fields), 'expected': len(fields), 'complete': True},
           'observations': {'reused_fields_tested': list(fields)}, 'fields': [field_row(field) for field in fields]}
    controls = {
        'same_fixture_ambiguity_refused': {'fields': [
            {'field': field, 'intact_distinct': True, 'modified_distinct': False,
             'modified_codes': ['REUSED_FIXTURE_EQUALS_OR_LACKS_NORMAL_IDENTITY'], 'modified_state': 'accepted_unverified'}
            for field in fields]},
        'missing_or_tampered_source_refused': {
            'fields': [{'field': field, 'intact_complete': True, 'rows_removed': dict.fromkeys(tool.REUSED_REMOVED_FACTS, False),
                        'file_drop': {'dropped': 'pid-1-1-3.json', 'added_gaps': ['EXAMPLE_GAP'], 'complete': False},
                        'source_flip': dict.fromkeys(tool.REUSED_SOURCE_FACTS, False)} for field in fields],
            'producer': {'mirror_equals_current': True, 'flips': {'EXAMPLE-a': True}, 'stale_row_registered': False,
                         'stale_row_error': None, 'intact_row_registered': False,
                         'intact_row_error': 'REUSED_INPUT_QUALIFICATION_INVALID'}}}
    return run, controls


def write_bundle(root, kind, run, controls, **changes):
    spec = tool.PROJECTIONS[kind]
    module = rejection if kind == 'native_input_rejection' else reused
    root.mkdir(parents=True)
    files = {}

    def put(name, value):
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(value))
        files[name] = hashlib.sha256(path.read_bytes()).hexdigest()

    for name in spec['cases']:
        put('cases/' + name + '.json', {'case': name, 'passed': True})
    for name in spec['controls']:
        put('controls/' + name + '.json', {'case': name, 'passed': True, 'facts': controls[name]})
    put(tool.PROJECTION_RUN_FILE, run)
    put(tool.PROJECTION_IDENTITIES_FILE, {'kind': kind})
    put(tool.PROJECTION_ARTIFACTS_FILE, {})
    document = {'schema': tool.PROJECTION_BUNDLE_SCHEMA, 'mode': 'qualification', 'measurement': False, 'kind': kind,
                'check': spec['check'], 'engine': 'vllm', 'version': '0.30.0', 'image': EXAMPLE_IMAGE,
                'producer': module.producer(), 'native_capture_dependency': native_input.producer(),
                'scope': module.SCOPE, 'host_runtime': RUNTIME, 'policy_source_sha256': run['policy_source_sha256'],
                'positive_cases': {name: {'passed': True, 'evidence': 'cases/' + name + '.json'} for name in spec['cases']},
                'negative_controls': {name: {'passed': True, 'evidence': 'controls/' + name + '.json'}
                                      for name in spec['controls']},
                'files': files}
    document.update(changes)
    (root / tool.BUNDLE_FILE).write_text(json.dumps(document))
    return root


def _bundle(tmp_path, kind, example_image, change=None, **document):
    check = tool.PROJECTIONS[kind]['check']
    values, source = tool.projection_policy(check)
    if kind == 'native_input_rejection':
        run, controls = rejection_run(values, source, example_image)
    else:
        run, controls = reused_run(values, source)
    if change is not None:
        change(run, controls)
    return write_bundle(tmp_path / kind, kind, run, controls, **document)


def test_tool_tables_keep_the_lookup_flags_and_the_projection_kinds():
    assert tool.PROJECTION_KINDS == ('native_input_rejection', 'reused_input')
    rejection_flags = ('actual_gpu_source_qualified', 'source_and_raise_instructions_matched',
                       'current_request_fixture_links_verified', 'normal_and_two_original_rejections_verified',
                       'all_explicit_pairs_verified', 'tampered_source_rejected', 'missing_or_other_site_rejected')
    spec = tool.PROJECTIONS['native_input_rejection']
    assert set(spec['cases'].values()) | set(spec['controls'].values()) == set(rejection_flags)
    spec = tool.PROJECTIONS['reused_input']
    assert set(spec['cases'].values()) | set(spec['controls'].values()) == {
        'actual_gpu_source_qualified', 'both_field_endpoint_cases_verified', 'normal_control_fixture_distinct_verified',
        'current_original_source_and_response_hmac_verified', 'original_chat_renderer_reuse_and_processing_returns_verified',
        'same_fixture_ambiguity_refused', 'missing_or_tampered_source_refused'}
    assert tool.current_projection_producers() == {'native_input_rejection': rejection.producer(),
                                                   'reused_input': reused.producer()}


@pytest.mark.parametrize('kind', ['native_input_rejection', 'reused_input'])
def test_a_fully_backed_example_bundle_yields_a_candidate_the_lookup_admits_on_a_scratch_copy(tmp_path, example_image, kind):
    live = {path: path.read_bytes() for path in (rejection.REGISTRY, reused.REGISTRY)}
    bundle = _bundle(tmp_path, kind, example_image)
    document, summary = tool.review_projection(bundle)
    assert document['kind'] == kind and summary['measurement'] is False
    candidate, raw = tool._projection_candidate(kind, bundle, summary)
    evidence = json.loads(raw)
    assert evidence['data_origin'] == 'DECLARED' and evidence['producer_authenticated'] is False
    assert all(evidence[flag] is False for flag in tool.PROJECTIONS[kind]['false_flags'])
    assert candidate['verified_export_sha256'] == summary['bundle_sha256'] and len(candidate) == 10
    validate = (tool.validate_native_input_rejection_candidate if kind == 'native_input_rejection'
                else tool.validate_reused_input_candidate)
    assert validate(candidate, raw, tmp_path / 'scratch')['registered'] is True
    # The candidate never reached the live registries.
    assert {path: path.read_bytes() for path in live} == live
    module = rejection if kind == 'native_input_rejection' else reused
    assert module.status('vllm', '0.30.0', EXAMPLE_IMAGE)['registered'] is False
    # Changed evidence bytes are refused by the lookup itself.
    changed = json.loads(raw)
    changed['image'] = 'EXAMPLE-other'
    with pytest.raises(tool.QualificationRefused):
        validate(candidate, json.dumps(changed).encode(), tmp_path / 'scratch-changed')


def _flag_refused(bundle, flag, kind):
    _, summary = tool.review_projection(bundle)
    with pytest.raises(tool.QualificationRefused) as error:
        tool._projection_candidate(kind, bundle, summary)
    assert 'QUALIFICATION_PROJECTION_FLAG_UNBACKED:' + flag in error.value.codes, error.value.codes
    return error.value.codes


def _case(run, case_id):
    return next(row for row in run['observations']['input_matrix_cases'] if row['case_id'] == case_id)


REJECTION_DAMAGES = {
    # The real policy limit is below the engine window: the length challenge is served, not rejected.
    'length_served': (lambda run, controls: _case(run, 'POST /v1/completions|token_ids|length').update(outcome='200'),
                      ('normal_and_two_original_rejections_verified', 'all_explicit_pairs_verified')),
    'normal_failed': (lambda run, controls: _case(run, 'POST /v1/completions|text|length').update(normal_controls_pass=False),
                      ('all_explicit_pairs_verified',)),
    'links_false': (lambda run, controls: run['pairs'][0]['source_facts'].update(current_fixture_links_verified=False),
                    ('current_request_fixture_links_verified',)),
    'pair_missing': (lambda run, controls: run['pairs'].pop(), ('actual_gpu_source_qualified',)),
    'example_origin': (lambda run, controls: run['pairs'][0]['child_draft'].update(data_origin='EXAMPLE'),
                       ('actual_gpu_source_qualified',)),
    'other_site': (lambda run, controls: run['pairs'][0]['source_facts']['projection']['cases']['token_id']['source_refs'][0]
                   .update(point='EXAMPLE-other-point'), ('source_and_raise_instructions_matched',)),
    'tampered_intact_failed': (lambda run, controls: controls['tampered_projection_source_refused']['cases'][0]
                               .update(intact_observed=False), ('tampered_source_rejected',)),
    'stale_row_admitted': (lambda run, controls: controls['tampered_projection_source_refused']['producer']
                           .update(stale_row_registered=True), ('tampered_source_rejected',)),
    # The current-producer row was not refused at the evidence check: the control did not discriminate.
    'intact_row_not_reached': (lambda run, controls: controls['tampered_projection_source_refused']['producer']
                               .update(intact_row_error=None), ('tampered_source_rejected',)),
    'stale_row_errored': (lambda run, controls: controls['tampered_projection_source_refused']['producer']
                          .update(stale_row_error='NATIVE_REJECTION_QUALIFICATION_INVALID'), ('tampered_source_rejected',)),
    'missing_intact_failed': (lambda run, controls: controls['missing_or_other_site_refused']['cases'][0]
                              .update(intact_verified=False), ('missing_or_other_site_rejected',)),
    'damage_unapplied': (lambda run, controls: controls['missing_or_other_site_refused']['cases'][0]['damages']
                         .update(raise_removed=None), ('missing_or_other_site_rejected',)),
    'damage_kind_missing': (lambda run, controls: controls['missing_or_other_site_refused']['cases'][0]['damages']
                            .pop('capture_gap'), ('missing_or_other_site_rejected',)),
    'file_without_gap': (lambda run, controls: controls['missing_or_other_site_refused']['files'][0]
                         .update(added_gaps=[]), ('missing_or_other_site_rejected',)),
}


@pytest.mark.parametrize('damage', sorted(REJECTION_DAMAGES))
def test_each_rejection_flag_is_recomputed_and_refused_without_its_fact(tmp_path, example_image, damage):
    change, flags = REJECTION_DAMAGES[damage]
    bundle = _bundle(tmp_path, 'native_input_rejection', example_image, change)
    for flag in flags:
        _flag_refused(bundle, flag, 'native_input_rejection')


def _record(run, label):
    return next(row for row in run['fields'][0]['facts']['response_identity'] if row['label'] == label)


REUSED_DAMAGES = {
    'field_missing': (lambda run, controls: run['fields'].pop(), ('actual_gpu_source_qualified',)),
    'source_incomplete': (lambda run, controls: run['fields'][0]['facts']['source'].update(complete=False),
                          ('both_field_endpoint_cases_verified',)),
    'endpoint_changed': (lambda run, controls: run['fields'][0].update(endpoint='POST /v1/completions'),
                         ('both_field_endpoint_cases_verified',)),
    'normal_identity_changed': (lambda run, controls: _record(run, 'after-0').update(response_tokens_hmac_sha256='0' * 64),
                                ('normal_control_fixture_distinct_verified',)),
    'other_request_ref': (lambda run, controls: run['fields'][0]['facts']['source']['cases']['before']['source_refs'][0]
                          .update(request_hmac_sha256='0' * 64), ('current_original_source_and_response_hmac_verified',)),
    'identity_unverified': (lambda run, controls: run['fields'][0]['facts']['diagnostic_codes']
                            .append('REUSED_CURRENT_SOURCE_OR_IDENTITY_UNVERIFIED'),
                            ('current_original_source_and_response_hmac_verified',)),
    'renderer_return_missing': (lambda run, controls: run['fields'][0]['facts']['source']['cases']['after-0']
                                .update(chat_renderer_return_observed=False),
                                ('original_chat_renderer_reuse_and_processing_returns_verified',)),
    'ambiguity_intact_failed': (lambda run, controls: controls['same_fixture_ambiguity_refused']['fields'][0]
                                .update(intact_distinct=False), ('same_fixture_ambiguity_refused',)),
    'ambiguity_consumed': (lambda run, controls: controls['same_fixture_ambiguity_refused']['fields'][0]
                           .update(modified_state='consumed'), ('same_fixture_ambiguity_refused',)),
    'removal_still_complete': (lambda run, controls: controls['missing_or_tampered_source_refused']['fields'][0]
                               ['rows_removed'].update(renderer_reuse_return_observed=True),
                               ('missing_or_tampered_source_refused',)),
    'flip_unapplied': (lambda run, controls: controls['missing_or_tampered_source_refused']['fields'][0]['source_flip']
                       .update(frontend_validation_return_observed=None), ('missing_or_tampered_source_refused',)),
    'producer_unchanged': (lambda run, controls: controls['missing_or_tampered_source_refused']['producer']
                           .update(flips={'EXAMPLE-a': False}), ('missing_or_tampered_source_refused',)),
    'intact_row_not_reached': (lambda run, controls: controls['missing_or_tampered_source_refused']['producer']
                               .update(intact_row_error=None), ('missing_or_tampered_source_refused',)),
}


@pytest.mark.parametrize('damage', sorted(REUSED_DAMAGES))
def test_each_reused_flag_is_recomputed_and_refused_without_its_fact(tmp_path, example_image, damage):
    change, flags = REUSED_DAMAGES[damage]
    bundle = _bundle(tmp_path, 'reused_input', example_image, change)
    for flag in flags:
        _flag_refused(bundle, flag, 'reused_input')


@pytest.mark.parametrize('kind', ['native_input_rejection', 'reused_input'])
def test_review_refuses_other_policy_producer_dependency_runtime_or_a_failed_case(tmp_path, example_image, kind):
    bundle = _bundle(tmp_path / 'policy', kind, example_image, policy_source_sha256='0' * 64)
    with pytest.raises(tool.QualificationRefused) as error:
        tool.review_projection(bundle)
    assert 'QUALIFICATION_PROJECTION_POLICY_CHANGED' in error.value.codes

    def other_values(run, controls):
        run['values'] = {**run['values'], 'rejection_codes': ['413']}
    with pytest.raises(tool.QualificationRefused) as error:
        tool.review_projection(_bundle(tmp_path / 'values', kind, example_image, other_values))
    assert 'QUALIFICATION_PROJECTION_POLICY_CHANGED' in error.value.codes
    bundle = _bundle(tmp_path / 'identity', kind, example_image)
    other = {**tool.current_projection_producers()[kind], 'source_sha256': '0' * 64}
    with pytest.raises(tool.QualificationRefused) as error:
        tool.review_projection(bundle, producers={kind: other})
    assert 'QUALIFICATION_PRODUCER_NOT_CURRENT' in error.value.codes
    with pytest.raises(tool.QualificationRefused) as error:
        tool.review_projection(bundle, native_capture={**native_input.producer(), 'source_sha256': '0' * 64})
    assert 'QUALIFICATION_PROJECTION_DEPENDENCY_NOT_CURRENT' in error.value.codes
    with pytest.raises(tool.QualificationRefused) as error:
        tool.review_projection(_bundle(tmp_path / 'runtime', kind, example_image, host_runtime='cpython-3.12.99'))
    assert 'QUALIFICATION_PROJECTION_HOST_RUNTIME_MISMATCH' in error.value.codes
    name = next(iter(tool.PROJECTIONS[kind]['cases']))
    failed = _bundle(tmp_path / 'failed', kind, example_image)
    document = json.loads((failed / tool.BUNDLE_FILE).read_bytes())
    document['positive_cases'][name]['passed'] = False
    (failed / tool.BUNDLE_FILE).write_text(json.dumps(document))
    with pytest.raises(tool.QualificationRefused) as error:
        tool.review_projection(failed)
    assert 'QUALIFICATION_CASE_NOT_PASSED:' + name in error.value.codes


def test_a_stored_passed_boolean_never_backs_a_flag(tmp_path, example_image):
    # Every case says passed, but the product run carries no facts: every flag is refused.
    def empty(run, controls):
        run.update(pairs=[], observations={})
        controls.update({name: {} for name in list(controls)})
    bundle = _bundle(tmp_path, 'native_input_rejection', example_image, empty)
    codes = _flag_refused(bundle, 'actual_gpu_source_qualified', 'native_input_rejection')
    assert {code.rpartition(':')[2] for code in codes if code.startswith('QUALIFICATION_PROJECTION_FLAG_UNBACKED:')} == set(
        tool.PROJECTIONS['native_input_rejection']['cases'].values()) | set(
        tool.PROJECTIONS['native_input_rejection']['controls'].values())


def test_cli_writes_a_candidate_only_when_every_flag_is_backed(tmp_path, example_image, capsys):
    served = _bundle(tmp_path / 'served', 'native_input_rejection', example_image,
                     REJECTION_DAMAGES['length_served'][0])
    output = tmp_path / 'review.json'
    assert tool.main(['review', '--projection-bundle', str(served), '--output', str(output)]) == 1
    assert 'QUALIFICATION_PROJECTION_FLAG_UNBACKED:normal_and_two_original_rejections_verified' in capsys.readouterr().err
    assert not output.exists()
    backed = _bundle(tmp_path / 'backed', 'reused_input', example_image)
    assert tool.main(['review', '--projection-bundle', str(backed), '--output', str(output)]) == 0
    document = json.loads(output.read_bytes())
    assert document['reviewed'] is False and document['rows'] == []
    entry, = document['reused_input_qualifications']
    assert entry['row']['image'] == EXAMPLE_IMAGE and entry['evidence_file'] == entry['row']['evidence_file']
    assert 'native_input_rejection_qualifications' not in document
    with pytest.raises(tool.QualificationRefused):
        tool.write_candidates([], tmp_path / 'other.json', projections={'EXAMPLE_section': [entry]})


# ---------------------------------------------------------------- the projection boot window (2026-12-08 decision (A))


def test_the_projection_window_is_derived_from_the_policy_values_never_a_literal():
    values, _ = tool.projection_policy('REQ-09')
    assert tool.projection_window(values) == values['max_input_tokens'] + tool.PROJECTION_OUTPUT_TOKENS
    for bad in ({}, {'max_input_tokens': 0}, {'max_input_tokens': '127'}, {'max_input_tokens': True}, None):
        assert tool.projection_window(bad) is None
    assert tool.PROJECTION_WINDOW_KEYS == ('engine_max_model_len', 'launch_max_model_len', 'launch_argv_max_model_len')


WINDOW_DAMAGES = {
    # The approved campaign window on every fact: the boot the length case is served on.
    'approved_window': lambda window: window_facts(4096),
    'engine_log_missing': lambda window: window_facts(window, engine_max_model_len=None),
    'engine_log_other': lambda window: window_facts(window, engine_max_model_len=4096),
    'launch_other': lambda window: window_facts(window, launch_max_model_len=4096),
    'argv_other': lambda window: window_facts(window, launch_argv_max_model_len=window - 1),
    'boolean': lambda window: dict.fromkeys(tool.PROJECTION_WINDOW_KEYS, True),
    'absent': lambda window: None,
    # Review finding (2026-12-08): three equal ints without the engine's own startup line back nothing.
    'ints_only': lambda window: dict.fromkeys(tool.PROJECTION_WINDOW_KEYS, window),
    'lines_missing': lambda window: window_facts(window, engine_log_window_lines=[], engine_log_window_lines_sha256=[]),
    'line_digest_wrong': lambda window: window_facts(window, engine_log_window_lines_sha256=['0' * 64]),
    'line_other_window': lambda window: window_facts(
        window, engine_log_window_lines=['INFO EXAMPLE config: max_seq_len=4096'],
        engine_log_window_lines_sha256=[_hash('INFO EXAMPLE config: max_seq_len=4096')]),
    'line_without_window': lambda window: window_facts(
        window, engine_log_window_lines=['INFO EXAMPLE config: model=/models'],
        engine_log_window_lines_sha256=[_hash('INFO EXAMPLE config: model=/models')]),
    'line_two_windows': lambda window: window_facts(
        window, engine_log_window_lines=[f'INFO max_seq_len={window}', 'INFO max_seq_len=4096'],
        engine_log_window_lines_sha256=[_hash(f'INFO max_seq_len={window}'), _hash('INFO max_seq_len=4096')]),
    'logged_values_other': lambda window: window_facts(window, engine_log_values=[window, 4096]),
    'log_digest_missing': lambda window: window_facts(window, engine_log_sha256=None),
    'log_digest_malformed': lambda window: window_facts(window, engine_log_sha256='EXAMPLE'),
    'run_missing': lambda window: window_facts(window, projection_run=None),
    'run_main_boot': lambda window: window_facts(window, projection_run='EXAMPLE-root-baseline'),
}


@pytest.mark.parametrize('damage', sorted(WINDOW_DAMAGES))
def test_a_rejection_bundle_from_another_window_is_refused_and_backs_no_length_flag(tmp_path, example_image, damage):
    def change(run, controls):
        value = WINDOW_DAMAGES[damage](tool.projection_window(run['values']))
        if value is None:
            run.pop('engine_window')
        else:
            run['engine_window'] = value
    bundle = _bundle(tmp_path, 'native_input_rejection', example_image, change)
    with pytest.raises(tool.QualificationRefused) as error:
        tool.review_projection(bundle)
    assert 'QUALIFICATION_PROJECTION_ENGINE_WINDOW_UNBOUND' in error.value.codes
    # The flag recomputation itself: the two length flags are unbacked, every other flag is unchanged.
    values, source = tool.projection_policy('REQ-09')
    run, controls = rejection_run(values, source, example_image)
    intact = tool.projection_flags('native_input_rejection', run, controls, values, spec=example_image)
    assert all(intact.values())
    change(run, controls)
    flags = tool.projection_flags('native_input_rejection', run, controls, values, spec=example_image)
    assert flags['normal_and_two_original_rejections_verified'] is False and flags['all_explicit_pairs_verified'] is False
    assert {flag: value for flag, value in flags.items() if flag not in (
        'normal_and_two_original_rejections_verified', 'all_explicit_pairs_verified')} == {
        flag: value for flag, value in intact.items() if flag not in (
            'normal_and_two_original_rejections_verified', 'all_explicit_pairs_verified')}


def test_the_reused_field_bundle_does_not_depend_on_the_length_window(tmp_path, example_image):
    # REQ-08 has no length case: its bundle needs no window facts (the boot still records them).
    bundle = _bundle(tmp_path, 'reused_input', example_image)
    run = json.loads((bundle / tool.PROJECTION_RUN_FILE).read_bytes())
    assert 'engine_window' not in run
    document, summary = tool.review_projection(bundle)
    assert document['kind'] == 'reused_input'
    tool._projection_candidate('reused_input', bundle, summary)
