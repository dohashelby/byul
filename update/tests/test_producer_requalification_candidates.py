"""Candidate kinds of the producer re-qualification review (2026-12-04 user decision).

Besides the stock producer registration rows, a reviewed bundle yields candidates for the
native_input qualification file and the two SUP-03 consumer tables. Every candidate goes to a
review file only and is checked with the consumer's own lookup through a one-call override;
the live registries and tables stay as they are.
"""
from __future__ import annotations

import hashlib
import json

import pytest

from guard.collectors import native_input_qualification as qualification
from guard.executors import stock_producer_registration as registry
from guard.executors import supply_scope_rules as rules
from tools import producer_requalification as tool

IMAGE_031 = 'docker.io/vllm/vllm-openai@sha256:a4a4c0437bf7240089da5f08aa370c4aee17ae5290f7a3b468825ee26c4c3a6b'


def _files(root, names):
    files = {}
    for name in names:
        path = root / (name + '.json')
        path.write_text(json.dumps({'case': name}))
        files[path.name] = hashlib.sha256(path.read_bytes()).hexdigest()
    return files


def _native_bundle(tmp_path, **changes):
    root = tmp_path / 'native'
    root.mkdir(parents=True)
    required = registry.REQUIRED_EVIDENCE['native_input']
    files = _files(root, (*required['positive'], *registry.NEGATIVE_CONTROLS))
    prepared = root / tool.NATIVE_PREPARED_FILE
    prepared.write_text(json.dumps({'image': changes.pop('prepared_image', IMAGE_031), 'source_manifest_sha256': 'e' * 64}))
    files[prepared.name] = hashlib.sha256(prepared.read_bytes()).hexdigest()
    document = {'schema': tool.BUNDLE_SCHEMA, 'mode': 'qualification', 'measurement': False, 'engine': 'vllm',
                'version': '0.31.0', 'image': IMAGE_031, 'producer_key': 'native_input',
                'producer': registry.current_producers(('native_input',))['native_input'],
                'scope': registry.SCOPES['native_input'],
                'positive_cases': {n: {'passed': True, 'evidence': n + '.json'} for n in required['positive']},
                'negative_controls': {n: {'passed': True, 'evidence': n + '.json'} for n in registry.NEGATIVE_CONTROLS},
                'independent_basis': sorted(required['independent_basis']), 'files': files}
    document.update(changes)
    (root / tool.BUNDLE_FILE).write_text(json.dumps(document))
    return root


def test_native_input_bundle_yields_a_qualification_candidate_the_unchanged_lookup_admits(tmp_path):
    bundle = _native_bundle(tmp_path)
    row, _ = tool.review(bundle)
    candidate, raw = tool.native_input_candidate(bundle, row)
    assert set(candidate) == qualification.FIELDS and candidate['verified_export_sha256'] == row['qualification_export_sha256']
    evidence = json.loads(raw)
    assert all(evidence[flag] is True for flag in qualification.REQUIRED)
    assert evidence['whole69_complete'] is False and evidence['full_req08_or_req09_scope_complete'] is False
    assert evidence['producer_authenticated'] is False and evidence['data_origin'] == 'DECLARED'
    result = tool.validate_native_input_candidate(candidate, raw, tmp_path / 'check')
    assert result['registered'] is True and result['qualified_scope'] == registry.SCOPES['native_input']
    assert result['full_check_scope_qualified'] is False and result['whole69_complete'] is False
    # The live file is untouched: the current producer is still not qualified there.
    live = qualification.status('vllm', '0.31.0', IMAGE_031)
    assert live['registered'] is False and live['reason'] == 'EXACT_SOURCE_QUALIFICATION_UNAVAILABLE'


def test_native_input_candidate_refuses_a_changed_evidence_or_prepared_manifest(tmp_path):
    bundle = _native_bundle(tmp_path / 'a')
    row, _ = tool.review(bundle)
    candidate, raw = tool.native_input_candidate(bundle, row)
    changed = raw.replace(b'"whole69_complete":false', b'"whole69_complete":true')
    assert changed != raw
    with pytest.raises(tool.QualificationRefused, match='NATIVE_INPUT_CANDIDATE'):
        tool.validate_native_input_candidate(candidate, changed, tmp_path / 'changed')
    other = {**candidate, 'image': IMAGE_031.replace('a4a4', 'b4b4')}
    with pytest.raises(tool.QualificationRefused, match='NATIVE_INPUT_CANDIDATE'):
        tool.validate_native_input_candidate(other, raw, tmp_path / 'other')
    bundle = _native_bundle(tmp_path / 'b', prepared_image=IMAGE_031.replace('a4a4', 'c4c4'))
    row, _ = tool.review(bundle)
    with pytest.raises(tool.QualificationRefused, match='PREPARED_INVALID'):
        tool.native_input_candidate(bundle, row)


def _supply_bundle(tmp_path, kind, producers, **changes):
    root = tmp_path / kind
    root.mkdir(parents=True)
    required = tool.SUPPLY_EVIDENCE[kind]
    files = _files(root, (*required['positive'], *registry.NEGATIVE_CONTROLS))
    document = {'schema': tool.SUPPLY_BUNDLE_SCHEMA, 'mode': 'qualification', 'measurement': False, 'kind': kind,
                'engine': 'vllm', 'version': '0.31.0', 'image': IMAGE_031, 'producer': producers[kind],
                'positive_cases': {n: {'passed': True, 'evidence': n + '.json'} for n in required['positive']},
                'negative_controls': {n: {'passed': True, 'evidence': n + '.json'} for n in registry.NEGATIVE_CONTROLS},
                'independent_basis': sorted(required['independent_basis']), 'files': files}
    document.update(changes)
    (root / tool.BUNDLE_FILE).write_text(json.dumps(document))
    return root


@pytest.mark.parametrize('kind', sorted(tool.SUPPLY_EVIDENCE))
def test_supply_bundles_yield_table_candidates_and_never_touch_the_tables(tmp_path, kind):
    producers = tool.current_supply_producers()
    assert producers['role']['source_sha256'] == hashlib.sha256(tool.ROLE_PRODUCER_SOURCE.read_bytes()).hexdigest()
    candidate = tool.review_supply(_supply_bundle(tmp_path / 'ok', kind, producers))
    assert candidate['producer'] == producers[kind] and candidate['table'] == tool.SUPPLY_EVIDENCE[kind]['table']
    assert candidate['data_origin'] == 'DECLARED' and candidate['producer_authenticated'] is False
    assert rules.REQUALIFIED_SUPPLY_READ_PRODUCERS == {} and rules.REGISTERED_ROLE_PRODUCERS == frozenset()
    stale = {**producers, kind: {**producers[kind], 'source_sha256': '9' * 64}}
    with pytest.raises(tool.QualificationRefused, match='PRODUCER_NOT_CURRENT'):
        tool.review_supply(_supply_bundle(tmp_path / 'stale', kind, stale))
    failed = _supply_bundle(tmp_path / 'failed', kind, producers, negative_controls={
        'tampered_observer_source_refused': {'passed': False, 'evidence': 'tampered_observer_source_refused.json'},
        'missing_record_incomplete': {'passed': True, 'evidence': 'missing_record_incomplete.json'}})
    with pytest.raises(tool.QualificationRefused, match='NEGATIVE_CONTROL'):
        tool.review_supply(failed)
    leaked = _supply_bundle(tmp_path / 'leaked', kind, producers)
    (leaked / 'EVD-0001.json').write_text('{}')
    with pytest.raises(tool.QualificationRefused, match='RESULT_OBJECTS_PRESENT'):
        tool.review_supply(leaked)
    measured = _supply_bundle(tmp_path / 'measured', kind, producers, measurement=True)
    with pytest.raises(tool.QualificationRefused, match='MODE_REQUIRED'):
        tool.review_supply(measured)


def test_consumer_overrides_apply_to_one_call_only():
    producer = tool.current_supply_producers()['supply_read']
    table = {(producer['name'], producer['version']): producer['source_sha256']}
    args = ([], {'supported': True, 'gaps': []}, [], {}, {'chat_template': '0' * 64})
    kwargs = {'template_sha256': None, 'readonly': {}, 'secondary': [], 'secondary_gaps': [], 'producer': producer}
    live = rules.evaluate(*args, **kwargs)
    assert live['requalified_producer'] is False and 'SUP03_SUPPLY_READ_PRODUCER_NOT_REQUALIFIED' in live['gaps']
    candidate = rules.evaluate(*args, **kwargs, requalified=table)
    assert candidate['requalified_producer'] is True
    assert 'SUP03_SUPPLY_READ_PRODUCER_NOT_REQUALIFIED' not in candidate['gaps']
    assert rules.REQUALIFIED_SUPPLY_READ_PRODUCERS == {}
    record = {'probe_source_sha256': 'a' * 64}
    assert rules.role_producer_registered(record) is False
    assert rules.role_producer_registered(record, registered=frozenset({'a' * 64})) is True
    assert rules.role_producer_registered(record, None, registered=frozenset({'a' * 64})) is False


def test_review_file_keeps_candidates_out_of_every_product_path(tmp_path):
    bundle = _native_bundle(tmp_path / 'n')
    row, _ = tool.review(bundle)
    candidate, raw = tool.native_input_candidate(bundle, row)
    supply = tool.review_supply(_supply_bundle(tmp_path / 's', 'role', tool.current_supply_producers()))
    native = [{'row': candidate, 'evidence_file': candidate['evidence_file'], 'evidence': raw.decode()}]
    output = tool.write_candidates([row], tmp_path / 'review.json', native_input=native, supply=[supply])
    document = json.loads(output.read_bytes())
    assert document['reviewed'] is False and document['rows'] == [row]
    assert document['native_input_qualifications'] == native and document['supply_producers'] == [supply]
    for target in (qualification.QUALIFICATIONS, registry.REGISTRY.parents[2] / 'executors' / 'candidate.json',
                   registry.REGISTRY.parents[2] / 'new-folder' / 'candidate.json'):
        with pytest.raises(tool.QualificationRefused, match='LIVE_REGISTRY'):
            tool.write_candidates([row], target)
    assert registry.load_registry() == []


def test_cli_review_writes_every_candidate_kind(tmp_path):
    bundle = _native_bundle(tmp_path / 'n')
    supply = _supply_bundle(tmp_path / 's', 'supply_read', tool.current_supply_producers())
    output = tmp_path / 'review.json'
    assert tool.main(['review', '--bundle', str(bundle), '--supply-bundle', str(supply), '--output', str(output)]) == 0
    document = json.loads(output.read_bytes())
    assert [row['producer_key'] for row in document['rows']] == ['native_input']
    assert len(document['native_input_qualifications']) == 1 and document['supply_producers'][0]['kind'] == 'supply_read'
    assert tool.main(['review', '--bundle', str(bundle), '--output', str(output)]) == 1  # Never overwrites.
