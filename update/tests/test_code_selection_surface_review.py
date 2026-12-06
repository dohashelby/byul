"""Recompute the SUP-03/SUP-04 review of `adapters/assets/vllm_code_selection_surface.json`.

Every file row, line range, span digest and token of each version's `review` is derived from
the exact installed-image bytes copied into `tests/fixtures/vllm-<version>/<path>.txt`
(PROVENANCE.json names the image each copy came from). A span is the 1-based lines a..b of
the file split on "\\n" and joined with "\\n"; its token must occur in it. An `absent` item
must not occur anywhere in the file. The review statuses must agree with the evidence roles,
and `source_reviewed` may only be true when every name is backed and nothing blocks closure.
"""
import hashlib
import json
from pathlib import Path

import pytest

from guard.adapters import code_selection_surface

FIXTURES = Path(__file__).parent / 'fixtures'
DOCUMENT = json.loads(code_selection_surface.ASSETS['vllm'].read_bytes())
ROWS = {row['version']: row for row in DOCUMENT['rows']}
IMAGES = {'0.30.0': 'docker.io/vllm/vllm-openai@sha256:5f5e535216848d0c52159c8c13a0af04be5f6fe1a84e79914300610796f76d40',
          '0.31.0': 'docker.io/vllm/vllm-openai@sha256:a4a4c0437bf7240089da5f08aa370c4aee17ae5290f7a3b468825ee26c4c3a6b'}
EXPORTS = {'0.30.0': '263e3f69c7d65672ad1d3a81d547d3a8c516264f361af904b9fb78d4622570dc',
           '0.31.0': 'acbe59c228f4fa0c26df5d294edc93a5c59d895fa7d579197995db7b9b77986a'}
REVIEWER = 'Claude / B 검토 면제(사용자 결정 5, 2026-11-12)'
LISTS = ('args', 'env', 'secondary_args', 'secondary_env')
STATUSES = {'backed', 'use_only', 'registration_only', 'not_found_in_capture', 'not_registered_in_version'}


def _evidence(node):
    """Every evidence item (a dict with a `role`) under `node`."""
    if isinstance(node, dict):
        found = [node] if 'role' in node else []
        return found + [item for value in node.values() for item in _evidence(value)]
    if isinstance(node, list):
        return [item for value in node for item in _evidence(value)]
    return []


def _fixture(version, path):
    return (FIXTURES / f'vllm-{version}' / (path + '.txt')).read_bytes()


def test_review_header_names_reviewer_and_both_exports():
    review = DOCUMENT['review']
    assert review['reviewer'] == REVIEWER
    assert set(review['sources']) == set(ROWS) == set(IMAGES)
    for version, source in review['sources'].items():
        assert source['image'] == IMAGES[version]
        assert source['export_sha256'] == EXPORTS[version]
    assert set(review['status_values']) == STATUSES


@pytest.mark.parametrize('version', sorted(IMAGES))
def test_review_files_are_the_fixture_bytes(version):
    provenance = json.loads((FIXTURES / f'vllm-{version}' / 'PROVENANCE.json').read_bytes())['files']
    files = ROWS[version]['review']['files']
    assert len({row['path'] for row in files}) == len(files)
    for row in files:
        raw = _fixture(version, row['path'])
        assert hashlib.sha256(raw).hexdigest() == row['sha256'], row['path']
        assert len(raw) == row['bytes'], row['path']
        entry = provenance[row['path'] + '.txt']
        assert (entry['source'], entry['sha256'], entry['bytes'], entry['image']) \
            == (row['path'], row['sha256'], row['bytes'], IMAGES[version]), row['path']
    # Every listed file is cited and every cited file is listed.
    assert {row['path'] for row in files} == {item['file'] for item in _evidence(ROWS[version]['review'])}


@pytest.mark.parametrize('version', sorted(IMAGES))
def test_every_span_digest_and_token_is_recomputed(version):
    review = ROWS[version]['review']
    texts = {row['path']: _fixture(version, row['path']).decode('utf-8') for row in review['files']}
    items = _evidence(review)
    assert items
    for item in items:
        text = texts[item['file']]
        assert type(item['token']) is str and item['token'], item
        if item['role'] == 'absent':
            assert 'lines' not in item and 'span_sha256' not in item, item
            assert item['token'] not in text, item
            continue
        first, last = item['lines']
        lines = text.split('\n')
        assert 1 <= first <= last <= len(lines), item
        span = '\n'.join(lines[first - 1:last])
        assert hashlib.sha256(span.encode('utf-8')).hexdigest() == item['span_sha256'], item
        assert item['token'] in span, item


@pytest.mark.parametrize('version', sorted(IMAGES))
def test_entries_cover_exactly_the_consumer_lists(version):
    row = ROWS[version]
    entries = row['review']['entries']
    names = [entry['name'] for entry in entries]
    assert len(set(names)) == len(names)
    assert set(names) == {name for key in LISTS for name in row[key]}
    for entry in entries:
        assert entry['lists'] == [key for key in LISTS if entry['name'] in row[key]], entry['name']
    for entry in row['review']['not_listed']:
        assert entry['proposed_list'] in LISTS
        assert all(entry['name'] not in row[key] for key in LISTS), entry['name']


@pytest.mark.parametrize('version', sorted(IMAGES))
def test_statuses_agree_with_evidence_roles(version):
    review = ROWS[version]['review']
    for entry in review['entries'] + review['not_listed']:
        roles = {item['role'] for item in entry['evidence']}
        status = entry['status']
        assert status in STATUSES, entry['name']
        assert entry['reasoning'], entry['name']
        if status == 'backed':
            assert roles == {'parser_form'} or (
                'registration' in roles and roles & {'use', 'config_field'}), entry['name']
            assert not entry.get('missing'), entry['name']
        elif status == 'use_only':
            assert 'use' in roles and 'registration' not in roles and entry['missing'], entry['name']
        elif status == 'registration_only':
            assert 'registration' in roles and entry['missing'], entry['name']
        elif status == 'not_found_in_capture':
            assert not roles & {'registration', 'use', 'config_field'} and entry['missing'], entry['name']
        else:
            assert roles == {'absent'}, entry['name']


def test_source_reviewed_only_when_every_name_is_backed():
    blockers = DOCUMENT['review'].get('closure_blockers') or []
    for version, row in ROWS.items():
        review = row['review']
        statuses = {entry['status'] for entry in review['entries']}
        if row['source_reviewed'] is True:
            assert statuses == {'backed'} and not review['not_listed'] and not blockers, version
    # The two exports cannot close the review (frontend parser, config classes and loader
    # bodies are outside them), so both rows stay candidates and consumers keep SUP-03/04 open.
    assert blockers
    assert all(row['source_reviewed'] is False for row in ROWS.values())
    for version in ROWS:
        assert code_selection_surface.lookup('vllm', version)['source_reviewed'] is False


# --- 2026-12-07: list additions and the parser spellings the consumers fold ---

FORM_FOR_PARSER_FORM = {'underscore_spelling': 'underscore_to_dash', 'dotted_json_keys': 'dotted_keys',
                        'short_alias': 'short_aliases', 'config_file': 'argument_files',
                        'prefix_abbreviation': 'prefix_abbreviation'}


@pytest.mark.parametrize('version', sorted(IMAGES))
def test_former_candidates_are_in_the_consumer_lists(version):
    row = ROWS[version]
    review = row['review']
    assert review['not_listed'] == []
    additions = review['list_additions']
    assert additions['reviewer'] == REVIEWER and additions['names']
    entries = {entry['name']: entry for entry in review['entries']}
    for added in additions['names']:
        assert added['list'] in LISTS and added['name'] in row[added['list']], added
        assert added['list'] in entries[added['name']]['lists'] and entries[added['name']]['status'] == added['status']
    resolved = {item['code'] for item in DOCUMENT['review']['resolved_blockers']}
    assert resolved == {'CANDIDATES_NOT_IN_CONSUMER_LISTS', 'PARSER_FORMS_NOT_MATCHED_BY_CONSUMERS'}
    assert not resolved & {item['code'] for item in DOCUMENT['review']['closure_blockers']}


@pytest.mark.parametrize('version', sorted(IMAGES))
def test_launch_arg_forms_follow_the_reviewed_parser_forms_and_the_registered_aliases(version):
    import re
    from guard.executors import launch_arg_forms
    row = ROWS[version]
    forms = launch_arg_forms.validate(row['launch_arg_forms'])
    assert forms is not None
    # Every reviewed parser form is represented, and only those.
    assert {item['name'] for item in row['review']['parser_forms']} == set(FORM_FOR_PARSER_FORM)
    assert forms['underscore_to_dash'] is forms['dotted_keys'] is forms['prefix_abbreviation'] is True
    # The short aliases are exactly the (long, short) pairs EngineArgs.add_cli_args registers in the bytes.
    text = _fixture(version, 'vllm/engine/arg_utils.py').decode('utf-8')
    registered = dict((short, long) for long, short in
                      re.findall(r'add_argument\(\s*"(--[a-z0-9-]+)",\s*"(-[A-Za-z][A-Za-z0-9]*)"', text))
    assert len(re.findall(r'"-[A-Za-z][A-Za-z0-9]*"', text)) == len(registered)
    assert forms['short_aliases'] == registered
    assert forms['short_aliases']['-sc'] == '--speculative-config'
    # The argument-file option is the one the parser expands before parsing.
    parser = _fixture(version, 'vllm/utils/argparse_utils.py').decode('utf-8')
    assert forms['argument_files'] == ['--config'] and 'if "--config" in args:' in parser
    assert '--config' in row['args']


def test_launch_arg_forms_match_folds_only_the_named_spellings():
    from guard.executors import launch_arg_forms
    forms = ROWS['0.31.0']['launch_arg_forms']
    names = ['--speculative-config', '--worker-cls']
    selections, unresolved = launch_arg_forms.match(
        ['vllm', 'serve', '/m', '--worker_cls', 'a', '-sc', '{}', '--speculative_config.model', 'x', '-tp', '1'],
        names, forms)
    assert selections == [(3, '--worker-cls'), (5, '--speculative-config'), (7, '--speculative-config')]
    assert unresolved == []
    _, unresolved = launch_arg_forms.match(['--config', 'f.yaml', '--worker-c', 'x', '-s', 'y', '--worker-ext', 'z'],
                                           names, forms)
    # `--worker-ext` abbreviates only the unlisted --worker-extension-cls here, so it is not reported.
    assert unresolved == ['argument_file:--config', 'prefix_abbreviation:--worker-c', 'prefix_abbreviation:-s']
    assert launch_arg_forms.validate({**forms, 'short_aliases': {'sc': '--x'}}) is None
    assert launch_arg_forms.validate({**forms, 'extra': True}) is None
