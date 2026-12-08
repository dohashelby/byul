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
import re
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
REQUALIFY_EXPORTS = {'0.30.0': 'f1b75bd303a533cdbc410e210143748833110f6118ebaf044e0ce32050b49ebc',
                     '0.31.0': 'ea4369938eb1cec92977902b1f15dec9df291c6bb861981b67f3607f246b5f87'}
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
    # 2026-12-08: the files the preboot exports lacked come from the requalify-e861976d3e6a
    # capture of the same two images.
    assert set(review['supplementary_sources']) == set(IMAGES)
    for version, source in review['supplementary_sources'].items():
        assert source['image'] == IMAGES[version]
        assert source['export_sha256'] == REQUALIFY_EXPORTS[version]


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
    # The captures cannot close the review (some config classes and loader bodies are still
    # outside them, new candidates await a list decision, env review is not exhaustive), so both
    # rows stay candidates and consumers keep SUP-03/04 open.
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
        # A later review may only have changed the status from the one recorded at addition.
        assert added.get('status_at_addition', '') != added['status'], added
    resolved = {item['code'] for item in DOCUMENT['review']['resolved_blockers']}
    assert resolved == {'CANDIDATES_NOT_IN_CONSUMER_LISTS', 'PARSER_FORMS_NOT_MATCHED_BY_CONSUMERS',
                        'FRONTEND_PARSER_UNCAPTURED'}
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


# --- 2026-12-08: frontend parser, loader bodies and config classes from the requalify capture ---

CLOSURE_CODES = ['CONFIG_CLASSES_UNCAPTURED', 'LOADER_BODIES_UNCAPTURED',
                 'NEW_CANDIDATES_NOT_IN_CONSUMER_LISTS', 'ENV_REVIEW_NOT_EXHAUSTIVE']
# Config classes whose modules were already in the preboot exports (reviewed before 2026-12-08).
PRIOR_CONFIG_CLASSES = {'LoadConfig', 'LoRAConfig', 'ModelConfig', 'ParallelConfig', 'SpeculativeConfig',
                        'StructuredOutputsConfig'}
IMPORT_CALL = re.compile(r'importlib\.import_module|__import__\(|resolve_obj_by_qualname\(|import_from_path\('
                         r'|import_plugin\(|CDLL\(|(?<![_a-z])exec\(|(?<![_a-z.])eval\(|load_plugins_by_group\(')


def test_closure_blockers_after_the_requalify_capture():
    review = DOCUMENT['review']
    assert [item['code'] for item in review['closure_blockers']] == CLOSURE_CODES
    blockers = {item['code']: item for item in review['closure_blockers']}
    captured = {version: {row['path'] for row in ROWS[version]['review']['files']} for version in ROWS}
    # Every loader file still open is outside both reviewed file sets.
    for path in blockers['LOADER_BODIES_UNCAPTURED']['files']:
        assert all(path not in files for files in captured.values()), path
    # Every class still open is recorded as not captured and reviewed in no row.
    for name in blockers['CONFIG_CLASSES_UNCAPTURED']['classes']:
        assert any(name in {item['class'] for item in ROWS[v]['review']['config_classes']['not_captured']}
                   for v in ROWS), name
        assert all(name not in {item['class'] for item in ROWS[v]['review']['config_classes']['classes']}
                   for v in ROWS), name
    for version, row in ROWS.items():
        # The new candidates are really outside the consumer lists.
        for name in blockers['NEW_CANDIDATES_NOT_IN_CONSUMER_LISTS']['names']:
            assert all(name not in row[key] for key in LISTS), (version, name)
        # A file an entry still misses is not one of the reviewed files.
        for entry in row['review']['entries']:
            for path in entry.get('missing') or []:
                assert path not in captured[version], (version, entry['name'], path)


@pytest.mark.parametrize('version', sorted(IMAGES))
def test_frontend_parser_registrations_from_the_bytes(version):
    row = ROWS[version]
    text = _fixture(version, 'vllm/entrypoints/launchers/cli_args.py').decode('utf-8')
    body = text[text.index('def make_arg_parser'):text.index('def validate_parsed_serve_args')]
    assert re.findall(r'parser\.add_argument\(\s*"([^"]+)"', body) == [
        'model_tag', '--headless', '--api-server-count', '--config', '--grpc']
    fields = set(re.findall(r'^    ([a-z_][a-z0-9_]*): ', text, re.M))
    assert {'middleware', 'tool_parser_plugin', 'lora_modules', 'chat_template', 'tool_server'} <= fields
    assert ('log_config_file' in fields) is (version == '0.30.0')
    assert 'prompt_adapter' not in text and 'prompt-adapter' not in text
    # -asc is the only short alias the frontend parser adds, and its target is not a listed name.
    assert re.findall(r'"-[A-Za-z][A-Za-z0-9]*"', text) == ['"-asc"']
    assert '--api-server-count' not in {name for key in LISTS for name in row[key]}
    assert '"flags"' not in _fixture(version, 'vllm/engine/arg_utils.py').decode('utf-8')
    statuses = {entry['name']: entry['status'] for entry in row['review']['entries']}
    assert statuses['--tool-parser-plugin'] == statuses['--lora-modules'] == 'backed'
    assert statuses['--middleware'] == 'registration_only'
    assert statuses['--enable-prompt-adapter'] == 'not_registered_in_version'
    assert statuses['--log-config-file'] == ('registration_only' if version == '0.30.0' else 'backed')


@pytest.mark.parametrize('version', sorted(IMAGES))
def test_loader_bodies_are_the_captured_importers(version):
    row = ROWS[version]
    found = {(item['file'], item['token']) for item in row['review']['loader_bodies']['evidence']}
    assert {('vllm/utils/import_utils.py', 'module = importlib.import_module(module_name)'),
            ('vllm/utils/import_utils.py', 'spec.loader.exec_module(module)'),
            ('vllm/config/scheduler.py', 'return resolve_obj_by_qualname(self.scheduler_cls)'),
            ('vllm/distributed/kv_transfer/kv_connector/factory.py',
             'connector_module = importlib.import_module(connector_module_path)')} <= found
    for entry in row['review']['entries']:
        assert not any(callee.startswith('vllm/utils/import_utils.py')
                       for callee in entry.get('uncaptured_callees', [])), entry['name']
    statuses = {entry['name']: entry['status'] for entry in row['review']['entries']}
    assert statuses['--scheduler-cls'] == statuses['--kv-transfer-config'] == statuses['VLLM_CUDART_SO_PATH'] == 'backed'
    assert statuses['--io-processor-plugin'] == statuses['--ec-transfer-config'] == statuses['VLLM_NCCL_SO_PATH'] \
        == 'registration_only'
    assert statuses['--logging-config'] == ('backed' if version == '0.31.0' else 'not_registered_in_version')


@pytest.mark.parametrize('version', sorted(IMAGES))
def test_config_classes_cover_every_registered_config(version):
    review = ROWS[version]['review']['config_classes']
    reviewed = {item['class'] for item in review['classes']}
    missing = {item['class'] for item in review['not_captured']}
    assert not reviewed & missing
    for item in review['classes']:
        assert item['disposition'], item['class']
        assert [evidence['role'] for evidence in item['evidence']] == ['class_definition']
        assert item['evidence'][0]['token'] == f"class {item['class']}:"
    # Every config class EngineArgs.add_cli_args registers is reviewed, recorded as not captured,
    # or was reviewed before (its module was in the preboot exports).
    args = _fixture(version, 'vllm/engine/arg_utils.py').decode('utf-8')
    vllm_config = _fixture(version, 'vllm/config/vllm.py').decode('utf-8')
    registered = set(re.findall(r'get_kwargs\((\w+)\)', args))
    for field in set(re.findall(r'vllm_kwargs\["(\w+)"\]', args)):
        kind = re.search(rf'^    {field}: (\w+)', vllm_config, re.M).group(1)
        if kind.endswith('Config'):
            registered.add(kind)
    assert registered - PRIOR_CONFIG_CLASSES <= reviewed | missing
    # In the reviewed config modules the only import calls are CompilationConfig's backend and
    # inductor passes and SchedulerConfig.scheduler_cls.
    counts = {}
    for item in review['classes']:
        path = item['evidence'][0]['file']
        counts[path] = len(IMPORT_CALL.findall(_fixture(version, path).decode('utf-8')))
    assert {path: count for path, count in counts.items() if count} == {
        'vllm/config/compilation.py': 2, 'vllm/config/scheduler.py': 1}
    tokens = {item['token'] for item in review['candidates']['evidence']}
    assert {'"--compilation-config", "-cc"', 'return resolve_obj_by_qualname(self.backend)',
            'func = __import__(module).__dict__[func_name]'} <= tokens
    assert all(name != '--compilation-config' for key in LISTS for name in ROWS[version][key])
