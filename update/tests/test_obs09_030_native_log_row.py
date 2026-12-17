"""OBS-09 0.30.0 native INFO log row: recompute the review record from the installed-source fixtures.

`adapters/assets/vllm_obs09_030_native_log_review.json` reviews the 0.30.0 logger, formatter, request
logger and the stdout wrapper that writes the "(APIServer pid=N) " prefix, against the reviewed
0.31.0 sources. Every file digest, definition span, span digest and diff region is derived from the
image bytes copied into `tests/fixtures/vllm-<version>/<path>.txt` (PROVENANCE.json names the image
and the pre-boot export). The row in `adapters/assets/vllm_native_log_contract_rows.json` is served
only through the provider and equals the saved-evidence replay contract of the same image.
"""
import ast
import base64
from collections.abc import Callable
import hashlib
import json
import logging
import os
from pathlib import Path
import re
import textwrap
from types import SimpleNamespace
from typing import Any, TextIO

import pytest

from guard.adapters import engine_provider, vllm_native_log_rows as rows_module
from guard.adapters.vllm import REQUEST_BINDING_GPU_IMAGE, VllmAdapter
from guard.executors import log_integrity
from guard.executors.log_integrity_parser import parse_native_info
from guard.models import canonical_json, sha256_hex
from tools import obs09_release_row as tool

FIXTURES = Path(__file__).parent / 'fixtures'
ASSETS = Path(rows_module.__file__).with_name('assets')
RECORD_NAME = 'vllm_obs09_030_native_log_review.json'
RECORD_RAW = (ASSETS / RECORD_NAME).read_bytes()
RECORD = json.loads(RECORD_RAW)
ROWS = json.loads((ASSETS / 'vllm_native_log_contract_rows.json').read_bytes())
REVIEWER = 'Claude / B 검토 면제(사용자 결정 5, 2026-11-12)'
SIDE_BARE = 'vllm/vllm-openai@sha256:5f5e535216848d0c52159c8c13a0af04be5f6fe1a84e79914300610796f76d40'
REFERENCE_BARE = 'vllm/vllm-openai@sha256:a4a4c0437bf7240089da5f08aa370c4aee17ae5290f7a3b468825ee26c4c3a6b'
EXPORTS = {'0.30.0': '263e3f69c7d65672ad1d3a81d547d3a8c516264f361af904b9fb78d4622570dc',
           '0.31.0': 'acbe59c228f4fa0c26df5d294edc93a5c59d895fa7d579197995db7b9b77986a'}
CONTRACT_PATHS = (tool.LOGGER_PATH, tool.FORMATTER_PATH, tool.REQUEST_LOGGER_PATH)
_LINE = re.compile(r"[^\n]*\n|[^\n]+\Z")  # \n-only numbering, as the tokenizer numbers these files
_SCOPES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)


@pytest.fixture(autouse=True)
def fresh_rows():
    rows_module.rows.cache_clear()
    yield
    rows_module.rows.cache_clear()


def _raw(version, path):
    return (FIXTURES / f'vllm-{version}' / (path + '.txt')).read_bytes()


def _text(version, path):
    return _raw(version, path).decode('utf-8')


def _node(version, path, qualname):
    nodes = tool.index(ast.parse(_text(version, path))).get(qualname, [])
    assert len(nodes) == 1, f'{qualname} in {version}/{path}: {len(nodes)} definitions'
    return nodes[0]


def _docstring_lines(tree):
    found = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, *_SCOPES)) and node.body:
            first = node.body[0]
            if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant) and isinstance(first.value.value, str):
                found.update(range(first.lineno, first.end_lineno + 1))
    return found


def test_header_names_the_reviewer_the_exports_and_the_two_images():
    assert RECORD['schema'] == rows_module.REVIEW_SCHEMA and RECORD['check_id'] == 'OBS-09'
    assert RECORD['contract_profile'] == 'request-info-v1'
    assert RECORD['reviewer'] == REVIEWER and RECORD['reviewed_at'] == '2026-12-06'
    assert {v: s['export_sha256'] for v, s in RECORD['sources'].items()} == EXPORTS
    assert RECORD['sources']['0.30.0']['image'] == 'docker.io/' + SIDE_BARE
    assert RECORD['sources']['0.31.0']['image'] == 'docker.io/' + REFERENCE_BARE
    assert RECORD['side'] == {'version': '0.30.0', 'image': SIDE_BARE}
    assert (RECORD['reference']['version'], RECORD['reference']['image']) == ('0.31.0', REFERENCE_BARE)
    assert RECORD['judgment'] == 'non_affecting' and RECORD['open']


@pytest.mark.parametrize('path', sorted(RECORD['files']))
def test_file_rows_are_the_fixture_bytes(path):
    for version, row in RECORD['files'][path].items():
        raw = _raw(version, path)
        assert row == {'sha256': hashlib.sha256(raw).hexdigest(), 'bytes': len(raw)}
        record = json.loads((FIXTURES / f'vllm-{version}' / 'PROVENANCE.json').read_bytes())['files'][path + '.txt']
        assert record['source'] == path and record['sha256'] == row['sha256'] and record['bytes'] == row['bytes']
        assert record['image'] == RECORD['sources'][version]['image']
        if 'preboot-512ccf67a06e' in record['provenance']:
            assert EXPORTS[version] in record['provenance']
    # Every reviewed point and contract source names a recorded file.
    assert {p['path'] for p in RECORD['points']} | set(CONTRACT_PATHS) <= set(RECORD['files'])


@pytest.mark.parametrize('point', RECORD['points'], ids=[p['id'] for p in RECORD['points']])
def test_point_spans_digests_and_review_regions(point):
    kept = {}
    for version, span in point['span'].items():
        text = _text(version, point['path'])
        if span is None:
            assert point['qualname'] not in tool.index(ast.parse(text)), f"{point['qualname']} exists in {version}"
            assert point['span_sha256'][version] is None
            continue
        node = _node(version, point['path'], point['qualname'])
        start, end = tool._span(node)
        assert span == [start, end]
        lines = _LINE.findall(text)
        assert point['span_sha256'][version] == hashlib.sha256(''.join(lines[start - 1:end]).encode()).hexdigest()
        docstrings = _docstring_lines(ast.parse(text))
        dropped = set()
        for region in point['regions']:
            assert region['judgment'] == 'non_affecting' and region['change'] and region['reasoning']
            assert region['kind'] in ('docstring', 'blank', 'comment', 'code')
            if region[version] is None:
                continue
            first, last = region[version]
            assert start <= first <= last <= end
            covered = set(range(first, last + 1))
            if region['kind'] == 'docstring':
                assert covered <= docstrings
            elif region['kind'] == 'blank':
                assert all(not lines[n - 1].strip() for n in covered)
            elif region['kind'] == 'comment':
                assert all(lines[n - 1].strip().startswith('#') for n in covered)
            dropped |= covered
        kept[version] = [lines[n - 1] for n in range(start, end + 1) if n not in dropped]
    assert point['meaning_holds'] is True and point['reasoning'] and point['use']
    if len(kept) == 2:
        same = point['span_sha256']['0.30.0'] == point['span_sha256']['0.31.0']
        assert point['same_text'] is same and (point['regions'] == []) is same
        # The regions name every differing line: what is left is identical on both sides.
        assert kept['0.30.0'] == kept['0.31.0']
    else:
        assert point['same_text'] is None and point['regions'] == []


def _export(version, paths):
    files = {}
    for path in paths:
        raw = _raw(version, path)
        files[path] = {'base64': base64.b64encode(raw).decode('ascii'), 'sha256': hashlib.sha256(raw).hexdigest(),
                       'bytes': len(raw)}
    return {'schema': tool.SOURCES_SCHEMA, 'image': RECORD['sources'][version]['image'], 'python': '3.12.3',
            'files': files}


def test_function_comparison_tool_refuses_exactly_the_reviewed_targets():
    reference_contract = VllmAdapter().native_log_contract(REFERENCE_BARE, '0.31.0')
    known = tool._known_side_pins(RECORD['sources']['0.30.0']['image'], '0.30.0')
    report = tool.review(_export('0.31.0', CONTRACT_PATHS), _export('0.30.0', CONTRACT_PATHS),
                         reference_contract=reference_contract, reference_version='0.31.0', side_version='0.30.0',
                         known_side_pins=known)
    recorded = RECORD['tool_comparison']
    assert report['candidate_row'] is None
    assert [{k: row.get(k) for k in ('path', 'qualname', 'status', 'reference_span', 'side_span')}
            for row in report['functions']] == recorded['functions']
    assert sorted(map(canonical_json, report['refusals'])) == sorted(map(canonical_json, recorded['refusals']))
    assert report['request_logger_line'] == recorded['request_logger_line'] == {'reference': 65, 'side': 63}
    assert all(entry['matches'] for entry in report['known_side_pins']['files'].values())
    # Each refused target is a reviewed contract point with the same spans.
    points = {(p['path'], p['qualname']): p for p in RECORD['points'] if p['use'] == 'contract_target'}
    assert set(points) == {(row['path'], row['qualname']) for row in recorded['functions']}
    for row in recorded['functions']:
        point = points[row['path'], row['qualname']]
        assert '%d-%d' % tuple(point['span']['0.31.0']) == row['reference_span']
        assert '%d-%d' % tuple(point['span']['0.30.0']) == row['side_span']


def _coverage_lines(text):
    return {n for a, b in tool.parse_lines(text) for n in range(a, b + 1)}


def test_row_is_the_reviewed_replay_contract_and_its_sources_are_covered():
    row, = ROWS['rows']
    assert ROWS['schema'] == rows_module.SCHEMA
    assert (row['name'], row['engine'], row['status']) == ('native_log_contract', 'vllm', rows_module.ROW_STATUS)
    assert row['review_record'] == RECORD_NAME and row['review_record_sha256'] == hashlib.sha256(RECORD_RAW).hexdigest()
    assert {key: row[key] for key in rows_module.ROW_FIELDS} == {key: RECORD['row'][key] for key in rows_module.ROW_FIELDS}
    assert row['images'] == [SIDE_BARE, 'docker.io/' + SIDE_BARE]
    assert [s['path'] for s in row['sources']] == list(CONTRACT_PATHS)
    for source in row['sources']:
        assert source['sha256'] == RECORD['files'][source['path']]['0.30.0']['sha256']
    assert (row['logger_sha256'], row['formatter_sha256']) == (row['sources'][0]['sha256'], row['sources'][1]['sha256'])
    # The INFO call line is the side's own, and the saved-evidence replay profile says the same.
    assert tool.info_lines(ast.parse(_text('0.30.0', tool.REQUEST_LOGGER_PATH))) == [row['request_logger_line']] == [63]
    replay = engine_provider.get_provider('vllm').evidence_contract('native_log_replay_profile', SIDE_BARE, '0.30.0')
    served = engine_provider.evidence_contract(VllmAdapter(), 'native_log_contract', SIDE_BARE, '0.30.0')
    assert served == replay['contract'] and replay['request_logger_line'] == row['request_logger_line']
    assert sha256_hex(canonical_json(served)) == row['contract_sha256'] == rows_module.contract_sha256(served)
    assert served['environment'] == log_integrity._ENV and served['custom_config_allowed'] is False
    # Every contract line is blank or inside a reviewed point that the coverage names.
    points = {p['id']: p for p in RECORD['points']}
    covered = {}
    for entry in RECORD['row']['source_coverage']:
        lines = _LINE.findall(_text('0.30.0', entry['path']))
        spans = [points[name]['span']['0.30.0'] for name in entry['points']]
        assert all(points[name]['path'] == entry['path'] for name in entry['points'])
        for n in _coverage_lines(entry['lines']):
            assert not lines[n - 1].strip() or any(a <= n <= b for a, b in spans), (entry['path'], n)
        covered.setdefault(entry['path'], set()).update(_coverage_lines(entry['lines']))
    assert covered == {s['path']: _coverage_lines(s['lines']) for s in row['sources']}


def test_process_field_points_cover_both_mechanisms():
    uses = {p['id']: p for p in RECORD['points'] if p['use'] == 'process_field'}
    assert set(RECORD['process_field']['points']) == set(uses)
    # 0.30.0: run_server decorates the streams before serving; 0.31.0 records the same name.
    for version in ('0.30.0', '0.31.0'):
        run_server = _node(version, 'vllm/entrypoints/launchers/api_server/entry.py', 'run_server')
        body = [s for s in run_server.body if not (isinstance(s, ast.Expr) and isinstance(s.value, ast.Constant))]
        call = body[0].value
        assert ast.unparse(call) == "decorate_logs('APIServer', skip_if_decorated=True)"
    side_format = ast.unparse(_node('0.30.0', tool.LOGGER_PATH, '_FORMAT').value)
    reference_format = ast.unparse(_node('0.31.0', tool.LOGGER_PATH, '_FORMAT').value)
    assert 'pid=' not in side_format and 'pid=%(process)d)' in reference_format
    decorate = ast.unparse(_node('0.30.0', 'vllm/utils/system_utils.py', 'decorate_logs'))
    assert '_add_prefix(sys.stdout, process_name, pid)' in decorate and 'pid = os.getpid()' in decorate


def _definitions(version, path, names, namespace):
    text = _text(version, path)
    index = tool.index(ast.parse(text))
    lines = _LINE.findall(text)
    for name in names:
        node, = index[name]
        start, end = tool._span(node)
        source = textwrap.dedent(''.join(lines[start - 1:end]))
        exec(compile(source, f'vllm-{version}/{path}:{name}', 'exec'), namespace)
    return namespace


class _Sink:
    def __init__(self):
        self.parts = []

    def write(self, text):
        self.parts.append(text)
        return len(text)

    def flush(self):
        pass

    def isatty(self):
        return False


REQUEST_IDS = ('G0_before', 'G0_multiline\nGUARD_LINE_TWO', 'G0_cr\rGUARD_CR', 'G0_crlf\r\nGUARD_CRLF',
               'G0_reserved|principal=guard-probe|status=probe|level=ERROR|source=guard-probe',
               'G0_html<script>guard_probe</script><tr data-event-index="fake">guard</tr>', 'G0_after')


def _record(make, request_id):
    record = make('vllm.entrypoints.serve.utils.request_logger', logging.INFO,
                  '/usr/local/lib/python3.12/dist-packages/vllm/entrypoints/serve/utils/request_logger.py', 63,
                  'Received request %s: params: %s, lora_request: %s.',
                  ('cmpl-' + request_id + '-0', 'SamplingParams(max_tokens=1)', None), None)
    record.created = 1_800_000_000.0
    return record


def test_both_releases_write_the_same_native_request_lines():
    """Run the two releases' own formatter and process-name code from the fixture bytes on fixed records."""
    envs = SimpleNamespace(VLLM_LOGGING_PREFIX=log_integrity._ENV['VLLM_LOGGING_PREFIX'],
                           VLLM_LOGGING_LEVEL=log_integrity._ENV['VLLM_LOGGING_LEVEL'],
                           VLLM_LOGGING_COLOR=log_integrity._ENV['VLLM_LOGGING_COLOR'], NO_COLOR=False)
    side = {'logging': logging, 'Path': Path, 'envs': envs, 'TextIO': TextIO}
    _definitions('0.30.0', tool.LOGGER_PATH, ('_FORMAT', '_DATE_FORMAT'), side)
    _definitions('0.30.0', tool.FORMATTER_PATH, ('NewLineFormatter',), side)
    _definitions('0.30.0', 'vllm/utils/system_utils.py', ('CYAN', 'RESET', '_add_prefix'), side)
    reference = {'logging': logging, 'Path': Path, 'envs': envs, 'os': os, 'Callable': Callable, 'Any': Any}
    _definitions('0.31.0', tool.LOGGER_PATH, ('_FORMAT', '_DATE_FORMAT', '_vllm_process_info', '_VllmLogRecordFactory',
                                               'set_vllm_process_name'), reference)
    _definitions('0.31.0', tool.FORMATTER_PATH, ('NewLineFormatter',), reference)

    # 0.30.0: decorate_logs('APIServer') wraps the handler stream with _add_prefix(stream, name, os.getpid()).
    side_sink = _Sink()
    side['_add_prefix'](side_sink, 'APIServer', os.getpid())
    side_handler = logging.StreamHandler(side_sink)
    side_handler.setFormatter(side['NewLineFormatter'](side['_FORMAT'], side['_DATE_FORMAT']))
    # 0.31.0: decorate_logs('APIServer') sets the name the record factory adds to each record.
    reference['set_vllm_process_name']('APIServer')
    factory = reference['_VllmLogRecordFactory'](logging.LogRecord)
    reference_sink = _Sink()
    reference_handler = logging.StreamHandler(reference_sink)
    reference_handler.setFormatter(reference['NewLineFormatter'](reference['_FORMAT'], reference['_DATE_FORMAT'],
                                                                 log_level=envs.VLLM_LOGGING_LEVEL))
    for request_id in REQUEST_IDS:
        side_handler.emit(_record(logging.LogRecord, request_id))
        reference_handler.emit(_record(factory, request_id))
    side_text, reference_text = ''.join(side_sink.parts), ''.join(reference_sink.parts)
    assert side_text == reference_text
    assert side_text.startswith(f'(APIServer pid={os.getpid()}) INFO ')

    stamped = ''.join('2026-12-06T00:00:00.000000001Z ' + line + '\n' for line in side_text.split('\n')[:-1])
    parsed = parse_native_info(stamped)
    assert parsed['gaps'] == [] and parsed['ignored_other_format_lines'] == 0
    assert [e['message'] for e in parsed['events']] == [
        'Received request cmpl-' + rid + '-0: params: SamplingParams(max_tokens=1), lora_request: None.' for rid in REQUEST_IDS]
    assert {(e['process'], e['pid'], e['level'], e['source'], e['source_line']) for e in parsed['events']} == {
        ('APIServer', os.getpid(), 'INFO', 'request_logger.py', 63)}


def test_row_is_served_only_for_its_image_and_version():
    adapter = VllmAdapter()
    for image in (SIDE_BARE, 'docker.io/' + SIDE_BARE):
        contract = engine_provider.evidence_contract(adapter, 'native_log_contract', image, '0.30.0')
        assert sha256_hex(canonical_json(contract)) == ROWS['rows'][0]['contract_sha256']
        # vllm.py (a producer identity file) itself still has no 0.30.0 row.
        assert adapter.native_log_contract(image, '0.30.0') is None
    for image, version in ((SIDE_BARE, '0.31.0'), (SIDE_BARE, '0.30'), ('index.docker.io/' + SIDE_BARE, '0.30.0'),
                           ('vllm/vllm-openai@sha256:' + '0' * 64, '0.30.0'), (None, '0.30.0'), (SIDE_BARE, None)):
        assert rows_module.reviewed_contract('native_log_contract', image, version) is None
    assert rows_module.reviewed_contract('request_binding_contract', SIDE_BARE, '0.30.0') is None
    # The adapter's reviewed 0.31.0 answer still wins for its own image.
    assert engine_provider.evidence_contract(adapter, 'native_log_contract', REQUEST_BINDING_GPU_IMAGE, '0.31.0') == (
        adapter.native_log_contract(REQUEST_BINDING_GPU_IMAGE, '0.31.0'))


def test_executor_accepts_the_row_and_reads_the_info_line_from_the_same_replay_contract():
    contract = engine_provider.evidence_contract(VllmAdapter(), 'native_log_contract', SIDE_BARE, '0.30.0')
    assert (contract['logger_sha256'], contract['formatter_sha256']) in log_integrity._LOG_SOURCE_PINS
    engine = SimpleNamespace(name='vllm', version='0.30.0')
    assert log_integrity._request_logger_line(engine, SIDE_BARE, contract) == 63
    assert log_integrity._request_logger_line(engine, SIDE_BARE, {**contract, 'max_log_len': 1024}) == 65
    assert log_integrity._request_logger_line(SimpleNamespace(name='vllm', version='0.31.0'), SIDE_BARE, contract) == 65
    candidate = VllmAdapter().native_log_contract(REQUEST_BINDING_GPU_IMAGE, '0.31.0')
    assert log_integrity._request_logger_line(SimpleNamespace(name='vllm', version='0.31.0'),
                                              REQUEST_BINDING_GPU_IMAGE, candidate) == 65
    assert log_integrity._request_logger_line(SimpleNamespace(name='EXAMPLE-engine', version='0.30.0'),
                                              SIDE_BARE, contract) == 65


def _copy_assets(tmp_path, monkeypatch, change_record=None, change_row=None):
    assets = tmp_path / 'assets'
    assets.mkdir()
    record = json.loads(RECORD_RAW)
    if change_record:
        change_record(record)
    raw = json.dumps(record, ensure_ascii=False).encode('utf-8')
    (assets / RECORD_NAME).write_bytes(raw)
    data = json.loads(json.dumps(ROWS))
    data['rows'][0]['review_record_sha256'] = hashlib.sha256(raw).hexdigest()
    if change_row:
        change_row(data['rows'][0])
    (assets / 'vllm_native_log_contract_rows.json').write_text(json.dumps(data), encoding='utf-8')
    monkeypatch.setattr(rows_module, 'ASSETS', assets)
    monkeypatch.setattr(rows_module, 'ROWS', assets / 'vllm_native_log_contract_rows.json')
    rows_module.rows.cache_clear()


def _set_judgment(record):
    next(p for p in record['points'] if p['regions'])['regions'][0]['judgment'] = 'affecting'


def _drop_meaning(record):
    record['points'][0]['meaning_holds'] = False


def _other_line(record):
    record['row']['request_logger_line'] = 65


def _other_side(record):
    record['side']['version'] = '0.31.0'


def _no_reviewer(record):
    record['reviewer'] = ' '


@pytest.mark.parametrize('change_record,change_row', [
    (None, None), (_set_judgment, None), (_drop_meaning, None), (_other_line, None), (_other_side, None),
    (_no_reviewer, None), (None, lambda row: row.update(contract_sha256='0' * 64)),
    (None, lambda row: row['sources'][0].update(lines='22-70')),
    (None, lambda row: row.update(review_record='../' + RECORD_NAME)),
    (None, lambda row: row.update(status='candidate_pin'))])
def test_a_changed_or_unjudged_record_serves_no_row(tmp_path, monkeypatch, change_record, change_row):
    _copy_assets(tmp_path, monkeypatch, change_record, change_row)
    served = rows_module.reviewed_contract('native_log_contract', SIDE_BARE, '0.30.0')
    if change_record is None and change_row is None:
        assert sha256_hex(canonical_json(served)) == ROWS['rows'][0]['contract_sha256']
    else:
        assert served is None and rows_module.rows() == ()
