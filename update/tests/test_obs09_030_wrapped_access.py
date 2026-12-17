"""OBS-09 0.30.0 stream-wrapper profile: uvicorn access lines are reviewed non-event lines.

`tests/fixtures/obs09-030-wrapped-access/` holds exact raw lines of one measured provider run
(PROVENANCE.json): the 0.30.0 engine writes '(APIServer pid=1) ' before uvicorn's access line and
0.31.0 writes the same line without it. Only the reviewed wrapper profile accepts the prefixed
access grammar; every other parenthesized or marker-bearing unparsed line stays a collection gap.
"""
import hashlib
import json
from pathlib import Path

import pytest

from guard.adapters import engine_provider, vllm_native_log_rows as rows_module
from guard.adapters.vllm import REQUEST_BINDING_GPU_IMAGE, VllmAdapter
from guard.executors import log_integrity
from guard.executors.log_integrity_contract import analyze_integrity_capture
from guard.executors.log_integrity_parser import parse_native_info

FIXTURE = Path(__file__).parent / 'fixtures' / 'obs09-030-wrapped-access'
PROVENANCE = json.loads((FIXTURE / 'PROVENANCE.json').read_bytes())
SIDE_BARE = 'vllm/vllm-openai@sha256:5f5e535216848d0c52159c8c13a0af04be5f6fe1a84e79914300610796f76d40'
RECORD = json.loads((Path(rows_module.__file__).with_name('assets') / 'vllm_obs09_030_native_log_review.json').read_bytes())
GAP = 'trial/native-looking physical line has an unsupported prefix'


def _lines(version):
    return (FIXTURE / f'vllm-{version}-startup-lines.txt').read_text(encoding='utf-8').splitlines(keepends=True)


SIDE = _lines('0.30.0')
REFERENCE = _lines('0.31.0')
# Lines 0-1 are native launcher.py events, 2-4 uvicorn startup lines, 5-6 uvicorn access lines.
SIDE_NATIVE, SIDE_STARTUP, SIDE_ACCESS = SIDE[:2], SIDE[2:5], SIDE[5:]


@pytest.mark.parametrize('name', sorted(PROVENANCE['files']))
def test_fixture_bytes_are_the_recorded_raw_lines(name):
    raw = (FIXTURE / name).read_bytes()
    row = PROVENANCE['files'][name]
    assert hashlib.sha256(raw).hexdigest() == row['sha256'] and len(raw) == row['bytes']
    assert b'\r' not in raw and raw.endswith(b'\n')


def test_fixture_shows_the_wrapper_prefix_only_on_the_reviewed_side():
    assert len(SIDE) == len(REFERENCE) == 7
    for line in SIDE_ACCESS:
        assert ' (APIServer pid=1) INFO:     10.244.0.222:' in line and line.endswith(' - "GET /health HTTP/1.1" 200 OK\n')
    for line in REFERENCE[5:]:
        assert '(APIServer' not in line and line.split(' ', 1)[1].startswith('INFO:     10.244.0.222:')
    # Same access text once the 0.30.0 wrapper prefix is removed (ports differ per connection).
    strip = lambda line: line.split(' ', 1)[1].removeprefix('(APIServer pid=1) ').split(' - ', 1)[1]
    assert [strip(line) for line in SIDE_ACCESS] == [strip(line) for line in REFERENCE[5:]]


def test_without_the_profile_the_wrapped_access_line_keeps_the_gap():
    parsed = parse_native_info(''.join(SIDE_NATIVE + SIDE_ACCESS))
    assert parsed['gaps'] == [GAP] and len(parsed['events']) == 2


def test_reviewed_profile_counts_measured_access_lines_as_ignored_non_events():
    text = ''.join(SIDE_NATIVE + SIDE_ACCESS)
    parsed = parse_native_info(text, wrapped_access_process='APIServer')
    assert parsed['complete'] is True and parsed['gaps'] == []
    assert parsed['ignored_other_format_lines'] == 2
    assert [(e['process'], e['pid'], e['source']) for e in parsed['events']] == [('APIServer', 1, 'launcher.py')] * 2
    # The 0.31.0 unprefixed form of the same lines is already ignored without a gap.
    reference = parse_native_info(''.join(REFERENCE[:2] + REFERENCE[5:]))
    assert reference['gaps'] == [] and reference['ignored_other_format_lines'] == 2
    assert [e['message'] for e in reference['events']] == [e['message'] for e in parsed['events']]


def test_other_wrapped_uvicorn_lines_stay_gaps_under_the_profile():
    for line in SIDE_STARTUP:
        parsed = parse_native_info(''.join(SIDE_NATIVE) + line, wrapped_access_process='APIServer')
        assert parsed['gaps'] == [GAP], line
    parsed = parse_native_info(''.join(SIDE), wrapped_access_process='APIServer')
    assert parsed['gaps'] == [GAP] and parsed['ignored_other_format_lines'] == 5


def _variant(old, new):
    return SIDE_ACCESS[0].replace(old, new)


@pytest.mark.parametrize('line', [
    _variant('pid=1)', 'pid=2)'),                                   # not the pid of a parsed event
    _variant('(APIServer', '(EngineCore'),                          # another process
    _variant('GET /health', 'GET /v1/chat/completions'),            # path outside the fixed set
    _variant('GET /health', 'DELETE /health'),                      # method outside the fixed set
    _variant('HTTP/1.1', 'HTTP/2'),
    _variant('200 OK', '200'),
    _variant('200 OK', '200 OK GNI_EXTRA_TEXT_x'),
    _variant('INFO:     ', 'INFO:    '),
    _variant('10.244.0.222', '999.244.0.222'),
    _variant('10.244.0.222', '[::1]'),
    _variant('200 OK\n', '200 OK\r\n'),                             # CR-continued physical line
    SIDE_ACCESS[0].split(' ', 1)[1],                               # no Docker/CRI timestamp
])
def test_near_miss_access_lines_stay_gaps(line):
    parsed = parse_native_info(''.join(SIDE_NATIVE) + line, wrapped_access_process='APIServer')
    assert GAP in parsed['gaps'] and parsed['complete'] is False


def test_access_line_needs_a_native_event_of_the_same_process_and_pid():
    parsed = parse_native_info(''.join(SIDE_ACCESS), wrapped_access_process='APIServer')
    assert parsed['gaps'] == [GAP] and parsed['events'] == []
    engine_core = [line.replace('(APIServer pid=1)', '(EngineCore pid=1)') for line in SIDE_NATIVE]
    parsed = parse_native_info(''.join(engine_core + SIDE_ACCESS), wrapped_access_process='APIServer')
    assert parsed['gaps'] == [GAP]


def test_marker_bearing_access_line_stays_a_gap():
    marker = SIDE_ACCESS[0].split(' - ')[0].rsplit(':', 1)[1]  # the port text of the first line
    parsed = parse_native_info(''.join(SIDE_NATIVE + SIDE_ACCESS), markers=(marker,),
                               wrapped_access_process='APIServer')
    assert parsed['gaps'] == [GAP]


@pytest.mark.parametrize('process', ['', 'A' * 65, 'API(Server', 1, b'APIServer'])
def test_profile_process_name_is_bounded(process):
    with pytest.raises(ValueError):
        parse_native_info(''.join(SIDE_NATIVE), wrapped_access_process=process)


def test_analysis_passes_the_profile_to_stdout_and_stderr_parses():
    capture = {'text': ''.join(SIDE_NATIVE + SIDE_ACCESS), 'returncode': 0}
    plain = analyze_integrity_capture(capture, [], None, None)
    wrapped = analyze_integrity_capture(capture, [], None, None, wrapped_access_process='APIServer')
    assert GAP in plain['gaps'] and GAP not in wrapped['gaps']
    stderr = {**capture, 'text': ''.join(SIDE_NATIVE), 'stderr_text': ''.join(SIDE_NATIVE + SIDE_ACCESS)}
    assert GAP not in analyze_integrity_capture(stderr, [], None, None, wrapped_access_process='APIServer')['gaps']
    assert GAP in analyze_integrity_capture(stderr, [], None, None)['gaps']


def test_executor_selects_the_profile_only_for_the_reviewed_wrapper_pins():
    assert set(log_integrity._WRAPPED_ACCESS_PROCESS) <= log_integrity._LOG_SOURCE_PINS
    side = engine_provider.evidence_contract(VllmAdapter(), 'native_log_contract', SIDE_BARE, '0.30.0')
    assert log_integrity._WRAPPED_ACCESS_PROCESS[side['logger_sha256'], side['formatter_sha256']] == 'APIServer'
    reference = VllmAdapter().native_log_contract(REQUEST_BINDING_GPU_IMAGE, '0.31.0')
    assert (reference['logger_sha256'], reference['formatter_sha256']) not in log_integrity._WRAPPED_ACCESS_PROCESS


def test_review_record_names_the_same_class_process_and_fixture():
    section = RECORD['non_event_lines']
    assert section['class'] == 'wrapped-uvicorn-access' and section['judgment'] == 'non_affecting'
    assert section['meaning_holds'] is True and section['process'] == 'APIServer'
    assert 'tests/fixtures/obs09-030-wrapped-access' in section['observed']
    assert set(log_integrity._WRAPPED_ACCESS_PROCESS.values()) == {section['process']}
