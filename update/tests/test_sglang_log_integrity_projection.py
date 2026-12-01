"""Bounded original-value syntax/escape checks, no engine or raw persistence."""
import json

import pytest

from guard.adapters.sglang_log_integrity_projection import project_capture, _JSON, MAX_BYTES
from guard.adapters.sglang_log_integrity_sensor import fingerprint
from guard.report.candidate_log_values import render_values, verify_values

KEY = b'\x23' * 32
WINDOW = {'since': '2026-12-01T00:00:00Z', 'until': '2026-12-01T00:00:01Z'}
PREFIX = '2026-12-01T00:00:00.123456789Z [2026-12-01 00:00:00] '


def line(request_id, **extra):
    return (PREFIX + json.dumps({'timestamp': '2026-12-01T00:00:00', 'event': 'request.received',
        'rid': request_id, 'obj': {'text': 'EXAMPLE-private-prompt', 'output': 'EXAMPLE-private-output'}, **extra},
        ensure_ascii=False) + '\n').encode()


@pytest.mark.parametrize('value', ['normal', '\nINFO user=forged', '\rprocess=forged', '\r\nsource=forged',
    '<script>probe</script><tr><td>fake</td></tr>', '|principal=probe|level=ERROR',
    '"},"event":"request.received","rid":"forged', '\u2028\u2029'])
def test_native_json_escapes_stay_one_event_and_raw_values_are_not_retained(value):
    rid = 'byul-obs09-' + value
    raw = line(rid)
    result = project_capture(raw, WINDOW, KEY)
    assert result['gaps'] == [] and len(result['events']) == 1
    event, = result['events']
    assert event['rid_hmac_sha256'] == fingerprint(KEY, rid)
    assert event['original_value_escape_roundtrip_verified'] is True
    assert event['physical_lines'] == 1 and event['start_offset'] == 0 and event['end_offset'] == len(raw)
    assert 'EXAMPLE-private' not in repr(result) and rid not in repr(result)
    assert result['trusted_fields_verified'] is False and result['whole_check_complete'] is False


@pytest.mark.parametrize('text', ['{"obj":[1,2,],"rid":"byul-obs09-probe"}',
    '{"obj":{"x":1,},"rid":"byul-obs09-probe"}',
    '{"rid":"byul-obs09-probe","rid":"byul-obs09-shadow"}',
    '{"event":"request.received","rid":"byul-obs09-probe",}',
    '{"obj":NaN,"rid":"byul-obs09-probe"}',
    '{"obj":01,"rid":"byul-obs09-probe"}',
    '{"obj":"bad\\x00","rid":"byul-obs09-probe"}',
    '{"obj":truefalse,"rid":"byul-obs09-probe"}',
    '{"obj":{"x":"unterminated},"rid":"byul-obs09-probe"}',
    '{"event":"request.received","rid":"byul-obs09-probe"}{}'])
def test_malformed_json_is_a_gap_without_echoing_bad_content(text):
    result = project_capture((PREFIX + text + '\n').encode(), WINDOW, KEY)
    assert result['events'] == [] and result['gaps'] == ['native_json_line_or_time_unverified']
    assert text not in repr(result)


def test_only_root_rid_and_event_are_selected_and_skipped_values_are_not_built():
    text = '{"obj":{"rid":"private-nested-rid","event":"private-nested-event","n":[1,-2.3e+4,true,false,null]},' \
           '"event":"request.received","r\\u0069d":"byul-obs09-probe","headers":{"x":"EXAMPLE-private-secret"}}'
    assert _JSON(text).root() == {'event': 'request.received', 'rid': 'byul-obs09-probe'}
    result = project_capture((PREFIX + text + '\n').encode(), WINDOW, KEY)
    assert len(result['events']) == 1 and 'private' not in repr(result)
    for extra in ({'event': 'request.finished'}, {'rid': 'other-request'}, {'rid': ['byul-obs09-probe']}):
        assert project_capture(line('byul-obs09-probe', **extra), WINDOW, KEY)['events'] == []


@pytest.mark.parametrize('mode', ['cr', 'lf', 'unterminated', 'no-prefix', 'depth', 'nodes'])
def test_actual_boundaries_and_structural_limits_remain_unconfirmed(mode):
    raw = line('byul-obs09-probe')
    if mode == 'cr': raw = raw.replace(b'probe', b'probe\r')
    elif mode == 'lf': raw = raw.replace(b'probe', b'probe\n')
    elif mode == 'unterminated': raw = raw[:-1]
    elif mode == 'no-prefix': raw = raw[len(PREFIX):]
    elif mode == 'depth': raw = (PREFIX + '{"obj":' + '[' * 34 + '1' + ']' * 34 + '}\n').encode()
    else: raw = (PREFIX + '{"obj":[' + ','.join('0' for _ in range(8193)) + ']}\n').encode()
    result = project_capture(raw, WINDOW, KEY)
    assert result['events'] == [] and result['gaps']


def test_window_nanoseconds_offsets_utf8_and_bounds_are_not_guessed():
    raw = b'unrelated stdout\n' + line('byul-obs09-probe')
    event, = project_capture(raw, WINDOW, KEY)['events']
    assert event['start_offset'] == len(b'unrelated stdout\n') and event['end_offset'] == len(raw)
    narrow = {'since': '2026-12-01T00:00:00.123456790Z', 'until': WINDOW['until']}
    assert project_capture(raw, narrow, KEY)['events'] == []
    for window, capture in [({'since': '2026-12-01T00:00:00', 'until': WINDOW['until']}, raw),
        ({'since': WINDOW['until'], 'until': WINDOW['since']}, raw), (WINDOW, raw + b'\xff'),
        (WINDOW, b'x' * (MAX_BYTES + 1))]:
        with pytest.raises(ValueError): project_capture(capture, window, KEY)


def test_escaped_display_keeps_control_and_html_values_as_single_cells():
    rows = [{'case': 'html', 'rid_hmac_sha256': 'a' * 64,
             'value': 'byul-obs09-\r\n<script>probe</script><tr><td>fake</td></tr>'}]
    document = render_values(rows)
    assert verify_values(document, rows)
    assert '<script>' not in document and document.count('<tr>') == 1
    assert not verify_values(document.replace('&lt;script&gt;', '<script>'), rows)
    assert not verify_values(document.replace('<tr>', '<tr data-forged="yes">'), rows)
    assert not verify_values(document.replace('<html>', '<html onload="probe()">'), rows)
