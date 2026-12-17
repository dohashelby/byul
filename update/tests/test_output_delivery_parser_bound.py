"""The /37·/38 recording parser enforces the REQ-12 output delivery member cap (2026-12-08).

The member writes at most `MAX_MEMBER_ROWS` OUTPUT_DELIVERY rows per process recording and marks the
row that reaches the cap with `bound_reached` (an unavailable sample). The parser refuses any row
after a bound row and any row past the cap (`OUTPUT_DELIVERY_ROW_BOUND_EXCEEDED`), so a recording
cannot carry more member rows than the cap even if a member misbehaves.

The base is the real /38 API-server journal (byte-exact fixture, see its PROVENANCE.json): its prefix
up to the END row keeps the hash chain, and the vllm.v1.engine.output_processor MODULE row is verified
there. Appended rows are EXAMPLE unavailable samples that pass the member's row contract; no row claims
an observed output.
"""
from __future__ import annotations

import hashlib
import json

import pytest

from guard.adapters import vllm_campaign_lifecycle_sensor as campaign
from guard.adapters import vllm_output_delivery_metadata as metadata
from guard.adapters import vllm_output_delivery_sensor as sensor
from guard.executors.lifecycle_capture import canonical_row, parse_recording
from tests.test_lifecycle_campaign38_termination_source import _header, _raw, prepared_of


def _prefix():
    """The journal without its END row (still chained), and its last row."""
    lines = _raw().splitlines(keepends=True)
    assert json.loads(lines[-1])['event'] == 'END'
    return lines[:-1], json.loads(lines[-2])


def _unavailable(index, *, bound):
    row = {'schema': sensor.SCHEMA, 'point': 'RequestOutputCollector.put', 'phase': 'RETURN',
           'call_sha256': hashlib.sha256(b'EXAMPLE-call-%d' % index).hexdigest(),
           'asgi_request_sha256': None, 'asgi_invocation_sha256': None, 'asgi_context_live': False,
           'collector_sha256': None, 'state_sha256': None, 'output_sha256': None, 'stored_output_sha256': None,
           'output_present': False, 'sample_complete': False, 'bound_reached': bound,
           'observer_runtime': sorted(sensor.RUNTIMES)[0]}
    return metadata.validate_row(row)


def _with_rows(bounds):
    """The journal prefix plus one chained OUTPUT_DELIVERY row per entry of `bounds`."""
    lines, last = _prefix()
    previous, seq, clock = hashlib.sha256(lines[-1]).hexdigest(), last['seq'] + 1, last['monotonic_ns'] + 1
    out = list(lines)
    for index, bound in enumerate(bounds):
        line = canonical_row({'seq': seq, 'event': sensor.EVENT, 'monotonic_ns': clock,
                              'previous_sha256': previous, 'payload': _unavailable(index, bound=bound)})
        out.append(line)
        previous, seq, clock = hashlib.sha256(line).hexdigest(), seq + 1, clock + 1
    return b''.join(out)


def _parse(raw):
    header = _header(_raw())
    assert header['profile'] in campaign.PROFILES  # a profile with the delivery member
    return parse_recording(raw, prepared_of(header))


def test_exactly_the_cap_with_the_last_row_bound_is_accepted_and_counted():
    cap = sensor.MAX_MEMBER_ROWS
    rows, summary = _parse(_with_rows([False] * (cap - 1) + [True]))
    assert sum(row['event'] == sensor.EVENT for row in rows) == cap
    assert summary['output_delivery_event_count'] == cap
    assert summary['output_delivery_unavailable_samples'] == cap
    assert summary['output_delivery_bound_reached'] is True


def test_no_delivery_rows_count_zero_and_no_bound():
    _, summary = _parse(_with_rows([]))
    assert summary['output_delivery_event_count'] == 0 and summary['output_delivery_bound_reached'] is False


def test_a_row_after_the_bound_row_is_refused():
    cap = sensor.MAX_MEMBER_ROWS
    with pytest.raises(ValueError, match='^OUTPUT_DELIVERY_ROW_BOUND_EXCEEDED$'):
        _parse(_with_rows([False] * (cap - 1) + [True, False]))


def test_an_early_bound_row_ends_the_member_rows():
    with pytest.raises(ValueError, match='^OUTPUT_DELIVERY_ROW_BOUND_EXCEEDED$'):
        _parse(_with_rows([False, True, False]))


def test_more_rows_than_the_cap_without_a_bound_row_are_refused():
    cap = sensor.MAX_MEMBER_ROWS
    _parse(_with_rows([False] * cap))  # control: the cap itself is accepted
    with pytest.raises(ValueError, match='^OUTPUT_DELIVERY_ROW_BOUND_EXCEEDED$'):
        _parse(_with_rows([False] * (cap + 1)))
