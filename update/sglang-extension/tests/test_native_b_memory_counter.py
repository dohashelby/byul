"""Closed owned codec cases; huge counters are never actual device calls."""
from copy import deepcopy
import pytest
from guard_sglang.native_b import initialization_recording as parser
from test_native_b_initialization import produce, wire


def detailed_events(receipt, events, calls, saturated):
    events = deepcopy(events)
    if calls >= 16:
        first = next(i for i, (kind, p) in enumerate(events) if kind == 'SG_INIT_MEMORY')
        pair = events[first:first + 2]
        assert [p['phase'] for _, p in pair] == ['CALL', 'RETURN']
        extra = []
        for operation in range(1000, 1013):
            extra.extend((kind, {**p, 'operation': operation}) for kind, p in pair)
        events[first:first] = extra
    for kind, p in events:
        if kind == 'SG_INIT_MEMORY_SUMMARY':
            p.update(calls=calls, detail_calls=min(calls, 16),
                omitted_calls=calls - min(calls, 16), counter_saturated=saturated)
    return wire(receipt, events)


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
@pytest.mark.parametrize('calls,saturated', [(3, False), (17, False), (2**62-1, True)])
def test_actual_producer_shape_and_omitted_detail_remain_separate(version, calls, saturated, tmp_path, monkeypatch):
    receipt, events, original_calls = produce(tmp_path, monkeypatch, version)
    raw = detailed_events(receipt, events, calls, saturated)
    _, summary = parser.parse_recording(raw, receipt)
    observed = summary['memory_query_observations']; counter, = observed['summaries']
    assert counter['calls'] == calls and counter['counter_saturated'] is saturated
    assert counter['calls'] == len(observed['calls']) + counter['omitted_calls']
    assert ('initialization_memory_query_detail_omitted' in observed['gaps']) is (calls > 16)
    assert ('initialization_memory_counter_saturated' in observed['gaps']) is saturated
    assert original_calls == [('cuda', 0)] * 3  # No calls fabricated for the synthetic count.
    assert not observed['gpu_completion_verified'] and not observed['stage_peak_verified']


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
@pytest.mark.parametrize('calls,saturated', [(3, True), (2**62-1, False), (2**62, False), (2**62, True)])
def test_count_and_saturation_outside_unchanged_producer_contract_reject_cleanly(version, calls, saturated, tmp_path, monkeypatch):
    receipt, events, original_calls = produce(tmp_path, monkeypatch, version)
    raw = detailed_events(receipt, events, calls, saturated)
    with pytest.raises(ValueError, match='SGLANG_INITIALIZATION_MEMORY_SUMMARY_INVALID'):
        parser.parse_recording(raw, receipt)
    assert original_calls == [('cuda', 0)] * 3
