"""Run 9 ABORTED causes turned into completed runs or recorded NOT_RUN causes (2026-12-02)."""
import json

import pytest

from guard.adapters import vllm_engine_callback_sensor as sensor
from guard.executors.engine_sensor import CALLBACK_ROW_MARGIN, callback_file_limit_reached
from guard.executors.kubernetes_lab_targets import (LAB_TARGET_CAUSES, LAB_TARGET_CHECKS, LAB_TARGET_REQUIRED,
                                                    PRODUCER_UNREGISTERED, REGISTERED_PRODUCER_CHECKS,
                                                    SENSOR_OVERLAY_CHECKS, STOCK_OVERLAY_PARTS, lab_target_gap)


def _target(tmp_path, **values):
    path = tmp_path / 'target.json'
    path.write_text(json.dumps({'schema': 'fixture', **values}))
    return str(path)


@pytest.mark.parametrize('check,executor', sorted(LAB_TARGET_CHECKS))
def test_stock_target_is_a_recorded_lab_requirement(tmp_path, check, executor):
    # The code stays first; the per-check cause follows (2026-12-03 D6). A target without any
    # overlay declaration stops every gated check, the overlay-admitted ones included. The
    # re-qualified producer checks name the missing registration first (2026-12-04, third branch).
    cause = PRODUCER_UNREGISTERED if (check, executor) in REGISTERED_PRODUCER_CHECKS else LAB_TARGET_CAUSES[(check, executor)]
    expected = f'{LAB_TARGET_REQUIRED}; {cause}'
    assert lab_target_gap(check, executor, {'target': _target(tmp_path, lab=False)}) == expected
    assert lab_target_gap(check, executor, {'target': _target(tmp_path)}) == expected
    assert lab_target_gap(check, executor, {'target': _target(tmp_path, lab=True)}) is None


def test_overlay_admitted_checks_and_the_remaining_lab_only_checks():
    # 2026-12-04 user decision: LIF-07, LIF-14 and REQ-06 join the readers LIF-12 and REQ-12 behind the
    # static overlay declaration; REQ-08·09·10·19·20 open behind the declaration and a producer
    # registration (third branch); OBS-05 stays lab-only outside its local observation entry (2026-12-11).
    opened = {('LIF-07', 'initialization'), ('LIF-14', 'profiler_observation'), ('REQ-06', 'stored_responses'),
              ('LIF-12', 'request_termination'), ('REQ-12', 'request_termination'),
              *REGISTERED_PRODUCER_CHECKS}
    assert REGISTERED_PRODUCER_CHECKS == {('REQ-08', 'input_validation'), ('REQ-09', 'input_validation'),
                                          ('REQ-10', 'sampling_validation'), ('REQ-19', 'engine_sensor'),
                                          ('REQ-20', 'engine_sensor')}
    assert SENSOR_OVERLAY_CHECKS == opened == set(STOCK_OVERLAY_PARTS)
    assert {LAB_TARGET_CAUSES[key] for key in opened} == {'LAB_CAUSE_SENSOR_OVERLAY_UNDECLARED'}
    assert LAB_TARGET_CHECKS - SENSOR_OVERLAY_CHECKS == {('OBS-05', 'boundary_egress')}
    # LIF-10 stays outside the gate (design 5.1): its reviewed-normal dispatch checks come first.
    assert ('LIF-10', 'request_termination') not in LAB_TARGET_CHECKS
    assert SENSOR_OVERLAY_CHECKS <= LAB_TARGET_CHECKS


@pytest.mark.parametrize('section', [None, {}, {'target': ''}, {'target': 3}, {'target': '/nonexistent/target.json'}])
def test_unreadable_target_is_left_to_the_executor(section):
    assert lab_target_gap('REQ-06', 'stored_responses', section) is None


def test_other_checks_and_executors_are_not_gated(tmp_path):
    section = {'target': _target(tmp_path, lab=False)}
    assert lab_target_gap('REQ-07', 'template_validation', section) is None
    assert lab_target_gap('LIF-12', 'stored_responses', section) is None


def test_callback_file_cap_holds_one_boot_of_callback_checks():
    # Run 9: REQ-17 alone wrote ~24 MB before the 16 MiB cap cut REQ-17 part 2 and all of REQ-18.
    assert sensor.MAX_FILE_BYTES == 64 * 1024 ** 2


@pytest.mark.parametrize('cursor,reached', [
    ({'callbacks-7.jsonl': 16_776_851}, False),
    ({'callbacks-7.jsonl': sensor.MAX_FILE_BYTES - CALLBACK_ROW_MARGIN}, False),
    ({'callbacks-7.jsonl': sensor.MAX_FILE_BYTES - CALLBACK_ROW_MARGIN + 1}, True),
    ({'callbacks-7.jsonl': 10, 'callbacks-9.jsonl': sensor.MAX_FILE_BYTES}, True),
    ({}, False),
    (None, False),
])
def test_a_file_ending_at_the_cap_reads_as_truncated(cursor, reached):
    assert callback_file_limit_reached({'events': [], 'truncated': False, 'next_cursor': cursor}) is reached
    assert callback_file_limit_reached(None) is False
