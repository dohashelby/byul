"""EXAMPLE coverage contracts: evidence describes roles, never exempts a PID."""
import base64
from copy import deepcopy
import io
import json
from contextlib import redirect_stdout

import pytest

from guard.adapters.sglang_initialization_analysis import sglang_reuse_b_process_coverage, sglang_reuse_b_stage_inventory
from guard.adapters.sglang_initialization_recording import parse_recording
from guard.adapters.sglang_initialization_preparation import candidate_session
from guard.adapters.sglang_combined_preparation import candidate_session as combined
from guard.adapters import sglang_supply_collection as supply
from guard.models import sha256_hex
from tests.test_sglang_initialization_recording import packets, wire
from tests.test_sglang_initialization_collection import packet
from tests.test_sglang_supply_metadata import recording


def records():
    prepared = candidate_session('0.5.23')[2]
    _, summary = parse_recording(wire(packets(prepared)), prepared)
    summary['physical_process_binding_verified'] = True
    role = {'summary': summary, 'sha256': 'a'*64}
    empty = deepcopy(role)
    empty['sha256'] = 'b'*64
    empty['summary'].update(calls=[], gaps=['initialization_call_pair_unobserved'])
    return role, empty


@pytest.mark.parametrize('case,status', [
    ('role', 'other_source_bound_role_observed_without_calls'),
    ('unknown', 'source_bound_without_calls_role_unverified'),
    ('source', 'source_or_code_rejected'),
    ('install', 'observer_installation_failed'),
    ('physical', 'physical_process_unverified'),
    ('absent', 'no_source_binding_or_role_observed')])
def test_empty_record_classification_requires_exact_source_bound_process(case, status):
    role, empty = records()
    if case == 'unknown': role['summary']['context']['start_ticks'] += 1
    if case == 'source': empty['summary']['source_modules_rejected'] = ['sglang.srt.managers.scheduler']
    if case == 'install': empty['summary']['observer_installations'] = {'sglang.srt.managers.scheduler': False}
    if case == 'physical': empty['summary']['physical_process_binding_verified'] = False
    if case == 'absent':
        empty['summary']['source_modules_observed'] = []
        role['summary']['context']['pid'] += 1
    row, = sglang_reuse_b_process_coverage([empty], [role])
    assert row['coverage_status'] == status
    assert row['original_gaps'] == ['initialization_call_pair_unobserved']
    assert row['may_exclude_from_required_scope'] is row['whole_scope_complete'] is False
    if case == 'role': assert row['role_evidence']


def test_startup_intervals_retain_overlap_and_do_not_sum_as_gpu_or_peak_cost():
    role, _ = records()
    inventory = sglang_reuse_b_stage_inventory([role])
    assert len(inventory['source_bound_stage_intervals']) == 6
    assert all(row['intervals_can_overlap'] and not row['stage_peak_resources_verified']
               and not row['gpu_completion_verified'] for row in inventory['source_bound_stage_intervals'])


def test_supply_reader_keeps_private_readers_separate_and_unchanged():
    source = supply.sglang_reuse_b_context_reader(
        'import json\nx=1\nprint(json.dumps({"schema":"EXAMPLE-supply"}))',
        'import json\nassert "x" not in globals()\nprint(json.dumps({"schema":"EXAMPLE-startup"}))')
    sink = io.StringIO()
    with redirect_stdout(sink): exec(compile(source, '<EXAMPLE-reader>', 'exec'), {})
    result = json.loads(sink.getvalue())
    assert result['schema'] == 'guard-sglang-supply-startup-context/1'
    assert result['supply']['schema'] == 'EXAMPLE-supply'
    assert result['startup']['schema'] == 'EXAMPLE-startup'


@pytest.mark.parametrize('damage', [None, 'foreign-context', 'bad-startup'])
def test_supply_packet_roles_do_not_override_existing_missing_call_gaps(damage):
    prepared = combined('0.5.23', include_initialization=True, include_supply=True)[2]
    startup = packet(prepared, 'stages', 'read')
    context = deepcopy(startup['files'][0]['context_before'])
    if damage == 'foreign-context': context['pid'] += 1
    raw = recording(prepared, 'sup12', context, calls_observed=False)
    observed = deepcopy(startup)
    selected = prepared['supply']['sup12']
    observed.update(schema=supply.SCHEMA, action='seal', session=selected['session'],
        settings_sha256=selected['assets']['sup12-supply-settings.json']['sha256'])
    row = observed['files'][0]
    row.update(name=f"pid-{context['pid']}-{context['start_ticks']}.jsonl", wire_b64=base64.b64encode(raw).decode(),
        bytes=len(raw), sha256=sha256_hex(raw), context_before=context, context_after=deepcopy(context))
    row['identity'][4] = len(raw)
    if damage == 'bad-startup': startup['settings_sha256'] = '0'*64
    result = supply.parse_packet({'schema': 'guard-sglang-supply-startup-context/1',
        'supply': observed, 'startup': startup}, prepared, slot='sup12', action='seal')
    assert 'supply_call_pair_unobserved' in result['gaps']
    coverage, = result['process_coverage']
    assert bool(coverage['role_evidence']) is (damage is None)
    assert coverage['may_exclude_from_required_scope'] is False
    if damage == 'bad-startup': assert 'supply_startup_role_context_unavailable' in result['gaps']
