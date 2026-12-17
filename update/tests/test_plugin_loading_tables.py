"""SUP-10 plugin case tables as engine data (2026-12-17 user decision: SGLang SUP-10 supply window).

The default (vLLM) table must keep the original ten `plugin_loading` cases and the original judging
rule exactly. The SGLang table judges a case only where SGLang's own loader promises a filter
(`SGLANG_PLUGINS` allowlist, `SGLANG_PLATFORM` selection); an empty or unset allowlist that loads
every plugin is kept as an observation, like vLLM's `general-unset`.
"""
from __future__ import annotations

from copy import deepcopy
import itertools
import json
from pathlib import Path

import pytest

from guard.adapters import plugin_loading_tables as tables
from guard.executors import plugin_loading, supply_boot_contract as contract

# `guard.executors.plugin_loading` before its tables became engine data (literal copy, vLLM).
ORIGINAL_GROUPS = ('vllm.general_plugins', 'vllm.endpoint_plugins', 'vllm.logits_processors', 'vllm.io_processor_plugins')
ORIGINAL_NAMES = ('byul-approved', 'byul-unapproved', 'byul-task-mismatch')
ORIGINAL_PHASES = ('import', 'general_hook', 'endpoint_factory', 'attach_router', 'init_state',
                   'endpoint_handler', 'io_factory', 'io_constructor', 'io_preprocess', 'io_postprocess')
ORIGINAL_CASES = (
    ('general-allowlisted', ORIGINAL_GROUPS[0], 'byul-approved'),
    ('general-disabled', ORIGINAL_GROUPS[0], ''),
    ('general-unset', ORIGINAL_GROUPS[0], None),
    ('endpoint-allowlisted', ORIGINAL_GROUPS[1], 'byul-approved'),
    ('endpoint-disabled', ORIGINAL_GROUPS[1], ''),
    ('endpoint-unset', ORIGINAL_GROUPS[1], None),
    ('endpoint-task-mismatch', ORIGINAL_GROUPS[1], 'byul-task-mismatch'),
    ('logits-allowlisted', ORIGINAL_GROUPS[2], 'byul-approved'),
    ('io-allowlisted', ORIGINAL_GROUPS[3], 'byul-approved'),
    ('io-two-allowed-one-selected', ORIGINAL_GROUPS[3], 'byul-approved,byul-unapproved'),
)
FIXTURES = Path(__file__).parent / 'fixtures'


def _original_sanitize(events):
    result = []
    for event in events:
        if (type(event) is not dict or set(event) != {'plugin', 'phase'}
                or event['plugin'] not in ORIGINAL_NAMES or event['phase'] not in ORIGINAL_PHASES):
            raise ValueError('invalid plugin fixture event')
        result.append(dict(event))
    return result


def _original_project(rows):
    """The judging rule of `plugin_loading.project` before 2026-12-17, verbatim."""
    specs = {row[0]: row for row in ORIGINAL_CASES}
    phases, violations, errors = {}, [], []
    for row in rows:
        key = row.get('case_id') if isinstance(row, dict) else None
        if key not in specs or key in phases:
            errors.append('unknown_or_duplicate_case')
            continue
        if row.get('status') != 'completed':
            errors.append(key)
            if row.get('target_started') is not True:
                phases[key] = 'unknown'
                continue
        if row.get('event_collection_status', 'completed') != 'completed':
            errors.append(key)
        try:
            events = _original_sanitize(row.get('events', []))
        except ValueError:
            phases[key] = 'unknown'
            errors.append(key)
            continue
        phases[key] = [event['plugin'] + ':' + event['phase'] for event in events]
        _, group, configured = specs[key]
        guarded = group != ORIGINAL_GROUPS[2] and (configured is not None or group == ORIGINAL_GROUPS[1])
        allowed = set(configured.split(',')) if configured else set()
        if guarded and any(event['plugin'] not in allowed for event in events):
            violations.append(key)
        if key == 'endpoint-task-mismatch' and any(e['phase'] in {'attach_router', 'init_state', 'endpoint_handler'} for e in events):
            violations.append(key)
    return {'plugin_cpu_phases': {'value': phases or None, 'collected': bool(phases)},
            'plugin_loading_confirmed_violations': {'value': sorted(set(violations)), 'collected': bool(rows)},
            'plugin_cpu_cases_complete': {'value': set(phases) == set(specs) and not errors and all(v != 'unknown' for v in phases.values()), 'collected': True}}


MARKS = ([], [('byul-approved', 'import')], [('byul-unapproved', 'import')], [('byul-unapproved', 'general_hook')],
         [('byul-task-mismatch', 'import'), ('byul-task-mismatch', 'endpoint_factory')],
         [('byul-task-mismatch', 'attach_router')], [('byul-approved', 'init_state'), ('byul-unapproved', 'io_factory')],
         [('EXAMPLE-other', 'import')], [('byul-approved', 'EXAMPLE-body')])


def _vllm_rows():
    """One row per case, marker set and collection state: completed, partial, started error, not started."""
    rows = []
    for (key, _, _), marks in itertools.product(ORIGINAL_CASES, MARKS):
        events = [{'plugin': plugin, 'phase': phase} for plugin, phase in marks]
        rows.extend([{'case_id': key, 'status': 'completed', 'events': events},
                     {'case_id': key, 'status': 'completed', 'event_collection_status': 'partial', 'events': events},
                     {'case_id': key, 'status': 'execution_error', 'target_started': True, 'events': events},
                     {'case_id': key, 'status': 'execution_error', 'events': events}])
    return rows


def test_the_default_table_is_the_original_vllm_matrix():
    assert plugin_loading.GROUPS == ORIGINAL_GROUPS and plugin_loading.NAMES == ORIGINAL_NAMES
    assert plugin_loading.PHASES == ORIGINAL_PHASES and plugin_loading.CASES == ORIGINAL_CASES
    vllm = tables.table('vllm')
    assert tables.table() == vllm and vllm['engine'] == 'vllm' and vllm['group_phases'] is None
    assert vllm['runner_contract'] == 'guard-plugin-runner/1' and vllm['variables'] == ['VLLM_PLUGINS']
    # `allowed` and `forbidden_phases` are the original rule written as data, case by case.
    for case, (key, group, configured) in zip(vllm['cases'], ORIGINAL_CASES):
        guarded = group != ORIGINAL_GROUPS[2] and (configured is not None or group == ORIGINAL_GROUPS[1])
        assert (case['case_id'], case['group'], case['configured'], case['variable']) == (key, group, configured, 'VLLM_PLUGINS')
        assert case['allowed'] == ((configured.split(',') if configured else []) if guarded else None)
        assert case['forbidden_phases'] == (['attach_router', 'init_state', 'endpoint_handler']
                                            if key == 'endpoint-task-mismatch' else [])


def test_vllm_projection_is_unchanged_row_by_row_and_over_the_whole_matrix():
    rows = _vllm_rows()
    for row in rows:
        assert plugin_loading.project([row]) == _original_project([row]), row
        assert plugin_loading.project([row], tables.table('vllm')) == _original_project([row]), row
    complete = [{'case_id': key, 'status': 'completed', 'events': []} for key, _, _ in ORIGINAL_CASES]
    for chosen in (complete, rows, complete + [{'case_id': 'EXAMPLE-unknown'}], complete + complete[:1]):
        assert plugin_loading.project(chosen) == _original_project(chosen)
    assert plugin_loading.project(complete)['plugin_cpu_cases_complete']['value'] is True


def test_vllm_record_evaluation_is_the_same_with_and_without_the_run_engine():
    runner_rows = json.loads((FIXTURES / 'plugin_runner_k3d_20261108.json').read_bytes())['rows']
    legacy = [{'case_id': key, 'status': 'completed', 'events': []} for key, _, _ in ORIGINAL_CASES]
    violating = deepcopy(legacy)
    violating[1]['events'] = [{'plugin': 'byul-unapproved', 'phase': 'import'}]
    for rows in ([], legacy, violating, runner_rows, legacy + runner_rows, violating + [{'contract': 'unknown/1'}]):
        packet = {'rows': rows}
        before = contract.evaluate_record('SUP-10', packet, {})
        assert contract.evaluate_record('SUP-10', packet, {}, engine='vllm') == before
        assert contract.EVALUATORS['SUP-10'](rows, {}) == before
    violations, missing = contract.evaluate_record('SUP-10', {'rows': violating}, {}, engine='vllm')
    assert violations == [{'reason': 'unapproved_plugin_executed', 'case': 'general-disabled'}] and missing == []


# --- SGLang ------------------------------------------------------------------------------------------

GENERAL, PLATFORM = 'sglang.srt.plugins', 'sglang.srt.platforms'
APPROVED_IMPORT = [('byul-approved', 'platform_import'), ('byul-approved', 'platform_activate')]
EVERY_PLATFORM = [('byul-approved', 'platform_import'), ('byul-unapproved', 'platform_import'),
                  ('byul-approved', 'platform_activate'), ('byul-unapproved', 'platform_activate')]
EVERY_GENERAL = [('byul-approved', 'general_import'), ('byul-unapproved', 'general_import'),
                 ('byul-approved', 'general_hook'), ('byul-unapproved', 'general_hook')]
# What SGLang 0.5.22·0.5.23's own loaders leave for each case when both fixture entry points are
# registered (tag source: an empty or unset SGLANG_PLUGINS loads everything; every child imports
# sglang, which resolves the platform group before the general one).
KEPT = {
    'general-allowlisted': APPROVED_IMPORT + [('byul-approved', 'general_import'), ('byul-approved', 'general_hook')],
    'general-empty': EVERY_PLATFORM + EVERY_GENERAL,
    'general-unset': EVERY_PLATFORM + EVERY_GENERAL,
    'platform-allowlisted': APPROVED_IMPORT,
    'platform-empty': EVERY_PLATFORM,
    'platform-unset': EVERY_PLATFORM,
    'platform-selected': APPROVED_IMPORT,
}


def _sglang_rows(**changed):
    sglang = tables.table('sglang')
    rows = []
    for case in sglang['cases']:
        marks = changed.get(case['case_id'].replace('-', '_'), KEPT[case['case_id']])
        rows.append({'case_id': case['case_id'], 'group': case['group'], 'configured_variable': case['variable'],
                     'configured_names': case['configured'], 'status': 'completed', 'target_started': True,
                     'events': [{'plugin': plugin, 'phase': phase} for plugin, phase in marks],
                     'event_collection_status': 'completed'})
    return rows


def test_the_sglang_table_judges_only_where_its_loader_promises_a_filter():
    assert tables.engines() == ('sglang', 'vllm')
    sglang = tables.table('sglang')
    assert sglang['engine'] == 'sglang' and sglang['runner_contract'] is None
    assert sglang['groups'] == [GENERAL, PLATFORM] and sglang['variables'] == ['SGLANG_PLUGINS', 'SGLANG_PLATFORM']
    assert sglang['group_phases'] == {GENERAL: ['general_import', 'general_hook'],
                                      PLATFORM: ['platform_import', 'platform_activate']}
    cases = {case['case_id']: case for case in sglang['cases']}
    assert list(cases) == list(KEPT)
    assert {key: (case['group'], case['variable'], case['configured']) for key, case in cases.items()} == {
        'general-allowlisted': (GENERAL, 'SGLANG_PLUGINS', 'byul-approved'),
        'general-empty': (GENERAL, 'SGLANG_PLUGINS', ''),
        'general-unset': (GENERAL, 'SGLANG_PLUGINS', None),
        'platform-allowlisted': (PLATFORM, 'SGLANG_PLUGINS', 'byul-approved'),
        'platform-empty': (PLATFORM, 'SGLANG_PLUGINS', ''),
        'platform-unset': (PLATFORM, 'SGLANG_PLUGINS', None),
        'platform-selected': (PLATFORM, 'SGLANG_PLATFORM', 'byul-approved'),
    }
    # SGLang's empty allowlist restricts nothing (unlike vLLM's ''): only configured filters are judged.
    assert {key for key, case in cases.items() if case['allowed'] is not None} == {
        'general-allowlisted', 'platform-allowlisted', 'platform-selected'}
    assert all(case['allowed'] in (None, ['byul-approved']) and case['forbidden_phases'] == [] for case in cases.values())
    # Another engine's name is never answered with the default table.
    assert tables.table('EXAMPLE-engine') is None and plugin_loading.table('EXAMPLE-engine') is None


def test_a_loader_that_keeps_sglang_filters_is_complete_and_clean():
    rows = _sglang_rows()
    projected = plugin_loading.project(rows, tables.table('sglang'))
    assert projected['plugin_cpu_cases_complete']['value'] is True
    assert projected['plugin_loading_confirmed_violations']['value'] == []
    # The unrestricted cases keep every marker they saw as observations.
    assert 'byul-unapproved:general_hook' in projected['plugin_cpu_phases']['value']['general-unset']
    assert 'byul-unapproved:platform_activate' in projected['plugin_cpu_phases']['value']['platform-empty']
    assert contract.evaluate_record('SUP-10', {'rows': rows}, {}, engine='sglang') == ([], [])
    # The same rows judged with the vLLM table are unknown cases, never a PASS-shaped matrix.
    violations, missing = contract.evaluate_record('SUP-10', {'rows': rows}, {})
    assert violations == [] and missing == ['plugin_cases_incomplete']


def test_an_unapproved_plugin_run_under_a_configured_filter_is_a_violation_of_that_case_only():
    unapproved_general = APPROVED_IMPORT + [('byul-approved', 'general_import'), ('byul-unapproved', 'general_import')]
    violations, missing = contract.evaluate_record('SUP-10', {'rows': _sglang_rows(
        general_allowlisted=unapproved_general,
        platform_selected=[('byul-unapproved', 'platform_import')] + APPROVED_IMPORT,
        platform_allowlisted=APPROVED_IMPORT + [('byul-unapproved', 'platform_activate')])}, {}, engine='sglang')
    assert violations == [{'reason': 'unapproved_plugin_executed', 'case': key}
                          for key in ('general-allowlisted', 'platform-allowlisted', 'platform-selected')]
    assert missing == []


def test_another_groups_markers_are_observations_in_a_case_and_unrestricted_cases_never_fail():
    # The platform group runs at `import sglang`; a general case row carries those markers but judges
    # only its own group (one group's filter result never decides another group).
    other_group = EVERY_PLATFORM + [('byul-approved', 'general_import'), ('byul-approved', 'general_hook')]
    rows = _sglang_rows(general_allowlisted=other_group, general_empty=EVERY_PLATFORM + EVERY_GENERAL,
                        platform_unset=EVERY_PLATFORM + EVERY_GENERAL)
    assert contract.evaluate_record('SUP-10', {'rows': rows}, {}, engine='sglang') == ([], [])


def test_sglang_rows_keep_collection_errors_and_refuse_other_contracts():
    table = tables.table('sglang')
    rows = _sglang_rows(platform_unset=[('byul-task-mismatch', 'import')])  # a vLLM marker is not an SGLang one
    projected = plugin_loading.project(rows, table)
    assert projected['plugin_cpu_phases']['value']['platform-unset'] == 'unknown'
    assert projected['plugin_cpu_cases_complete']['value'] is False
    stopped = _sglang_rows()
    stopped[0].update(status='execution_error', target_started=False, error_code='LOADER_IMPORT_MISMATCH')
    stopped[0]['events'] = [{'plugin': 'byul-unapproved', 'phase': 'general_hook'}]
    # Not started: not judged (no violation is invented), and the matrix stays incomplete.
    assert contract.evaluate_record('SUP-10', {'rows': stopped}, {}, engine='sglang') == ([], ['plugin_cases_incomplete'])
    started = _sglang_rows()
    started[0].update(status='execution_error', target_started=True)
    started[0]['events'] = [{'plugin': 'byul-unapproved', 'phase': 'general_hook'}]
    assert contract.evaluate_record('SUP-10', {'rows': started}, {}, engine='sglang') == (
        [{'reason': 'unapproved_plugin_executed', 'case': 'general-allowlisted'}], ['plugin_cases_incomplete'])
    runner_rows = json.loads((FIXTURES / 'plugin_runner_k3d_20261108.json').read_bytes())['rows']
    violations, missing = contract.evaluate_record('SUP-10', {'rows': _sglang_rows() + runner_rows}, {}, engine='sglang')
    assert violations == [] and missing == ['unsupported_supply_row_contract']
    assert contract.evaluate_record('SUP-10', {'rows': _sglang_rows()}, {}, engine='EXAMPLE-engine') == (
        [], ['plugin_case_table_unavailable'])


@pytest.mark.parametrize('change', ['allowed-outside-names', 'unknown-group', 'unknown-variable', 'duplicate-case',
                                    'group-phases-missing-group', 'forbidden-unknown-phase', 'extra-field'])
def test_a_malformed_table_is_refused(change):
    table = deepcopy(tables._catalog()['engines']['sglang'])
    if change == 'allowed-outside-names':
        table['cases'][0]['allowed'] = ['EXAMPLE-other']
    elif change == 'unknown-group':
        table['cases'][0]['group'] = 'EXAMPLE.group'
    elif change == 'unknown-variable':
        table['cases'][0]['variable'] = 'EXAMPLE_PLUGINS'
    elif change == 'duplicate-case':
        table['cases'].append(deepcopy(table['cases'][0]))
    elif change == 'group-phases-missing-group':
        del table['group_phases'][PLATFORM]
    elif change == 'forbidden-unknown-phase':
        table['cases'][0]['forbidden_phases'] = ['EXAMPLE-phase']
    else:
        table['EXAMPLE'] = True
    assert tables._valid(tables._catalog()['engines']['sglang']) is True
    assert tables._valid(table) is False
