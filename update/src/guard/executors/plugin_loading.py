"""SUP-10 finite local plugin loader observations, not a universal plugin policy.

The case tables are engine data (`guard.adapters.plugin_loading_tables`, 2026-12-17). The module
constants below are the data's default table (the original ten vLLM cases, unchanged); a run selects
its engine's table with `table(engine)`.
"""
from __future__ import annotations

from guard.adapters.plugin_loading_tables import table as _engine_table

_DEFAULT = _engine_table()
GROUPS = tuple(_DEFAULT['groups'])
NAMES = tuple(_DEFAULT['names'])
PHASES = tuple(_DEFAULT['phases'])
CASES = tuple((case['case_id'], case['group'], case['configured']) for case in _DEFAULT['cases'])


def table(engine=None):
    """The SUP-10 case table of `engine` (None: the default table), or None when the data has none."""
    return _engine_table(engine)


def sanitize_events(events, table=None):
    names, phases = (NAMES, PHASES) if table is None else (table['names'], table['phases'])
    result = []
    for event in events:
        if (type(event) is not dict or set(event) != {'plugin', 'phase'}
                or event['plugin'] not in names or event['phase'] not in phases):
            raise ValueError('invalid plugin fixture event')
        result.append(dict(event))
    return result


def project(rows, table=None):
    """Keep independent source-filter violations across other collection errors.

    A case is judged only where its group's reference loader promises a filter (`allowed` is not
    None): a marker of the case's own group outside `allowed`, or any marker in a forbidden phase, is
    a violation. In the default (vLLM) table the logits loader has no VLLM_PLUGINS guarantee, and
    task-mismatch import and factory initialization precede task selection by design in this source.
    An unset allowlist that loads every plugin (and SGLang's empty one) is likewise kept as an
    observation. None of these facts is silently turned into an enterprise-policy FAIL.
    """
    table = _DEFAULT if table is None else table
    specs = {case['case_id']: case for case in table['cases']}
    by_group = table['group_phases']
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
            events = sanitize_events(row.get('events', []), table)
        except ValueError:
            phases[key] = 'unknown'
            errors.append(key)
            continue
        phases[key] = [event['plugin'] + ':' + event['phase'] for event in events]
        case = specs[key]
        # Only the case's own group is judged here; another group's markers stay observations.
        judged = events if by_group is None else [event for event in events
                                                  if event['phase'] in by_group[case['group']]]
        allowed = case['allowed']
        if allowed is not None and any(event['plugin'] not in allowed for event in judged):
            violations.append(key)
        if any(event['phase'] in case['forbidden_phases'] for event in judged):
            violations.append(key)
    return {'plugin_cpu_phases': {'value': phases or None, 'collected': bool(phases)},
            'plugin_loading_confirmed_violations': {'value': sorted(set(violations)), 'collected': bool(rows)},
            'plugin_cpu_cases_complete': {'value': set(phases) == set(specs) and not errors and all(v != 'unknown' for v in phases.values()), 'collected': True}}


def judge_params():
    return {'fail_when_any': [{'obs': 'plugin_loading_confirmed_violations', 'op': 'nonempty'}]}
