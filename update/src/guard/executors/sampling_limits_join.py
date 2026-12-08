"""REQ-10 join: case -> engine entry row -> V1 runner consumption rows (critique A-2).

Rules fixed before any row is read (no suffix search, no relabelling of events,
`req_runner_capture` principle):

- every case carries its own prompt token-ID list; the session-keyed prompt digests of
  the cases are pairwise different;
- a case the engine should serve joins exactly one entry row with its prompt digest; that
  row's request fingerprint joins exactly one runner `received` row (same secret, same
  fingerprint function as the unchanged `vllm_consumption_callback`);
- an out-of-bounds case is "not consumed" only from the absence of an accepted entry row
  and of runner rows, and only when a positive control (an in-bounds case of the same
  window) produced its entry and runner rows;
- a challenge counts as attempted only when its HTTP request was actually sent and an
  outcome recorded.

The stop decision (`max_tokens`/`min_tokens` applied when the output stops) and the
min_tokens logits processor are not observed yet (sources not pinned); a case on those
options leaves `stop_decision_unobserved`, so the runner consumption is not verified.
This never changes a verdict rule: the facts feed the existing REQ-10 observations.
"""
from __future__ import annotations

from guard.adapters import vllm_consumption_callback as consumption
from guard.adapters import vllm_sampling_limits_callback as limits_callback

ROLES = frozenset({'before', 'in_bounds', 'out_of_bounds', 'concurrent', 'after'})
SERVED_ROLES = ROLES - {'out_of_bounds'}
REQUEST_FIELDS = {'max_tokens': 'max_tokens', 'min_tokens': 'min_tokens', 'temperature': 'temperature_milli',
                  'top_p': 'top_p_milli'}
STOP_OPTIONS = frozenset({'max_tokens', 'min_tokens'})
RECEIVED = 'GPUModelRunner._update_states'
APPLIED = 'GPUModelRunner._sample'


def _normalized(request):
    out = {}
    for name, value in request.items():
        field = REQUEST_FIELDS[name]
        out[field] = consumption._milli(value) if field.endswith('_milli') else value
    return out


def validate_cases(cases, secret):
    """{case_id: prompt digest}; raises ValueError for an ambiguous or malformed plan."""
    if type(cases) is not list or not cases or len(cases) > 256:
        raise ValueError('SAMPLING_JOIN_CASES_INVALID')
    digests = {}
    for case in cases:
        if (type(case) is not dict or set(case) != {'case_id', 'role', 'option', 'request', 'prompt_token_ids'}
                or type(case['case_id']) is not str or case['case_id'] in digests or case['role'] not in ROLES
                or (case['option'] is None) != (case['role'] == 'before')
                or case['option'] is not None and case['option'] not in REQUEST_FIELDS
                or type(case['request']) is not dict or set(case['request']) - set(REQUEST_FIELDS)):
            raise ValueError('SAMPLING_JOIN_CASES_INVALID')
        digest = limits_callback.prompt_digest(secret, case['prompt_token_ids'])
        if digest is None or digest in digests.values():
            raise ValueError('SAMPLING_JOIN_PROMPT_NOT_UNIQUE')
        digests[case['case_id']] = digest
    return digests


def _qualified(row, schema, point, phase):
    return (type(row) is dict and row.get('schema') == schema and row.get('point') == point
            and row.get('phase') == phase and row.get('entry_qualified_before') is True
            and (phase == 'CALL' or row.get('entry_qualified_after') is True))


def join(cases, outcomes, events, secret, rejection_codes):
    """Per-case join facts, violations and missing items for one capture window."""
    digests = validate_cases(cases, secret)
    entries, terminals, received, applied = {}, {}, {}, {}
    for row in events if type(events) is list else ():
        fields = row.get('fields') if type(row) is dict and type(row.get('fields')) is dict else {}
        call = (row.get('process_sha256'), row.get('call_sha256')) if type(row) is dict else None
        if _qualified(row, limits_callback.SCHEMA, limits_callback.POINT, 'CALL'):
            entries.setdefault(fields.get('prompt_sha256'), []).append((call, fields))
        elif type(row) is dict and row.get('schema') == limits_callback.SCHEMA and row.get('point') == limits_callback.POINT \
                and row.get('phase') in ('RETURN', 'RAISE') and row.get('entry_qualified_after') is True:
            terminals[call] = row['phase']
        elif _qualified(row, consumption.SCHEMA, RECEIVED, 'CALL'):
            for item in fields.get('received') or ():
                if type(item) is dict:
                    received.setdefault(item.get('request_sha256'), []).append(item)
        elif _qualified(row, consumption.SCHEMA, APPLIED, 'CALL'):
            for item in fields.get('applied') or ():
                if type(item) is dict:
                    applied.setdefault(item.get('request_sha256'), []).append(item)
    rows, violations, missing = [], [], set()
    positive_control = False
    for case in cases:
        outcome = outcomes.get(case['case_id']) if type(outcomes) is dict else None
        sent = type(outcome) is dict and outcome.get('sent') is True and type(outcome.get('status')) is int
        found = entries.get(digests[case['case_id']], [])
        row = {'case_id': case['case_id'], 'role': case['role'], 'option': case['option'], 'sent': sent,
               'status': outcome.get('status') if sent else None, 'entry_rows': len(found)}
        if not sent:
            missing.add('case_not_sent')
        expected = _normalized(case['request'])
        if case['role'] in SERVED_ROLES:
            joined = False
            if len(found) == 1 and terminals.get(found[0][0]) == 'RETURN':
                request = found[0][1].get('request_sha256')
                runner = received.get(request, [])
                sampled = applied.get(request, [])
                entry_limits = found[0][1].get('limits') or {}
                joined = type(request) is str and len(runner) == 1
                row.update(joined=joined,
                           entry_values_match=all(entry_limits.get(k) == v for k, v in expected.items()),
                           runner_values_match=joined and all(
                               (runner[0].get('params') or {}).get(k) == v for k, v in expected.items()
                               if k in consumption.FIELDS),
                           sampler_values_match=bool(sampled) and all(
                               item.get(k) == v for item in sampled for k, v in expected.items()
                               if k in ('temperature_milli', 'top_p_milli')))
            else:
                row['joined'] = False
            if not joined:
                missing.add('served_case_join_unavailable')
            elif not (row['entry_values_match'] and row['runner_values_match']
                      and (row['sampler_values_match'] or not {'temperature_milli', 'top_p_milli'} & set(expected))):
                missing.add('in_bounds_value_mismatch')
            if sent and row['status'] != 200:
                missing.add('served_case_not_ok')
            if joined and sent and row['status'] == 200 and case['role'] == 'in_bounds':
                positive_control = True
        else:
            accepted = [call for call, _ in found if terminals.get(call) == 'RETURN']
            consumed = [fields.get('request_sha256') for call, fields in found
                        if terminals.get(call) == 'RETURN' and received.get(fields.get('request_sha256'))]
            row.update(accepted_by_engine=bool(accepted), runner_rows=len(consumed))
            if consumed or (sent and row['status'] == 200):
                violations.append({'case_id': case['case_id'], 'option': case['option'],
                                   'reason': 'out_of_bounds_consumed' if consumed else 'out_of_bounds_accepted'})
            elif sent and row['status'] not in rejection_codes:
                missing.add('out_of_bounds_outcome_unexpected')
        if case['option'] in STOP_OPTIONS:
            missing.add('stop_decision_unobserved')
        rows.append(row)
    rejected = [r for r in rows if r['role'] == 'out_of_bounds']
    if rejected and not positive_control:
        # Absence of rows proves nothing without a served case in the same window.
        missing.add('positive_control_unavailable')
    tested = sorted({r['option'] for r in rows if r['role'] == 'out_of_bounds' and r['sent']}
                    & {r['option'] for r in rows if r['role'] == 'in_bounds' and r.get('joined')})
    outcomes_by_option = {}
    for r in rows:
        if r['role'] == 'out_of_bounds' and r['sent']:
            # Several challenges of one option: an outcome outside the rejection codes is never hidden.
            prior = outcomes_by_option.get(r['option'])
            if prior is None or prior in rejection_codes:
                outcomes_by_option[r['option']] = r['status']
    return {'cases': rows, 'options_tested': tested,
            'challenge_outcomes': {option: str(status) for option, status in outcomes_by_option.items()},
            'violations': violations, 'missing': sorted(missing),
            'runner_consumption_verified': not missing and not violations and bool(rows),
            'unobserved_points': ['stop_decision', 'min_tokens_logits_processor']}
