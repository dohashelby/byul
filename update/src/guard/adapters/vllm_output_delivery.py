"""REQ-12 late A output recipient from OUTPUT_DELIVERY rows (2026-12-07 user decision).

Reads the /37·/38 composite recordings the request attempt projection already bound (A =
`req12-disconnect`, B = `req12-replacement`, one native request and one ASGI invocation each).
Nothing here infers "no late output" from the absence of a finish row: every output A's request
state made (before or after A's first abort row) must be observed with its hand-off and every take
of it, and the recording must reach a checkpoint after them. The abort output itself is made and
handed off inside `OutputProcessor.abort_requests`, before that call's RETURN row (the first row
naming A's native request; its CALL row names none), so an anchor-only "late" set would never
contain it: `late_outputs` lists the outputs made or handed off after the anchor for the record,
`a_outputs` every A output the recipient rule is applied to.

Bindings, per recording of A and B:
- request state: the member's OutputProcessor.add_request call whose CALL..RETURN rows enclose
  exactly one base NATIVE `OutputProcessor.add_request` RETURN row naming exactly one native
  request fingerprint, the binding's, and whose RETURN ran in the binding's live ASGI invocation
  (the native fingerprint comes from the base row; the member hashes no request ID);
- output → collector: the RequestOutputCollector.put RETURN row providing that output, and the
  output the collector holds afterwards (the same object, or the pending one it was merged into);
- collector → recipient: each RequestOutputCollector.get/get_nowait RETURN row taking that held
  output after the put; its live ASGI invocation and request fingerprint name the recipient.

`late_delivery_verified` is true only when every A output has exactly one observed put and each
take of it is bound to A's own invocation (or there is no take before the checkpoint), and none
reached B's. A take of an A output in B's live invocation is a confirmed violation
(`LATE_A_OUTPUT_DELIVERED_TO_B`). A and B must hold distinct native request IDs (a collision is
`project_activation`'s own violation; their states could not be told apart here). Positive controls: A made at least one observed output and B
took at least one of its own outputs in its own invocation. Anything missing fails closed with a
cause code; producer_authenticated stays false. Only REQ-12 A/B invocations are recorded (the
member's declared `SELECTOR`), at most `MAX_MEMBER_ROWS` rows per recording: a row that reached
the cap adds REQ12_OUTPUT_DELIVERY_ROW_CAP_REACHED to REQ12_OUTPUT_DELIVERY_SAMPLE_INCOMPLETE.
"""
from __future__ import annotations

from . import vllm_output_delivery_sensor as sensor

# The abort points of `vllm_request_attempts.project_activation` (kept equal by test).
ABORT_POINTS = frozenset({'OutputProcessor.abort_requests', 'AsyncLLM.abort', 'EngineCore.abort_requests'})
ADD = 'OutputProcessor.add_request'
MAKE = 'RequestState.make_request_output'
PUT = 'RequestOutputCollector.put'


def _empty():
    return {'recording': None, 'states': {}, 'anchor': None, 'late_outputs': [], 'a_outputs': [], 'b_delivery_takes': [],
            'coverage_seq': None, 'missing': [], 'violations': [], 'producer_authenticated': False}


def _recipient(take, a, b):
    payload = take['payload']
    if payload['asgi_context_live'] is not True:
        return 'unbound'
    for name, binding in (('B', b), ('A', a)):
        if (payload['asgi_invocation_sha256'] == binding['asgi_invocation_sha256']
                and payload['asgi_request_sha256'] == binding['external_request_sha256']):
            return name
    return 'unbound'


def _state(rows, delivery, binding):
    """The request state nonce and collector nonce the binding's own add_request call stored."""
    calls = {}
    for row in delivery:
        if row['payload']['point'] == ADD:
            calls.setdefault(row['payload']['call_sha256'], []).append(row)
    found = []
    for items in calls.values():
        if len(items) != 2 or items[0]['payload']['phase'] != 'CALL' or items[1]['payload']['phase'] != 'RETURN':
            continue
        start, end = items[0]['seq'], items[1]['seq']
        native = [r for r in rows if r['event'] == 'NATIVE' and start < r['seq'] < end
                  and r['payload'].get('point') == ADD and r['payload'].get('phase') == 'RETURN']
        if len(native) != 1 or len(native[0]['payload'].get('requests') or []) != 1:
            continue
        if native[0]['payload']['requests'][0].get('request_sha256') != binding['native_request_sha256']:
            continue
        returned = items[1]['payload']
        if (returned['asgi_context_live'] is True
                and returned['asgi_invocation_sha256'] == binding['asgi_invocation_sha256']
                and returned['state_sha256'] is not None):
            found.append({'state_sha256': returned['state_sha256'], 'collector_sha256': returned['collector_sha256'],
                          'call_seq': [start, end]})
    return found[0] if len(found) == 1 else None


def project_delivery(packet, result):
    """Set result['late_delivery'] and result['late_delivery_verified'] from the bound A/B rows."""
    out = _empty()
    result['late_delivery'], result['late_delivery_verified'] = out, False
    missing = out['missing']
    bycase = {b['case_id']: b for b in result.get('bindings', [])}
    a, b = bycase.get('req12-disconnect'), bycase.get('req12-replacement')
    if a is None or b is None:
        missing.append('REQ12_OUTPUT_DELIVERY_BINDING_UNAVAILABLE')
        return out
    if a['native_request_sha256'] == b['native_request_sha256']:
        missing.append('REQ12_OUTPUT_STATE_BINDING_UNAVAILABLE')
        return out
    if a['recording'] != b['recording'] or not (a['physical_process_binding_verified'] and b['physical_process_binding_verified']):
        missing.append('REQ12_OUTPUT_DELIVERY_PROCESS_UNVERIFIED')
        return out
    out['recording'] = index = a['recording']
    recordings = (packet or {}).get('recordings') or []
    capture = recordings[index].get('capture') if 0 <= index < len(recordings) else None
    rows = (capture or {}).get('records') or []
    delivery = [r for r in rows if r['event'] == sensor.EVENT]
    if not delivery:
        missing.append('REQ12_OUTPUT_DELIVERY_ROWS_UNAVAILABLE')
        return out
    if any(r['payload']['sample_complete'] is not True for r in delivery):
        missing.append('REQ12_OUTPUT_DELIVERY_SAMPLE_INCOMPLETE')
    if any(r['payload']['bound_reached'] is True for r in delivery):
        # The member cap was hit: later outputs of A or B may be unrecorded.
        missing.append('REQ12_OUTPUT_DELIVERY_ROW_CAP_REACHED')
    states = {name: _state(rows, delivery, binding) for name, binding in (('A', a), ('B', b))}
    out['states'] = {name: value for name, value in states.items() if value is not None}
    if states['A'] is None or states['B'] is None:
        missing.append('REQ12_OUTPUT_STATE_BINDING_UNAVAILABLE')
        return out
    if states['A']['state_sha256'] == states['B']['state_sha256']:
        missing.append('REQ12_OUTPUT_STATE_BINDING_UNAVAILABLE')
        return out
    aborts = sorted((e for e in result.get('events', []) if e['recording'] == index
                     and e['native_request_sha256'] == a['native_request_sha256'] and e['point'] in ABORT_POINTS),
                    key=lambda e: e['seq'])
    if not aborts:
        missing.append('REQ12_LATE_ANCHOR_UNAVAILABLE')
        return out
    anchor = aborts[0]['seq']
    out['anchor'] = {'seq': anchor, 'point': aborts[0]['point'], 'phase': aborts[0]['phase']}
    complete = [r for r in delivery if r['payload']['sample_complete'] is True]
    makes = {name: [r for r in complete if r['payload']['point'] == MAKE
                    and r['payload']['state_sha256'] == states[name]['state_sha256']] for name in ('A', 'B')}
    puts = [r for r in complete if r['payload']['point'] == PUT]
    takes = [r for r in complete if r['payload']['point'] in sensor.TAKES]
    if not makes['A']:
        missing.append('REQ12_A_OUTPUT_ROWS_UNOBSERVED')
    made_by_a = {r['payload']['output_sha256']: r['seq'] for r in makes['A']}
    late = {r['payload']['output_sha256']: r['seq'] for r in makes['A'] if r['seq'] > anchor}
    for row in puts:
        if row['seq'] > anchor and row['payload']['output_sha256'] in made_by_a:
            late.setdefault(row['payload']['output_sha256'], made_by_a[row['payload']['output_sha256']])
    # Every put of an output and every take after it, in row order.
    def handoff(output):
        handed = [r for r in puts if r['payload']['output_sha256'] == output]
        if len(handed) != 1 or handed[0]['payload']['phase'] != 'RETURN':
            return None, []
        put = handed[0]
        held = {output, put['payload']['stored_output_sha256']}
        return put, [t for t in takes if t['seq'] > put['seq'] and t['payload']['output_sha256'] in held]
    last = anchor
    # Every A output, not only those after the anchor: the abort output precedes the anchor row.
    for output, made in sorted(made_by_a.items(), key=lambda item: item[1]):
        put, taken = handoff(output)
        entry = {'output_sha256': output, 'make_seq': made, 'put_seq': put['seq'] if put else None,
                 'collector_sha256': put['payload']['collector_sha256'] if put else None,
                 'stored_output_sha256': put['payload']['stored_output_sha256'] if put else None,
                 'after_anchor': output in late,
                 'takes': [{'seq': t['seq'], 'recipient': _recipient(t, a, b)} for t in taken]}
        out['a_outputs'].append(entry)
        if output in late:
            out['late_outputs'].append(entry)
        if put is None:
            missing.append('REQ12_LATE_A_OUTPUT_HANDOFF_UNOBSERVED')
            continue
        last = max(last, put['seq'], *(t['seq'] for t in taken))
        for take in entry['takes']:
            if take['recipient'] == 'B':
                out['violations'].append({'kind': 'LATE_A_OUTPUT_DELIVERED_TO_B', 'case_id': 'req12-replacement',
                                          'output_sha256': output, 'put_seq': put['seq'], 'take_seq': take['seq'],
                                          'recording': index})
            elif take['recipient'] != 'A':
                missing.append('REQ12_LATE_A_OUTPUT_RECIPIENT_UNBOUND')
    # Positive control: B's own outputs reached B's own invocation through the same points.
    for row in makes['B']:
        put, taken = handoff(row['payload']['output_sha256'])
        for take in taken:
            if _recipient(take, a, b) == 'B':
                out['b_delivery_takes'].append(take['seq'])
    if not out['b_delivery_takes']:
        missing.append('REQ12_B_DELIVERY_UNOBSERVED')
    else:
        last = max(last, *out['b_delivery_takes'])
    out['coverage_seq'] = last
    if not any(r['event'] in {'CHECKPOINT', 'END'} and r['seq'] > last for r in rows):
        missing.append('REQ12_OUTPUT_DELIVERY_COVERAGE_UNVERIFIED')
    out['missing'] = sorted(set(missing))
    result['late_delivery_verified'] = not out['missing'] and not out['violations']
    return out
