"""Closed row contract of the REQ-12 output delivery member (`vllm_output_delivery_sensor`).

Session nonces and ASGI context fingerprints only; no request ID, text or output value. The
/37·/38 recording parser (`executors.lifecycle_capture`) calls `validate_row` for every
OUTPUT_DELIVERY row.
"""
from __future__ import annotations

import re

from . import vllm_output_delivery_sensor as sensor

FIELDS = frozenset({'schema', 'point', 'phase', 'call_sha256', 'asgi_request_sha256', 'asgi_invocation_sha256',
                    'asgi_context_live', 'collector_sha256', 'state_sha256', 'output_sha256',
                    'stored_output_sha256', 'output_present', 'sample_complete', 'bound_reached', 'observer_runtime'})
NONCES = ('asgi_request_sha256', 'asgi_invocation_sha256', 'collector_sha256', 'state_sha256',
          'output_sha256', 'stored_output_sha256')
WORDS = frozenset({sensor.EVENT, sensor.SCHEMA, *sensor.POINTS, *sensor.PHASES, *sensor.RUNTIMES})
# Phases each point writes (the member writes no CALL row except for the bracketed add_request).
POINT_PHASES = {'OutputProcessor.add_request': frozenset({'CALL', 'RETURN', 'RAISE'}),
                'RequestState.make_request_output': frozenset({'RETURN'}),
                'RequestOutputCollector.put': frozenset({'RETURN', 'RAISE'}),
                'RequestOutputCollector.get': frozenset({'RETURN'}),
                'RequestOutputCollector.get_nowait': frozenset({'RETURN'})}


def fingerprint(value):
    return type(value) is str and re.fullmatch('[0-9a-f]{64}', value) is not None


def validate_row(value):
    if (type(value) is not dict or set(value) != FIELDS or value['schema'] != sensor.SCHEMA
            or value['point'] not in POINT_PHASES or value['phase'] not in POINT_PHASES[value['point']]
            or not fingerprint(value['call_sha256']) or value['observer_runtime'] not in sensor.RUNTIMES):
        raise ValueError('OUTPUT_DELIVERY_ROW_INVALID')
    if (any(value[key] is not None and not fingerprint(value[key]) for key in NONCES)
            or any(type(value[key]) is not bool for key in ('asgi_context_live', 'output_present', 'sample_complete', 'bound_reached'))
            or value['asgi_context_live'] and not fingerprint(value['asgi_invocation_sha256'])):
        raise ValueError('OUTPUT_DELIVERY_BINDING_INVALID')
    if value['bound_reached'] and value['sample_complete']:
        # The row reaching the member cap is always an unavailable sample.
        raise ValueError('OUTPUT_DELIVERY_PHASE_INVALID')
    if not value['sample_complete']:
        # An unavailable sample names nothing; the consumer refuses its recording.
        if (any(value[key] is not None for key in NONCES) or value['asgi_context_live']
                or value['output_present']):
            raise ValueError('OUTPUT_DELIVERY_PHASE_INVALID')
        return value
    point, phase = value['point'], value['phase']
    carries_output = point != 'OutputProcessor.add_request'
    if (value['output_present'] is not carries_output
            or (value['output_sha256'] is None) is carries_output
            or (value['stored_output_sha256'] is not None) is not (point == 'RequestOutputCollector.put'
                                                                  and phase == 'RETURN')
            or (value['state_sha256'] is not None) is not (point == 'RequestState.make_request_output'
                                                          or point == 'OutputProcessor.add_request'
                                                          and phase == 'RETURN')
            or point != 'RequestState.make_request_output' and point != 'OutputProcessor.add_request'
            and value['collector_sha256'] is None):
        raise ValueError('OUTPUT_DELIVERY_PHASE_INVALID')
    return value
