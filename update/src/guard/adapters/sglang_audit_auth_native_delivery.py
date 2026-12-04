"""Match an existing native feed entry to its persisted Runtime receipt copy.

The Runtime reader/validator must run first. This projection compares original
content and request context; it grants neither sender nor handler authenticity.
"""
from copy import deepcopy
import re

from guard.models import canonical_json, sha256_hex

_HASH = re.compile('[0-9a-f]{64}')


def _request_context(value):
    value = deepcopy(value)
    context = value.get('context') if type(value) is dict else None
    if type(context) is dict and type(context.get('policy')) is dict:
        # The exact legacy normalization used by NativeReceiptFeed.lookup.
        context['policy'].setdefault('schema_version', None)
    return value


def project_delivery(source, receiver_rows, selected_request, *, request_sha256,
                     producer_sha256, target_sha256, source_session):
    if (type(source) is not dict or source.get('schema') != 'byul-runtime-native-receipt-feed/1'
            or source.get('producer_source_sha256') != producer_sha256
            or source.get('producer_authenticated') is not False
            or type(source.get('entries')) is not list or len(source['entries']) > 100
            or any(type(pin) is not str or not _HASH.fullmatch(pin)
                   for pin in (request_sha256, producer_sha256, target_sha256))
            or type(receiver_rows) is not list or len(receiver_rows) > 4096):
        raise ValueError('NATIVE_DELIVERY_INPUT_INVALID')
    entries = [r for r in source['entries'] if type(r) is dict and type(r.get('request_id')) is str
               and sha256_hex(r['request_id'].encode()) == request_sha256]
    if len(entries) != 1:
        raise ValueError('NATIVE_DELIVERY_SOURCE_ENTRY_NOT_UNIQUE')
    entry, = entries
    proof, capture = entry.get('projection'), entry.get('source_capture')
    if (type(proof) is not dict or type(capture) is not dict
            or capture.get('target_sha256') != target_sha256 or capture.get('session') != source_session
            or canonical_json(_request_context(proof.get('request'))) != canonical_json(_request_context(selected_request))
            or proof.get('runtime_native_binding', {}).get('state') != 'bound'
            or proof.get('native_projection', {}).get('binding_observed') is not True
            or entry.get('selected_external_request_sha256') != request_sha256):
        raise ValueError('NATIVE_DELIVERY_GATEWAY_CONTEXT_MISMATCH')
    expected_doc = {**source, 'entries': [entry]}
    matches = []
    for row, line_sha256 in receiver_rows:
        if (row.get('kind') != 'source_qualified_native_receipt' or row.get('request_id') != entry['request_id']):
            continue
        document = row.get('native_feed_document')
        if (type(document) is not dict or type(document.get('entries')) is not list
                or len(document['entries']) != 1):
            raise ValueError('NATIVE_DELIVERY_RECEIVER_DOCUMENT_INVALID')
        candidate, = document['entries']
        if candidate.get('entry_sha256') != entry.get('entry_sha256'):
            continue
        if (canonical_json(document) != canonical_json(expected_doc)
                or row.get('received_at') != source.get('generated_at')
                or row.get('run_id') != selected_request.get('context', {}).get('run_id')):
            raise ValueError('NATIVE_DELIVERY_RECEIVER_COPY_MISMATCH')
        matches.append(line_sha256)
    if len(matches) != 1:
        raise ValueError('NATIVE_DELIVERY_RECEIVER_COPY_NOT_UNIQUE')
    return {'schema': 'guard-sglang-native-delivery-original-match/1',
        'same_native_entry_in_sender_and_receiver': True, 'request_sha256': request_sha256,
        'entry_sha256': entry['entry_sha256'], 'projection_sha256': entry['projection_sha256'],
        'native_source_capture_sha256': capture['sha256'], 'target_sha256': target_sha256,
        'source_session_sha256': sha256_hex(source_session.encode()),
        'receiver_line_sha256': matches[0], 'request_context_sha256': sha256_hex(canonical_json(selected_request)),
        'source_reported_data_origin': source.get('source_data_origin'),
        'received_at_copied_from_source_generated_at': True, 'independent_arrival_time_verified': False,
        'producer_authenticated': False, 'sender_authenticated': False,
        'handler_execution_verified': False, 'whole_scope_complete': False,
        'gaps': ['independent_receiver_clock_missing', 'writer_process_binding_missing',
                 'native_capture_original_bytes_not_read', 'model_handler_invocation_not_proven']}
