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


def collect_protected(*, gateway_path, gateway_sha256, feed_path, feed_sha256, receipt_path, receipt_sha256,
            expected, producer_sha256, target_sha256, source_session, reader_gid,
            gateway_owner_uid, receipt_owner_uid):
    """Use the unmodified Runtime protected reader and document validator.

    Owner UIDs/GID are explicit approved deployment inputs, never learned from
    the selected files. The host feed keeps Runtime's default owner UID 0.
    This requires the existing optional sibling Runtime package, not an engine.
    """
    from ..runtime_records import project_attempt
    from guard.runtime.bounded import strict_json
    pins = (gateway_sha256, feed_sha256, receipt_sha256, producer_sha256, target_sha256)
    if (any(type(p) is not str or not re.fullmatch('[0-9a-f]{64}', p) for p in pins)
            or any(type(n) is not int or n < 0 for n in (reader_gid, gateway_owner_uid, receipt_owner_uid))
            or type(source_session) is not str or not re.fullmatch('[0-9a-f]{32}', source_session)):
        raise ValueError('NATIVE_DELIVERY_APPROVED_PINS_REQUIRED')
    try:
        from serving_runtime.observation import native_receipts as runtime
    except ModuleNotFoundError:
        raise RuntimeError('NATIVE_DELIVERY_RUNTIME_READER_REQUIRED') from None
    # Do not replace this with a permissive cross-platform file reader.
    feed_raw = runtime.read_protected(feed_path, reader_gid)
    gateway_raw = runtime.read_protected(gateway_path, reader_gid, owner_uid=gateway_owner_uid)
    receipt_raw = runtime.read_protected(receipt_path, reader_gid, owner_uid=receipt_owner_uid)
    for raw, pin in ((feed_raw, feed_sha256), (gateway_raw, gateway_sha256), (receipt_raw, receipt_sha256)):
        if sha256_hex(raw) != pin:
            raise ValueError('NATIVE_DELIVERY_ORIGINAL_PIN_MISMATCH')
    if not gateway_raw.endswith(b'\n') or not receipt_raw.endswith(b'\n'):
        raise ValueError('NATIVE_DELIVERY_JOURNAL_INCOMPLETE')
    attempt = project_attempt(gateway_raw, expected=expected)
    if attempt['same_gateway_attempt_correlated'] is not True:
        raise ValueError('NATIVE_DELIVERY_ORDINARY_ATTEMPT_UNAVAILABLE')
    source = strict_json(feed_raw, limit=runtime.LIMIT)
    validator = runtime.NativeReceiptFeed(feed_path, reader_gid=reader_gid, producer_source_sha256=producer_sha256)
    validator._validate_document(source)
    entries = [e for e in source['entries'] if sha256_hex(e['request_id'].encode()) == expected['request_sha256']]
    if len(entries) != 1:
        raise ValueError('NATIVE_DELIVERY_SOURCE_ENTRY_NOT_UNIQUE')
    rows = [strict_json(line, limit=runtime.LIMIT) for line in gateway_raw[:-1].split(b'\n') if line.strip()]
    selected = runtime.select_request(rows, entries[0]['request_id'])
    received = []
    for line in receipt_raw[:-1].split(b'\n'):
        if not line.strip(): continue
        row = strict_json(line, limit=runtime.LIMIT)
        if type(row) is not dict:
            raise ValueError('NATIVE_DELIVERY_RECEIVER_ROW_INVALID')
        if row.get('kind') == 'source_qualified_native_receipt' and row.get('request_id') == entries[0]['request_id']:
            validator._validate_document(row.get('native_feed_document'))
        received.append((row, sha256_hex(line)))
    matched = project_delivery(source, received, selected, request_sha256=expected['request_sha256'],
        producer_sha256=producer_sha256, target_sha256=target_sha256, source_session=source_session)
    return {'schema': 'guard-protected-runtime-native-delivery-review/1', 'attempt': attempt, 'delivery': matched,
        'original_sha256': {'gateway': gateway_sha256, 'sender_feed': feed_sha256, 'receiver_journal': receipt_sha256},
        'protected_reader': 'Runtime.read_protected; unchanged owner/GID/mode/identity checks',
        'whole_scope_complete': False}

