"""Read protected existing Runtime originals without changing ownership/modes."""
import argparse
import inspect
import re
from pathlib import Path

from guard.adapters.sglang_audit_auth_native_delivery import project_delivery
from guard.adapters.sglang_audit_auth_runtime_records import project_attempt
from guard.models import canonical_json, sha256_hex
from guard.runtime.bounded import strict_json


def collect(*, gateway_path, gateway_sha256, feed_path, feed_sha256, receipt_path, receipt_sha256,
            expected, producer_sha256, target_sha256, source_session, reader_gid,
            gateway_owner_uid, receipt_owner_uid):
    """Use the unmodified Runtime protected reader and document validator.

    Owner UIDs/GID are explicit approved deployment inputs, never learned from
    the selected files. The host feed keeps Runtime's default owner UID 0.
    This requires the existing optional sibling Runtime package, not an engine.
    """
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


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--inputs', required=True, type=Path)
    parser.add_argument('--inputs-sha256', required=True)
    parser.add_argument('--out', required=True, type=Path)
    args = parser.parse_args(argv)
    from guard.adapters.vllm_file_read_sensor import dependency
    if not re.fullmatch('[0-9a-f]{64}', args.inputs_sha256):
        raise ValueError('NATIVE_DELIVERY_INPUT_PIN_REQUIRED')
    values = strict_json(dependency(args.inputs, args.inputs_sha256), limit=65536)
    if type(values) is not dict or set(values) != set(inspect.signature(collect).parameters):
        raise ValueError('NATIVE_DELIVERY_INPUT_FIELDS_INVALID')
    report = collect(**values)
    report['inputs_sha256'] = args.inputs_sha256
    with args.out.open('xb') as stream:
        stream.write(canonical_json(report))


if __name__ == '__main__':
    main()
