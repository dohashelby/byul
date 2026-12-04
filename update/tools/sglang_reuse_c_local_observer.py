"""Observe an exact saved normal Gateway record with the local reader's clock.

This is a passive local file reader, not a transport, request sender or registered
engine producer. Its own read interval does not prove independent log delivery.
"""
import argparse
import inspect
from pathlib import Path
import os
import re
import time

from guard.adapters.sglang_audit_auth_runtime_records import project_attempt
from guard.adapters.vllm_file_read_sensor import dependency
from guard.models import canonical_json, sha256_hex
from guard.runtime.bounded import strict_json


def _linux():
    return os.name == 'posix' and Path('/proc/sys/kernel/random/boot_id').is_file()


def _boot():
    raw = Path('/proc/sys/kernel/random/boot_id').read_bytes()
    if not re.fullmatch(rb'[0-9a-f-]{36}\n', raw):
        raise ValueError('C_LOCAL_OBSERVER_BOOT_INVALID')
    return sha256_hex(raw)


def _clock():
    return time.monotonic_ns(), time.time_ns()


def _process():
    return {'pid': os.getpid(), 'uid': os.geteuid(), 'gid': os.getegid()}


def collect(*, gateway_path, gateway_sha256, expected, reader_gid, gateway_owner_uid):
    """Sample the actual reader clock around an unchanged protected original read.

    UID/GID and the original pin are supplied from existing approved inputs, never
    discovered and accepted from the selected file. No modes/owners are changed.
    """
    if not _linux():
        raise ValueError('C_LOCAL_OBSERVER_LINUX_REQUIRED')
    if (type(gateway_sha256) is not str or not re.fullmatch('[0-9a-f]{64}', gateway_sha256)
            or any(type(n) is not int or n < 0 for n in (reader_gid, gateway_owner_uid))):
        raise ValueError('C_LOCAL_OBSERVER_APPROVED_INPUT_REQUIRED')
    from serving_runtime.observation.native_receipts import read_protected
    boot = _boot()
    process = _process()
    mono0, wall0 = _clock()
    raw = read_protected(gateway_path, reader_gid, owner_uid=gateway_owner_uid, limit=2*1024**2)
    mono1, wall1 = _clock()
    if _boot() != boot or mono1 < mono0 or wall1 < wall0:
        raise ValueError('C_LOCAL_OBSERVER_CLOCK_CONTEXT_CHANGED')
    if sha256_hex(raw) != gateway_sha256:
        raise ValueError('C_LOCAL_OBSERVER_ORIGINAL_PIN_MISMATCH')
    attempt = project_attempt(raw, expected=expected)
    if attempt['same_gateway_attempt_correlated'] is not True:
        raise ValueError('C_LOCAL_OBSERVER_NORMAL_ATTEMPT_UNAVAILABLE')
    return {'schema': 'guard-sglang-local-normal-record-read/1', 'attempt': attempt,
        'gateway_journal_sha256': gateway_sha256, 'observer_source_sha256': sha256_hex(Path(__file__).read_bytes()),
        'observer_process': process, 'observer_boot_id_sha256': boot,
        'read_interval_monotonic_ns': [mono0, mono1], 'read_interval_epoch_ns': [wall0, wall1],
        'observed_clock_offset_span_ns': abs((wall1-mono1)-(wall0-mono0)),
        'observer_clock_sampled': True, 'normal_record_read_completed': True,
        'clock_reference_error_ns': None, 'within_collection_deadline': None,
        'event_arrival_time_verified': False, 'source_writer_identity_verified': False,
        'observer_process_authenticated': False, 'producer_authenticated': False,
        'handler_execution_verified': False, 'whole_scope_complete': False,
        'gaps': ['receiver_deployment_independence_unverified', 'source_writer_process_binding_missing',
                 'clock_reference_uncertainty_missing', 'transport_arrival_not_observed']}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--inputs', required=True, type=Path)
    parser.add_argument('--inputs-sha256', required=True)
    parser.add_argument('--out', required=True, type=Path)
    args = parser.parse_args(argv)
    if not re.fullmatch('[0-9a-f]{64}', args.inputs_sha256):
        raise ValueError('C_LOCAL_OBSERVER_INPUT_PIN_REQUIRED')
    values = strict_json(dependency(args.inputs, args.inputs_sha256), limit=65536)
    if type(values) is not dict or set(values) != set(inspect.signature(collect).parameters):
        raise ValueError('C_LOCAL_OBSERVER_INPUT_FIELDS_INVALID')
    result = collect(**values)
    result['inputs_sha256'] = args.inputs_sha256
    # A fresh private receipt only. Existing outputs and all originals are preserved.
    descriptor = os.open(args.out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, 'wb') as stream:
        stream.write(canonical_json(result))
    return result


if __name__ == '__main__':
    main()
