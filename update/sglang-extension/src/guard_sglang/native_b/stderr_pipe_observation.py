"""Read a launcher-owned stderr pipe to EOF; never launch, signal or reap.

The launcher passes only the read FD. EOF proves closure of that pipe's
writers, not their identity or successful resource cleanup. Private bytes
must never be emitted into a public command log.
"""
import base64
import hashlib
import json
import os
import select
import stat
import sys
import time

SCHEMA = 'guard-sglang-private-stderr-pipe/1'
MAX_DETAIL_BYTES = 262144
MAX_TOTAL_BYTES = 16 * 1024**2


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False, allow_nan=False).encode()


def sha(raw): return hashlib.sha256(raw).hexdigest()


def identity(info):
    return [info.st_dev, info.st_ino, info.st_uid, info.st_mode, info.st_nlink]


def valid_input(config):
    keys = {'schema', 'version', 'environment_sha256', 'target_sha256', 'binding_sha256', 'attempt_sha256',
        'policy_sha256', 'normal_launch_plan_sha256', 'arguments_sha256', 'context', 'pipe_identity', 'timeout_ms'}
    from re import fullmatch
    if (type(config) is not dict or set(config) != keys or config['schema'] != 'guard-sglang-stderr-pipe-input/1'
            or type(config['version']) is not str or config['version'] not in ('0.5.22', '0.5.23')
            or any(type(config[key]) is not str or fullmatch('[0-9a-f]{64}', config[key]) is None for key in keys
                if key.endswith('_sha256'))
            or type(config['context']) is not dict
            or type(config['timeout_ms']) is not int or not 1 <= config['timeout_ms'] <= 30000
            or type(config['pipe_identity']) is not list or len(config['pipe_identity']) != 5
            or any(type(v) is not int or v < 0 for v in config['pipe_identity'])
            or not stat.S_ISFIFO(config['pipe_identity'][3])):
        raise ValueError('SGLANG_STDERR_PIPE_INPUT_UNVERIFIED')
    context = config['context']
    if (set(context) != {'pid', 'start_ticks', 'uid', 'boot_sha256', 'pid_namespace', 'time_namespace', 'time_offsets_sha256'}
            or any(type(context[k]) is not int or not (0 if k == 'uid' else 1) <= context[k] < 2**63
                for k in ('pid', 'start_ticks', 'uid', 'pid_namespace', 'time_namespace'))
            or any(type(context[k]) is not str or fullmatch('[0-9a-f]{64}', context[k]) is None
                for k in ('boot_sha256', 'time_offsets_sha256'))
            or config['pipe_identity'][2] != context['uid']):
        raise ValueError('SGLANG_STDERR_PIPE_INPUT_UNVERIFIED')
    return config


def observe(config, fd, on_ready=None):
    """Consume a borrowed FD. Main closes it and owns final cleanup reporting.

    Call this in an independent surviving collector with the read FD supplied
    by the launcher. It must not inherit a write FD of the selected pipe.
    No changes to FD flags, permissions or file contents are performed.
    """
    valid_input(config)
    if type(fd) is not int or fd < 3:
        raise ValueError('SGLANG_STDERR_PIPE_DESCRIPTOR_UNVERIFIED')
    if on_ready is not None and not callable(on_ready):
        raise ValueError('SGLANG_STDERR_PIPE_READY_SINK_UNVERIFIED')
    result = {'schema': SCHEMA, 'input_sha256': sha(canonical(config)), 'started_ns': time.monotonic_ns(),
        'finished_ns': None, 'pipe_identity_before': None, 'pipe_identity_after': None,
        'total_bytes': 0, 'retained_bytes': 0, 'omitted_bytes': 0, 'raw_base64': '',
        'retained_sha256': sha(b''), 'complete_stream_sha256': None, 'EOF_observed': False,
        'gaps': [], 'writer_authenticated': False, 'process_exit_verified': False,
        'resource_cleanup_verified': False, 'whole_check_verified': False}
    if sys.platform != 'linux' or not callable(getattr(select, 'poll', None)):
        result['gaps'] = ['linux_pipe_poll_unavailable']
        result['finished_ns'] = time.monotonic_ns()
        return result
    retained = bytearray(); digest = hashlib.sha256()
    try:
        before = os.fstat(fd); result['pipe_identity_before'] = identity(before)
        if (not stat.S_ISFIFO(before.st_mode) or before.st_uid != os.geteuid()
                or identity(before) != config['pipe_identity']):
            raise ValueError('stderr_pipe_generation_unverified')
        poller = select.poll(); poller.register(fd, select.POLLIN | select.POLLHUP)
        deadline = result['started_ns'] + config['timeout_ms'] * 1000000
        if on_ready is not None:
            on_ready({'schema':'guard-sglang-stderr-pipe-ready/1','input_sha256':result['input_sha256'],
                'pipe_identity':identity(before),'registered_ns':time.monotonic_ns(),
                'pidfd_armed':False,'execution_authorized':False})
        while True:
            remaining = deadline - time.monotonic_ns()
            if remaining <= 0:
                result['gaps'].append('stderr_pipe_deadline_reached'); break
            events = poller.poll(min(config['timeout_ms'], (remaining + 999999)//1000000))
            if not events: continue
            if any(number != fd or flags & ~(select.POLLIN | select.POLLHUP) for number, flags in events):
                raise ValueError('stderr_pipe_poll_error')
            raw = os.read(fd, min(65536, MAX_TOTAL_BYTES + 1 - result['total_bytes']))
            if not raw:
                result['EOF_observed'] = True
                result['complete_stream_sha256'] = digest.hexdigest()
                break
            result['total_bytes'] += len(raw); digest.update(raw)
            retained.extend(raw[:max(0, MAX_DETAIL_BYTES - len(retained))])
            if result['total_bytes'] > MAX_TOTAL_BYTES:
                result['gaps'].append('stderr_pipe_total_bound_reached'); break
        result['pipe_identity_after'] = identity(os.fstat(fd))
        if result['pipe_identity_after'] != result['pipe_identity_before']:
            raise ValueError('stderr_pipe_generation_unverified')
    except (OSError, ValueError):
        code = str(sys.exc_info()[1])
        result['gaps'].append(code if code in ('stderr_pipe_generation_unverified', 'stderr_pipe_poll_error')
            else 'stderr_pipe_read_unverified')
    finally:
        result.update(finished_ns=time.monotonic_ns(), retained_bytes=len(retained),
            omitted_bytes=result['total_bytes']-len(retained), raw_base64=base64.b64encode(retained).decode('ascii'),
            retained_sha256=sha(retained))
        if result['omitted_bytes']: result['gaps'].append('stderr_pipe_details_omitted')
    return result


def main():
    try:
        raw = sys.stdin.buffer.read(16385)
        def unique(pairs):
            value = dict(pairs)
            if len(value) != len(pairs): raise ValueError
            return value
        if len(raw) > 16384 or len(sys.argv) != 2: raise ValueError
        def emit_ready(value):
            sys.stdout.buffer.write(canonical(value)+b'\n'); sys.stdout.buffer.flush()
        result = observe(json.loads(raw, object_pairs_hook=unique), int(sys.argv[1]), emit_ready)
    except (ValueError, TypeError, KeyError):
        result = {'schema': 'guard-sglang-stderr-pipe-error/1', 'reason': 'input_or_descriptor_unverified'}
    # Contains private error bytes; Main must retain this stdout privately.
    sys.stdout.buffer.write(canonical(result)+b'\n')


if __name__ == '__main__': main()
