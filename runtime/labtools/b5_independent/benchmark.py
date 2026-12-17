#!/usr/bin/env python3
"""Independent B5 streaming benchmark with GPU and prefix-cache preflight."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from datetime import datetime, timezone
import csv
import fcntl
import hashlib
from http.client import HTTPConnection, HTTPException, HTTPSConnection
from itertools import product
import json
import math
import os
from pathlib import Path
import re
import socket
import ssl
import statistics
import stat
import subprocess
from tempfile import NamedTemporaryFile
import threading
import time
from urllib.request import urlopen
from uuid import uuid4


def configure(argv=None):
    global args, RUN, PHASE, ROUTE, CONCURRENCIES, INPUTS, REPEATS, OUT, BASE, SCHEME, PORT, REMOTE_PORT, TLS, TOKEN
    parser = argparse.ArgumentParser()
    parser.add_argument('run', type=Path)
    parser.add_argument('phase', choices=('baseline_plugin_off', 'byul_plugin_on'))
    parser.add_argument('route', choices=('gateway', 'engine_direct'))
    parser.add_argument('--profile', choices=('legacy', 'extended'), default='legacy')
    parser.add_argument('--expected-max-num-seqs', type=int, required=True)
    parser.add_argument('--repeats', default='1,2,3')
    parser.add_argument('--inputs', default='short,long')
    parser.add_argument('--concurrencies', default=None)
    parser.add_argument('--transport', choices=('http', 'https'), default=os.getenv('B5_TRANSPORT'))
    parser.add_argument('--gateway-evidence-token-file', type=Path,
                        help='existing exporter token for post-measurement request evidence')
    parser.add_argument('--target-port', type=int, default=os.getenv('B5_TARGET_PORT'))
    parser.add_argument('--connection', choices=('fresh', 'reuse'), default=os.getenv('B5_CONNECTION', 'fresh'))
    exclusive = parser.add_mutually_exclusive_group()
    exclusive.add_argument('--preflight-only', action='store_true',
                           help='Check deployment, GPU and cache, including five warmups per input; no measured load')
    exclusive.add_argument('--diagnostic-eof', action='store_true',
                           help='Drain the HTTP response before dispatching the next request; independent diagnostic')
    args = parser.parse_args(argv)
    if args.transport not in (None, 'http', 'https') or args.connection not in ('fresh', 'reuse'):
        parser.error('invalid B5 transport or connection mode')
    RUN, PHASE, ROUTE = args.run, args.phase, args.route
    if args.diagnostic_eof and (ROUTE != 'gateway' or args.connection != 'fresh'):
        parser.error('EOF diagnosis requires the Gateway route with fresh connections')
    if args.preflight_only and args.profile != 'extended':
        parser.error('the GPU/cache preflight requires the extended profile')
    if args.expected_max_num_seqs < 1:
        raise SystemExit('expected max-num-seqs must be positive')
    CONCURRENCIES = tuple(int(x) for x in (args.concurrencies or ('1,4,8,16' if args.profile == 'extended' else '1,4,8')).split(','))
    INPUTS = tuple(args.inputs.split(','))
    REPEATS = tuple(int(x) for x in args.repeats.split(','))
    if not CONCURRENCIES or any(x < 1 for x in CONCURRENCIES) or not INPUTS or any(x not in ('short', 'long') for x in INPUTS) or not REPEATS or any(x < 1 for x in REPEATS):
        raise SystemExit('invalid benchmark shape')
    OUT = RUN / ('B5-Independent-Extended' if args.profile == 'extended' else 'B5-Independent') / PHASE / ROUTE
    default_scheme = 'https' if ROUTE == 'gateway' else 'http'
    if (args.transport and args.transport != default_scheme) or args.target_port or args.connection != 'fresh':
        OUT /= f'{args.transport or default_scheme}-{args.connection}-target{args.target_port or "default"}'
    if args.preflight_only:
        OUT /= 'preflight-only'
    if args.diagnostic_eof:
        OUT /= 'diagnostic-eof'
    ssh_config_preflight(args.profile)
    BASE = ['kubectl', '--context', os.environ['SCENE_CONTEXT'],
            '--kubeconfig', os.environ['SCENE_KUBECONFIG'], '-n', os.environ['SCENE_NAMESPACE']]
    SCHEME = args.transport or default_scheme
    REMOTE_PORT = args.target_port if args.target_port is not None else (9443 if ROUTE == 'gateway' else 8000)
    if not 1 <= REMOTE_PORT <= 65535:
        parser.error('invalid target port')
    PORT = (18000 if ROUTE == 'engine_direct' and REMOTE_PORT == 8000 else 18443)
    TLS = None
    if SCHEME == 'https':
        TLS = ssl.create_default_context(cafile=os.environ['SCENE_TLS_CERT'])
        TLS.check_hostname = False
    TOKEN = Path(os.environ['SCENE_TOKEN_A_FILE']).read_text().strip() if ROUTE == 'gateway' else None
    args.gateway_evidence_token = None
    if ROUTE == 'gateway':
        if not args.preflight_only and args.gateway_evidence_token_file is None:
            parser.error('Gateway measurement requires an existing evidence exporter token file')
        if args.gateway_evidence_token_file is not None:
            try:
                args.gateway_evidence_token = read_evidence_token(args.gateway_evidence_token_file)
            except (OSError, ValueError):
                parser.error('Gateway evidence exporter token must be a nonempty private regular file')
    OUT.mkdir(mode=0o700, parents=True, exist_ok=True)


PROMPTS = {
    'short': 'Describe one routine service health check in one sentence.',
    'long': ('Describe a routine service health check with one observation, one audit record, '
             'and one recovery step. ') * 16,
}
MAX_TOKENS = 32
ENGINE_METRICS = {
    'vllm:num_requests_running': sum,
    'vllm:num_requests_waiting': sum,
    'vllm:kv_cache_usage_perc': max,
    'vllm:prefix_cache_queries_total': sum,
    'vllm:prefix_cache_hits_total': sum,
}
CACHE_HITS = 'vllm:prefix_cache_hits_total'
CACHE_QUERIES = 'vllm:prefix_cache_queries_total'
CACHE_SERIES = 'prefix_cache_counter_series'
GPU_FIELDS = ('gpu_utilization_pct', 'gpu_memory_mib', 'gpu_memory_total_mib')
METRIC_LINE = re.compile(
    r'^([a-zA-Z_:][a-zA-Z0-9_:]*)(?:\{((?:[^"\\}]|"[^"\\]*(?:\\.[^"\\]*)*")*)\})?'
    r'[ \t]+([^ \t]+)(?:[ \t]+[0-9]+)?[ \t]*$'
)
METRIC_LABEL = re.compile(r'\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*=\s*"((?:[^"\\]|\\.)*)"\s*(?:,|$)')


def engine_state():
    obj = json.loads(subprocess.check_output(BASE + ['get', 'deployment', 'serving-engine', '-o', 'json'], timeout=30))
    pod = obj['spec']['template']['spec']
    engines = [c for c in pod['containers'] if c['name'] == 'engine']
    if len(engines) != 1 or any(c['name'] == 'install-byul-lab' for c in pod.get('initContainers', [])):
        raise RuntimeError('customer engine without LAB required')
    engine = engines[0]
    values = engine.get('args', [])
    positions = [i for i, value in enumerate(values) if value == '--max-num-seqs']
    if len(positions) != 1 or positions[0] + 1 >= len(values):
        raise RuntimeError('engine max-num-seqs unavailable')
    actual = int(values[positions[0] + 1])
    if actual != args.expected_max_num_seqs:
        raise RuntimeError(f'engine max-num-seqs mismatch: actual={actual} expected={args.expected_max_num_seqs}')
    if os.environ.get('SCENE_CUSTOMER_ENGINE_IMAGE') and engine['image'] != os.environ['SCENE_CUSTOMER_ENGINE_IMAGE']:
        raise RuntimeError('customer engine image mismatch')
    model_positions = [i for i, value in enumerate(values) if value == '--model']
    model_ref = values[model_positions[0] + 1] if len(model_positions) == 1 and model_positions[0] + 1 < len(values) else None
    model_name = os.environ.get('SCENE_ENGINE_MODEL_NAME') or (Path(model_ref).name if model_ref else None)
    if args.profile == 'extended' and not model_name:
        raise RuntimeError('engine model name unavailable')
    audit = [c for c in pod.get('initContainers', []) if c['name'] == 'install-byul-audit']
    if bool(audit) != (PHASE == 'byul_plugin_on'):
        raise RuntimeError('engine audit plugin phase mismatch')
    return {'max_num_seqs': actual, 'engine_image': engine['image'],
            'engine_model_name': model_name,
            'audit_plugin_enabled': bool(audit),
            'pod_template_sha256': hashlib.sha256(json.dumps(obj['spec']['template'], sort_keys=True).encode()).hexdigest(),
            'engine_args': values}


def now():
    return datetime.now(timezone.utc).isoformat()


def wait_forward(listener, local_port, remote_port, log_path):
    expected = f'Forwarding from 127.0.0.1:{local_port} -> {remote_port}'
    for _ in range(60):
        if listener.poll() is not None:
            raise RuntimeError(f'port-forward exited; see {log_path.name}')
        if expected in log_path.read_text(errors='replace'):
            try:
                with socket.create_connection(('127.0.0.1', local_port), timeout=1):
                    return
            except OSError:
                pass
        time.sleep(1)
    raise RuntimeError(f'port-forward did not confirm its listener; see {log_path.name}')


def stop_forward(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)


def read_kubernetes_json(*arguments):
    return json.loads(subprocess.check_output(BASE + [*arguments, '-o', 'json'], timeout=12))


def ready_target(deployment, container):
    deploy = read_kubernetes_json('get', 'deployment', deployment)
    selector = deploy['spec']['selector']
    labels = selector.get('matchLabels')
    if not labels or selector.get('matchExpressions'):
        raise RuntimeError(f'unqualified selector for {deployment}')
    pods = read_kubernetes_json('get', 'pods', '-l', ','.join(f'{k}={v}' for k, v in sorted(labels.items())))
    ready = []
    for item in pods['items']:
        metadata, status = item['metadata'], item['status']
        if metadata.get('deletionTimestamp') or status.get('phase') != 'Running':
            continue
        if not any(c.get('type') == 'Ready' and c.get('status') == 'True' for c in status.get('conditions', [])):
            continue
        running = [c for c in status.get('containerStatuses', []) if c.get('name') == container
                   and c.get('ready') is True and c.get('containerID')]
        owners = [owner for owner in metadata.get('ownerReferences', [])
                  if owner.get('controller') is True and owner.get('kind') == 'ReplicaSet']
        if len(running) == len(owners) == 1 and metadata.get('uid'):
            ready.append((metadata, running[0], owners[0], item['spec'].get('nodeName')))
    if len(ready) != 1:
        raise RuntimeError(f'exactly one Ready Pod required for {deployment}')
    metadata, running, owner, node = ready[0]
    replica = read_kubernetes_json('get', 'replicaset', owner['name'])['metadata']
    if replica.get('uid') != owner.get('uid') or not any(
        parent.get('kind') == 'Deployment' and parent.get('controller') is True
        and parent.get('uid') == deploy['metadata']['uid']
        for parent in replica.get('ownerReferences', [])
    ):
        raise RuntimeError(f'Pod controller does not belong to {deployment}')
    return {'name': metadata['name'], 'uid': metadata['uid'], 'container_id': running['containerID'],
            'restart_count': running.get('restartCount'), 'node': node,
            'deployment_uid': deploy['metadata']['uid']}


def validate_forwards(forwards):
    validated = {}
    for process, deployment, container, target in forwards:
        if process.poll() is not None:
            raise RuntimeError(f'{deployment} port-forward exited during measurement')
        if ready_target(deployment, container) != target or process.poll() is not None:
            raise RuntimeError(f'{deployment} target changed during measurement')
        validated[deployment] = target
    return validated


def start_forward(stack, pod, local_port, remote_port, log_path):
    log = stack.enter_context(log_path.open('wb'))
    process = subprocess.Popen(
        BASE + ['port-forward', '--address', '127.0.0.1', f'pod/{pod}', f'{local_port}:{remote_port}'],
        stdout=log, stderr=subprocess.STDOUT,
    )
    stack.callback(stop_forward, process)
    wait_forward(process, local_port, remote_port, log_path)
    return process


def ssh_config_preflight(profile):
    if profile != 'extended':
        return
    value = os.environ.get('BYUL_SSH_CONFIG')
    if not value or not Path(value).is_file() or not os.access(value, os.R_OK):
        raise SystemExit('extended B5 requires a readable BYUL_SSH_CONFIG with the gpu host alias')


def labels_for_sample(raw):
    labels = {}
    offset = 0
    while raw[offset:].strip():
        match = METRIC_LABEL.match(raw, offset)
        if match is None or match[1] in labels:
            raise ValueError('invalid or duplicate Prometheus label')
        labels[match[1]] = match[2]
        offset = match.end()
    return tuple(sorted(labels.items()))


def parse_engine_metrics(raw):
    samples = {name: {} for name in ENGINE_METRICS}
    for line in raw.splitlines():
        prefix = re.split(r'[\s{]', line, maxsplit=1)[0]
        if prefix not in samples:
            continue
        match = METRIC_LINE.fullmatch(line)
        if match is None:
            raise ValueError(f'malformed vLLM metric sample: {prefix}')
        name, raw_labels, raw_value = match.groups()
        labels = labels_for_sample(raw_labels or '')
        value = float(raw_value)
        if (labels in samples[name] or not math.isfinite(value) or value < 0
                or (name == 'vllm:kv_cache_usage_perc' and value > 1)):
            raise ValueError(f'invalid or duplicate vLLM metric sample: {name}')
        samples[name][labels] = value

    result = {name: ENGINE_METRICS[name](values.values()) for name, values in samples.items() if values}
    hits, queries = samples[CACHE_HITS], samples[CACHE_QUERIES]
    if hits and queries:
        if hits.keys() != queries.keys() or any(hits[labels] > queries[labels] for labels in hits):
            raise ValueError('vLLM prefix cache hit and query series are inconsistent')
        series_models = {dict(labels).get('model_name') for labels in hits}
        if len(series_models) != 1:
            raise ValueError('B5 requires cache counters for one served model')
        result[CACHE_SERIES] = [
            {'labels': dict(labels), 'hits': hits[labels], 'queries': queries[labels]} for labels in sorted(hits)
        ]
    return result


def engine_metrics():
    try:
        with urlopen('http://127.0.0.1:18000/metrics', timeout=2) as response:
            return parse_engine_metrics(response.read().decode())
    except (OSError, ValueError) as error:
        return {'metrics_error': str(error)[:200]}


def parse_gpu_metrics(raw):
    lines = raw.splitlines()
    if len(lines) != 1:
        raise ValueError('expected a single GPU sample')
    utilization, used, total = (float(value.strip()) for value in lines[0].split(','))
    if not (math.isfinite(total) and 0 <= utilization <= 100 and 0 <= used <= total and total > 0):
        raise ValueError('invalid GPU utilization or memory sample')
    return dict(zip(GPU_FIELDS, (utilization, used, total)))


def instrumentation_preflight(metrics, resources):
    missing = sorted(ENGINE_METRICS.keys() - metrics.keys())
    if missing:
        reason = metrics.get('metrics_error')
        suffix = f' ({reason})' if reason else ''
        raise RuntimeError(f'vLLM /metrics missing valid samples: {", ".join(missing)}{suffix}')
    if CACHE_SERIES not in metrics:
        raise RuntimeError('vLLM /metrics prefix cache series are missing')
    if not all(name in resources for name in GPU_FIELDS):
        raise RuntimeError(f'GPU metrics unavailable: {resources.get("gpu_error_type", "missing sample")}')


def cache_counter_deltas(before, after):
    if CACHE_SERIES not in before or CACHE_SERIES not in after:
        return None
    initial, current = before[CACHE_SERIES], after[CACHE_SERIES]
    if [sample['labels'] for sample in initial] != [sample['labels'] for sample in current]:
        return None
    hit_delta = query_delta = 0.0
    for previous, sample in zip(initial, current):
        hits = sample['hits'] - previous['hits']
        queries = sample['queries'] - previous['queries']
        if not 0 <= hits <= queries:
            return None
        hit_delta += hits
        query_delta += queries
    if query_delta <= 0:
        return None
    return {CACHE_HITS: hit_delta, CACHE_QUERIES: query_delta}


def cache_after_warmup(initial, resources, *, timeout_s=8):
    deadline = time.monotonic() + timeout_s
    while True:
        current = engine_metrics()
        if cache_counter_deltas(initial, current) is not None:
            instrumentation_preflight(current, resources)
            return current
        if time.monotonic() >= deadline:
            raise RuntimeError('vLLM prefix cache counters did not record a valid warmup query window')
        time.sleep(0.25)


def resource_metrics():
    result = {'sampled_at': now()}
    if ROUTE == 'gateway':
        result['gateway_started_monotonic_s'] = time.perf_counter()
        try:
            target = MEASUREMENT_TARGETS['serving-gateway']['name']
            raw = subprocess.check_output(
                BASE + ['exec', f'pod/{target}', '-c', 'gateway', '--', 'sh', '-ec',
                        'cat /sys/fs/cgroup/cpu.stat; cat /sys/fs/cgroup/memory.current; '
                        'cat /proc/sys/kernel/random/boot_id; stat -c %i /sys/fs/cgroup'],
                stderr=subprocess.DEVNULL, timeout=8).decode().splitlines()
            result['gateway_cpu_usage_usec'] = int(next(line.split()[1] for line in raw if line.startswith('usage_usec ')))
            result['gateway_memory_bytes'] = int(raw[-3])
            result['gateway_generation'] = f'{raw[-2]}:{raw[-1]}'
        except (KeyError, ValueError, OSError, subprocess.SubprocessError, StopIteration, IndexError) as error:
            result['gateway_error_type'] = type(error).__name__
        finally:
            result['gateway_finished_monotonic_s'] = time.perf_counter()
    result['gpu_started_monotonic_s'] = time.perf_counter()
    try:
        raw = subprocess.check_output(
            ['ssh', '-F', os.environ['BYUL_SSH_CONFIG'], '-o', 'BatchMode=yes', 'gpu',
             'nvidia-smi', '--query-gpu=utilization.gpu,memory.used,memory.total',
             '--format=csv,noheader,nounits'], stderr=subprocess.DEVNULL, timeout=8).decode()
        result.update(parse_gpu_metrics(raw))
    except (KeyError, ValueError, OSError, subprocess.SubprocessError) as error:
        result['gpu_error_type'] = type(error).__name__
    finally:
        result['gpu_finished_monotonic_s'] = time.perf_counter()
    return result


def in_measurement(samples, source, start, finish):
    opened, closed = f'{source}_started_monotonic_s', f'{source}_finished_monotonic_s'
    return sorted(
        (row for row in samples if start <= row.get(opened, math.inf) <= row.get(closed, -math.inf) <= finish),
        key=lambda row: (row[opened], row[closed]),
    )


def gateway_cpu(samples, start, finish):
    scoped = in_measurement(samples, 'gateway', start, finish)
    if len(scoped) < 2 or any('gateway_error_type' in sample for sample in scoped):
        return None
    generations = {row.get('gateway_generation') for row in scoped}
    values = [row.get('gateway_cpu_usage_usec') for row in scoped]
    if (len(generations) != 1 or not all(generations)
            or any(type(value) is not int or value < 0 for value in values) or values != sorted(values)):
        return None
    first, last = [
        (row['gateway_started_monotonic_s'] + row['gateway_finished_monotonic_s']) / 2
        for row in (scoped[0], scoped[-1])
    ]
    if last <= first:
        return None
    return [values[0], values[-1]], (values[-1] - values[0]) / (1_000_000 * (last - first)), [first, last]


def measurement_issues(result, profile, route):
    problems = []
    if result['failure_count']:
        problems.append('INFERENCE_FAILURES')
    if not result['transport']['matched']:
        problems.append('TRANSPORT_MISMATCH')
    if not result['completion_tokens_per_s']:
        problems.append('COMPLETION_USAGE_MISSING')
    if profile == 'extended':
        required = ('gpu', 'cache', 'engine', 'gateway') if route == 'gateway' else ('gpu', 'cache', 'engine')
        problems.extend(f'{name.upper()}_RESOURCES_MISSING' for name in required
                        if not result['resource_available'][name])
    return problems


def read_evidence_token(path):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as stream:
        st = os.fstat(stream.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_mode & 0o077:
            raise ValueError('exporter token file must be private')
        raw = stream.read(4097)
        if len(raw) > 4096:
            raise ValueError('oversized exporter token')
        token = raw.decode('utf-8').strip()
    if not token or len(token) > 4096 or any(not 33 <= ord(c) <= 126 for c in token):
        raise ValueError('invalid exporter token')
    return token


def gateway_request_evidence(request_id, token):
    if not isinstance(request_id, str) or not re.fullmatch(r'[a-f0-9]{32}', request_id):
        return None
    for attempt in range(3):
        conn = HTTPConnection('127.0.0.1', 18180, timeout=1)
        try:
            conn.request('GET', f'/api/requests/{request_id}/evidence',
                         headers={'Authorization': f'Bearer {token}'})
            reply = conn.getresponse()
            if reply.status not in (200, 404):
                return None
            if reply.status == 200:
                raw = reply.read(1024 * 1024 + 1)
                doc = json.loads(raw) if len(raw) <= 1024 * 1024 else None
                if not isinstance(doc, dict) or doc.get('request_id') != request_id:
                    return None
                final = doc.get('final_state')
                if isinstance(final, dict) and final.get('final_outcome') is not None:
                    return doc
        except (OSError, ValueError, HTTPException):
            return None
        finally:
            conn.close()
        if attempt < 2:
            time.sleep(0.1)
    return None


def match_gateway_delivery(document, target, namespace):
    if not document:
        return 'evidence_unavailable'
    final = document.get('final_state') or {}
    delivery = final.get('delivery') or {}
    pod = delivery.get('backend_pod') or {}
    if (delivery.get('attempted') is not True or delivery.get('response') != 'completed'
            or final.get('final_outcome') != 'completed' or final.get('http_status') != 200
            or final.get('engine_http_status') not in (None, 200)
            or document.get('same_observation_session') is not True
            or (document.get('window') or {}).get('gateway_search_complete') is not True):
        return 'completed_upstream_delivery_unverified'
    wanted = {'namespace': namespace, 'pod_name': target['name'], 'pod_uid': target['uid'], 'node': target['node']}
    if pod.get('source') != 'direct_pod':
        return 'direct_pod_unverified'
    if any(pod.get(field) != value for field, value in wanted.items()):
        return 'target_mismatch'
    return 'matched'


def confirm_gateway_routes(rows, target, namespace, token):
    ids = [row.get('request_id') for row in rows if row['success']]
    if not ids:
        return {'state': 'unconfirmed', 'requests': []}
    if len(set(ids)) != len(ids):
        return {'state': 'unconfirmed', 'reason': 'duplicate_request_ids', 'requests': []}
    with ThreadPoolExecutor(max_workers=4) as workers:
        documents = workers.map(lambda request_id: gateway_request_evidence(request_id, token), ids)
        evidence = [{'request_id': request_id, 'state': match_gateway_delivery(doc, target, namespace)}
                    for request_id, doc in zip(ids, documents)]
    return {'state': 'matched' if all(row['state'] == 'matched' for row in evidence) else 'unconfirmed',
            'requests': evidence}


def connection():
    if SCHEME == 'https':
        conn = HTTPSConnection('127.0.0.1', PORT, context=TLS, timeout=150)
    else:
        conn = HTTPConnection('127.0.0.1', PORT, timeout=150)
    real_open = conn._create_connection

    def timed_socket(*positional, **kwargs):
        start = time.perf_counter()
        try:
            return real_open(*positional, **kwargs)
        finally:
            conn.b5_tcp_connect_s = time.perf_counter() - start

    conn._create_connection = timed_socket
    return conn


def one(index, input_name, conn):
    body = {'model': os.environ['SCENE_MODEL'],
            'messages': [{'role': 'user', 'content': PROMPTS[input_name]}],
            'max_tokens': MAX_TOKENS, 'temperature': 0, 'stream': True,
            'stream_options': {'include_usage': True}}
    headers = {'Content-Type': 'application/json'}
    if args.connection == 'fresh':
        headers['Connection'] = 'close'
    if TOKEN is not None:
        headers['Authorization'] = 'Bearer ' + TOKEN
    payload = json.dumps(body).encode()
    started = time.perf_counter()
    started_at = now()
    status = None
    request_id = None
    first_text = None
    first_text_at = None
    usage = None
    finish_reason = None
    generated_chars = 0
    done = False
    error_type = None
    reused = False
    setup_s = tcp_setup_s = None
    request_written = response_headers = None
    done_at = eof_at = None
    done_clock = eof_clock = None
    tls_session_resumed = None
    try:
        previous = conn.sock
        if previous is None:
            connect_started = time.perf_counter()
            conn.connect()
            setup_s = time.perf_counter() - connect_started
            tcp_setup_s = conn.b5_tcp_connect_s
            if SCHEME == 'https':
                tls_session_resumed = conn.sock.session_reused
        conn.request('POST', '/v1/chat/completions', body=payload, headers=headers)
        request_written = time.perf_counter()
        reused = previous is not None and conn.sock is previous
        with conn.getresponse() as response:
            response_headers = time.perf_counter()
            status = response.status
            request_id = response.headers.get('X-Request-ID')
            if status != 200:
                response.read()
            else:
                for line in response:
                    if not line.startswith(b'data: '):
                        continue
                    data = line[6:].strip()
                    if data == b'[DONE]':
                        done = True
                        done_at = time.perf_counter()
                        done_clock = now()
                        if args.connection == 'reuse' or getattr(args, 'diagnostic_eof', False):
                            # Drain the framed response before issuing the next request.
                            while response.read(65536):
                                pass
                            eof_at = time.perf_counter()
                            eof_clock = now()
                        break
                    try:
                        event = json.loads(data)
                    except ValueError:
                        error_type = error_type or 'STREAM_INVALID_EVENT'
                        continue
                    if not isinstance(event, dict) or event.get('error') is not None:
                        error_type = error_type or 'STREAM_ERROR_RESPONSE'
                        continue
                    if event.get('usage'):
                        usage = event['usage']
                    for choice in event.get('choices') or []:
                        delta = choice.get('delta') or {}
                        content = delta.get('content') or choice.get('text')
                        if isinstance(content, str) and content:
                            if first_text is None:
                                first_text = time.perf_counter()
                                first_text_at = now()
                            generated_chars += len(content)
                        if choice.get('finish_reason') is not None:
                            finish_reason = choice['finish_reason']
                            if finish_reason == 'abort':
                                error_type = 'ENGINE_ABORTED'
                            elif finish_reason not in ('length', 'stop'):
                                error_type = error_type or 'STREAM_INVALID_FINISH'
    except Exception as error:
        conn.close()
        error_type = type(error).__name__
        timed_out = isinstance(error, TimeoutError) or isinstance(getattr(error, 'reason', None), TimeoutError)
    else:
        timed_out = False
    # Keep the original measurement through response context exit for standard
    # fresh requests. Record a separate end marker and drain time for diagnosis.
    finished = time.perf_counter()
    if status == 200 and error_type is None:
        if not done:
            error_type = 'STREAM_INCOMPLETE'
        elif finish_reason is None:
            error_type = 'STREAM_FINISH_MISSING'
    success = status == 200 and first_text is not None and done and error_type is None
    return {'index': index, 'http_status': status, 'request_id': request_id,
            'started_at': started_at, 'first_generated_at': first_text_at, 'connection_reused': reused,
            'connect_setup_s': setup_s, 'tcp_connect_s': tcp_setup_s,
            'request_written_s': request_written - started if request_written is not None else None,
            'response_headers_s': response_headers - started if response_headers is not None else None,
            'done_s': done_at - started if done_at is not None else None, 'done_at': done_clock,
            'http_eof_at': eof_clock, 'eof_wait_s': eof_at - done_at if eof_at is not None else None,
            'tls_session_resumed': tls_session_resumed,
            'ttft_s': first_text - started if first_text is not None else None,
            'duration_s': finished - started, 'generated_chars': generated_chars,
            'prompt_tokens': (usage or {}).get('prompt_tokens'),
            'completion_tokens': (usage or {}).get('completion_tokens'),
            'finish_reason': finish_reason, 'stream_done': done,
            'success': success, 'error_type': error_type, 'timeout': timed_out}


def percentile(values, q):
    ordered = sorted(values)
    return ordered[max(0, min(len(ordered) - 1, int(q * len(ordered) + 0.999999) - 1))]


def distribution_from(rows, key):
    values = [row[key] for row in rows if isinstance(row.get(key), (int, float))]
    return ({'mean': statistics.mean(values), 'p50': percentile(values, 0.50),
             'p95': percentile(values, 0.95), 'p99': percentile(values, 0.99)}
            if values else None)


def requests_for_worker(indices, input_name):
    rows = []
    if args.connection == 'reuse':
        conn = connection()
        try:
            return [one(index, input_name, conn) for index in indices]
        finally:
            conn.close()
    for index in indices:
        conn = connection()
        try:
            rows.append(one(index, input_name, conn))
        finally:
            conn.close()
    return rows


def preflight_cell(input_name, concurrency, repeat):
    state = engine_state()
    before_metrics = engine_metrics()
    preflight_resources = resource_metrics() if args.profile == 'extended' else {}
    if args.profile == 'extended':
        try:
            instrumentation_preflight(before_metrics, preflight_resources)
        except RuntimeError as error:
            (OUT / f'{input_name}-c{concurrency}-r{repeat}-metrics-preflight-failure.json').write_text(
                json.dumps({'error': str(error), 'engine_metrics': before_metrics,
                            'resources': preflight_resources}, indent=2))
            raise
    warmups = requests_for_worker(range(-1, -6, -1), input_name)
    if args.profile == 'extended' and any(not row['success'] for row in warmups):
        (OUT / f'{input_name}-c{concurrency}-r{repeat}-warmup-failure.json').write_text(
            json.dumps({'input': input_name, 'concurrency': concurrency, 'repeat': repeat,
                        'warmups': warmups}, indent=2))
        raise RuntimeError('warmup failed; measured requests not started')
    if args.connection == 'reuse' and not all(row['connection_reused'] for row in warmups[1:]):
        raise RuntimeError('requested connection reuse was not observed in warmup; measured requests not started')
    if args.profile == 'extended':
        try:
            before_metrics = cache_after_warmup(before_metrics, preflight_resources)
        except RuntimeError as error:
            (OUT / f'{input_name}-c{concurrency}-r{repeat}-cache-warmup-failure.json').write_text(
                json.dumps({'error': str(error), 'engine_metrics_before_warmup': before_metrics,
                            'warmups': warmups}, indent=2))
            raise
    else:
        before_metrics = engine_metrics()
    return state, before_metrics, preflight_resources, warmups


def preflight_only(*, validate=None, evidence_token=None):
    checked = []
    for name in INPUTS:
        before = validate() if validate is not None else None
        state, metrics, resources, warmups = preflight_cell(name, CONCURRENCIES[0], REPEATS[0])
        after = validate() if validate is not None else None
        route = None
        if evidence_token is not None:
            if before is None or after != before:
                raise RuntimeError('Gateway target changed during preflight')
            route = confirm_gateway_routes(warmups, before['serving-engine'], os.environ['SCENE_NAMESPACE'], evidence_token)
            if validate() != before:
                raise RuntimeError('Gateway target changed during preflight evidence collection')
        row = {'targets_before': before, 'targets_after': after, 'input': name, 'engine_state': state,
               'engine_metrics': metrics, 'resources': resources, 'warmup_count': len(warmups),
               'measured_requests': 0, 'warmup_successes': sum(item['success'] for item in warmups)}
        if route is not None:
            row['gateway_route_evidence'] = route
        checked.append(row)
        if route is not None and route['state'] != 'matched':
            break
    write_result(OUT / 'preflight-result.json', {'checks': checked, 'measured_requests': 0})
    return checked


def measure(input_name, concurrency, repeat, *, validate=None, run_id=None):
    if validate is not None:
        validate()
    state, before_metrics, preflight_resources, warmups = preflight_cell(input_name, concurrency, repeat)
    target_before = validate() if validate is not None else None
    if ROUTE == 'gateway':
        if target_before is None:
            raise RuntimeError('Gateway measurement requires a verified engine target')
        route_check = confirm_gateway_routes(
            warmups, target_before['serving-engine'], os.environ['SCENE_NAMESPACE'],
            args.gateway_evidence_token,
        )
        if route_check['state'] != 'matched':
            write_result(OUT / f'{input_name}-c{concurrency}-r{repeat}-route-warmup-failure.json', route_check)
            raise RuntimeError('Gateway warmup route is unverified; measured requests not started')
        validate()
    sampled_metrics = []
    resource_samples = []
    stop = threading.Event()

    def sample_engine():
        while not stop.is_set():
            opened = time.perf_counter()
            engine_sample = engine_metrics()
            engine_sample['engine_started_monotonic_s'] = opened
            engine_sample['engine_finished_monotonic_s'] = time.perf_counter()
            engine_sample['sampled_at_utc'] = now()
            sampled_metrics.append(engine_sample)
            stop.wait(0.2)

    def sample_resources():
        while not stop.is_set():
            before = time.perf_counter()
            sample = resource_metrics()
            sample.setdefault('gpu_started_monotonic_s', before)
            sample.setdefault('gpu_finished_monotonic_s', time.perf_counter())
            resource_samples.append(sample)
            stop.wait(1)

    samplers = [threading.Thread(target=sample_engine, daemon=True)]
    if args.profile == 'extended':
        samplers.append(threading.Thread(target=sample_resources, daemon=True))
    started = time.perf_counter()
    for sampler in samplers:
        sampler.start()
    try:
        with ThreadPoolExecutor(max_workers=concurrency) as pool:
            if args.connection == 'fresh':
                rows = list(pool.map(lambda i: requests_for_worker((i,), input_name)[0], range(50)))
            else:
                workers = min(50, concurrency)
                groups = pool.map(lambda i: requests_for_worker(range(i, 50, workers), input_name), range(workers))
                rows = sorted((row for group in groups for row in group), key=lambda row: row['index'])
        measured_done = time.perf_counter()
    finally:
        stop.set()
        for sampler in samplers:
            sampler.join()
    wall = measured_done - started
    after_metrics = engine_metrics()
    target_after, binding_error = None, None
    if validate is not None:
        try:
            target_after = validate()
        except (RuntimeError, OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
            binding_error = str(error)
    engine_samples = in_measurement(sampled_metrics, 'engine', started, measured_done)
    running_values = [sample['vllm:num_requests_running'] for sample in engine_samples
                      if isinstance(sample.get('vllm:num_requests_running'), (int, float))
                      and not isinstance(sample['vllm:num_requests_running'], bool)]
    waiting_values = [sample['vllm:num_requests_waiting'] for sample in engine_samples
                      if 'vllm:num_requests_waiting' in sample]
    successes = [r for r in rows if r['success']]
    routing = None
    if ROUTE == 'gateway':
        routing = {'state': 'unconfirmed', 'reason': 'target_binding_unavailable'}
        if target_before and target_after and binding_error is None:
            routing = confirm_gateway_routes(
                rows, target_before['serving-engine'], os.environ['SCENE_NAMESPACE'],
                args.gateway_evidence_token,
            )
            try:
                target_after = validate()
            except (RuntimeError, OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
                binding_error = str(error)
    reuses = sum(row['connection_reused'] for row in rows)
    expected_reuses = 50 - min(50, concurrency) if args.connection == 'reuse' else 0
    cache_names = tuple(name for name in ENGINE_METRICS if 'cache' in name)
    cache_available = all(name in sample for sample in (before_metrics, after_metrics) for name in cache_names)
    cache_delta = cache_counter_deltas(before_metrics, after_metrics) if cache_available else None
    cache_available = cache_delta is not None

    def distribution(key):
        values = [r[key] for r in successes if isinstance(r[key], (float, int))]
        return ({'mean': statistics.mean(values), 'median': statistics.median(values),
                 'p50': percentile(values, 0.50), 'p95': percentile(values, 0.95),
                 'p99': percentile(values, 0.99)} if values else None)
    cpu = gateway_cpu(resource_samples, started, measured_done)
    gpu_samples = in_measurement(resource_samples, 'gpu', started, measured_done)
    gateway_samples = in_measurement(resource_samples, 'gateway', started, measured_done)
    result = {'phase': PHASE, 'route': ROUTE, 'model': os.environ['SCENE_MODEL'],
              'measurement_role': 'diagnostic_eof' if getattr(args, 'diagnostic_eof', False) else 'benchmark',
              'completion_boundary': ('http_eof' if args.connection == 'reuse'
                                      or getattr(args, 'diagnostic_eof', False) else 'sse_done'),
              'transport': {'scheme': SCHEME, 'target_port': REMOTE_PORT, 'connection': args.connection,
                            'observed_reuses': reuses, 'expected_reuses': expected_reuses,
                            'matched': reuses == expected_reuses,
                            'new_connection_setup_s': distribution_from(rows, 'connect_setup_s'),
                            'tcp_connect_s': distribution_from(rows, 'tcp_connect_s'),
                            'eof_wait_s': distribution_from(rows, 'eof_wait_s'),
                            'tls_sessions_resumed': (sum(row['tls_session_resumed'] is True for row in rows)
                                                     if SCHEME == 'https' else None)},
              'metrics_preflight': {'engine': before_metrics, 'resources': preflight_resources},
              'engine_model_name': state['engine_model_name'],
              'input': input_name, 'prompt_sha256': hashlib.sha256(PROMPTS[input_name].encode()).hexdigest(),
              'output_max_tokens': MAX_TOKENS, 'concurrency': concurrency,
              'max_num_seqs': state['max_num_seqs'], 'engine_queue_expected': concurrency > state['max_num_seqs'],
              'engine_state': state,
              'engine_waiting_peak': max(waiting_values) if waiting_values else None,
              'engine_running_peak': max(running_values) if running_values else None,
              'engine_running_sample_count': len(running_values),
              'engine_running_16_sample_count': sum(value >= 16 for value in running_values),
              'engine_running_16_sample_fraction': (
                  sum(value >= 16 for value in running_values) / len(running_values)
                  if running_values else None),
              'engine_metric_samples': sampled_metrics,
              'engine_metric_samples_excluded': len(sampled_metrics) - len(engine_samples),
              'measurement_started_monotonic_s': started, 'measurement_finished_monotonic_s': measured_done,
              'targets_before': target_before, 'targets_after': target_after, 'target_error': binding_error,
              'resource_samples': resource_samples,
              'gpu_utilization_pct': distribution_from(gpu_samples, 'gpu_utilization_pct'),
              'gpu_memory_mib': distribution_from(gpu_samples, 'gpu_memory_mib'),
              'gateway_memory_bytes': distribution_from(gateway_samples, 'gateway_memory_bytes'),
              'gateway_cpu_usage_usec_before_after': cpu[0] if cpu else None,
              'gateway_cpu_cores_mean': cpu[1] if cpu else None,
              'gateway_cpu_sample_window_monotonic_s': cpu[2] if cpu else None,
              'resource_available': {
                  'gpu': any('gpu_utilization_pct' in sample for sample in gpu_samples)
                         and not any('gpu_error_type' in sample for sample in gpu_samples),
                  'cache': cache_available,
                  'engine': bool(running_values and waiting_values),
                  'gateway': cpu is not None and any('gateway_memory_bytes' in sample for sample in gateway_samples),
              },
              'batch_membership_evidence': 'unavailable',
              'actual_batch_size_distribution': None,
              'cache_metrics_before': before_metrics,
              'cache_metrics_after': after_metrics,
              'cache_counter_deltas': cache_delta,
              'repeat': repeat, 'warmup_count': 5, 'measured_count': 50,
              'warmup_failures': sum(not r['success'] for r in warmups),
              'failure_definition': 'HTTP != 200, missing generated text, missing [DONE], or transport error',
              'success_count': len(successes), 'failure_count': 50 - len(successes),
              'timeout_count': sum(bool(r.get('timeout')) for r in rows),
              'http_429_count': sum(r.get('http_status') == 429 for r in rows),
              'http_503_count': sum(r.get('http_status') == 503 for r in rows),
              'ttft_s': distribution('ttft_s'), 'duration_s': distribution('duration_s'),
              'requests_per_s': len(successes) / wall,
              'completion_tokens_per_s': (sum(r['completion_tokens'] for r in successes) / wall
                                          if successes and all(isinstance(r['completion_tokens'], int)
                                                               for r in successes) else None),
              'prompt_tokens_range': ([min(r['prompt_tokens'] for r in successes),
                                       max(r['prompt_tokens'] for r in successes)]
                                      if successes and all(isinstance(r['prompt_tokens'], int)
                                                           for r in successes) else None),
              'completion_tokens_range': ([min(r['completion_tokens'] for r in successes),
                                           max(r['completion_tokens'] for r in successes)]
                                          if successes and all(isinstance(r['completion_tokens'], int)
                                                               for r in successes) else None),
              'wall_seconds': wall, 'rows': rows}
    issues = measurement_issues(result, args.profile, ROUTE)
    if routing is not None:
        result['gateway_route_evidence'] = routing
        if routing['state'] != 'matched':
            issues.append('GATEWAY_TARGET_EVIDENCE_UNCONFIRMED')
    if binding_error is not None:
        issues.append('TARGET_BINDING_LOST')
    result['measurement_state'] = 'incomplete' if issues else 'complete'
    result['measurement_issues'] = issues
    target = OUT / f'{input_name}-c{concurrency}-r{repeat}.json'
    if run_id is not None:
        result['run_id'] = run_id
    write_result(target, result)
    if args.profile == 'extended':
        csv_path = target.with_suffix('.csv')
        with csv_path.open('w', newline='') as stream:
            writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
            writer.writeheader()
            writer.writerows(rows)
    print(f'{PHASE} {ROUTE} {input_name} c{concurrency} r{repeat} '
          f'success={len(successes)}/50 ttft_p95={result["ttft_s"]["p95"] if result["ttft_s"] else None} '
          f'tokens_per_s={result["completion_tokens_per_s"]}', flush=True)
    return result


def write_result(path, result):
    with NamedTemporaryFile(mode='w', dir=path.parent, encoding='utf-8', delete=False) as stream:
        staged = Path(stream.name)
        try:
            json.dump(result, stream, indent=2)
            stream.close()
            staged.replace(path)
        finally:
            staged.unlink(missing_ok=True)


def main(argv=None):
    global MEASUREMENT_TARGETS
    configure(argv)
    cells = tuple(product(INPUTS, CONCURRENCIES, REPEATS))
    log_suffix = f'-r{REPEATS[0]}' if args.profile == 'extended' and len(REPEATS) == 1 else ''
    with ExitStack() as forwards:
        if not args.preflight_only:
            lock = forwards.enter_context((OUT / '.summary.lock').open('a'))
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as error:
                raise RuntimeError('another B5 invocation is using this output folder') from error
            run_id = uuid4().hex
            summary_path = OUT / 'summary.json'
            previous_rows = json.loads(summary_path.read_text()) if summary_path.exists() else []
            indexed = {(row['input'], row['concurrency'], row['repeat']): row for row in previous_rows}
            for name, concurrency, repeat in cells:
                indexed[(name, concurrency, repeat)] = {
                    'run_id': run_id, 'input': name, 'concurrency': concurrency, 'repeat': repeat,
                    'measurement_state': 'incomplete', 'measurement_issues': ['MEASUREMENT_NOT_COMPLETED'],
                }
            write_result(summary_path, list(indexed.values()))

        state = engine_state()
        (OUT / f'engine-preflight{log_suffix}.json').write_text(json.dumps(state, indent=2))
        engine = ready_target('serving-engine', 'engine')
        bindings = [(
            start_forward(forwards, engine['name'], 18000, 8000, OUT / f'engine-forward{log_suffix}.log'),
            'serving-engine', 'engine', engine,
        )]
        if PORT != 18000:
            deployment, container = ('serving-gateway', 'gateway') if ROUTE == 'gateway' else ('serving-engine', 'engine')
            target = ready_target(deployment, container) if ROUTE == 'gateway' else engine
            process = start_forward(forwards, target['name'], PORT, REMOTE_PORT, OUT / f'forward{log_suffix}.log')
            bindings.append((process, deployment, container, target))
            if deployment == 'serving-gateway' and args.gateway_evidence_token is not None:
                management = start_forward(forwards, target['name'], 18180, 8080, OUT / f'evidence-forward{log_suffix}.log')
                bindings.append((management, deployment, container, target))

        def validate():
            return validate_forwards(bindings)

        MEASUREMENT_TARGETS = validate()
        if args.preflight_only:
            checks = preflight_only(validate=validate, evidence_token=getattr(args, 'gateway_evidence_token', None))
            return 0 if len(checks) == len(INPUTS) and all(
                row.get('gateway_route_evidence', {}).get('state', 'matched') == 'matched' for row in checks
            ) else 1

        complete = True
        for cell in cells:
            result = measure(*cell, validate=validate, run_id=run_id)
            indexed[cell] = {
                key: value for key, value in result.items()
                if key not in ('rows', 'engine_metric_samples', 'resource_samples')
            }
            write_result(summary_path, list(indexed.values()))
            if 'TARGET_BINDING_LOST' in result['measurement_issues']:
                return 1
            complete &= result['measurement_state'] == 'complete'
        return 0 if complete else 1


if __name__ == '__main__':
    raise SystemExit(main())
