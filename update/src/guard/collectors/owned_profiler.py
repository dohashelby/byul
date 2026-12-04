"""Collect a candidate observer session through current owned source/asset pins.

The explicit seal option closes observer files only. Profiler, request-identity
and log-integrity captures call no engine API and admit no native producer.
"""
from copy import deepcopy

from guard.models import canonical_json, sha256_hex, utcnow
from guard.runtime.kubernetes_http import KubernetesBindingError
from .installed_sources import capture as capture_sources


_RECORD_FAILURES = {
    'PROFILER_RECORD_FILE_CHANGED',
    'PROFILER_RECORD_INVENTORY_CHANGED',
    'PROFILER_RECORD_INVENTORY_UNVERIFIED',
    'PROFILER_RECORD_NOT_CLOSED',
}


def verify_sources(transport, strategy, *, target, target_sha256, expected_binding_sha256=None):
    required = {'source_profile', 'source_group', 'assess_sources', 'asset_profile', 'assess_assets',
                'verify_launch', 'reader_source', 'reader_source_sha256', 'project'}
    if (type(strategy) is not dict or set(strategy) != required or type(strategy['reader_source']) is not str
            or not 0 < len(strategy['reader_source'].encode()) <= 32768
            or sha256_hex(strategy['reader_source'].encode()) != strategy['reader_source_sha256']
            or sha256_hex(canonical_json(target)) != target_sha256
            or any(not callable(strategy[k]) for k in ('assess_sources', 'assess_assets', 'verify_launch', 'project'))):
        raise ValueError('OWNED_PROFILER_COLLECTION_STRATEGY_UNVERIFIED')
    pod = transport._verify(capture_snapshot=True)['engine']
    binding = deepcopy(transport.binding)
    digest = sha256_hex(canonical_json(binding))
    if expected_binding_sha256 is not None and expected_binding_sha256 != digest:
        raise KubernetesBindingError()
    container, = [row for row in pod['spec']['containers'] if row['name'] == binding['engine']['container']]
    strategy['verify_launch'](target, container)
    source = capture_sources(transport, strategy['source_profile'], target_sha256=target_sha256)
    assessment = strategy['assess_sources'](source['inventory'], strategy['source_profile'])['source_groups'][strategy['source_group']]
    if assessment['source_bytes_match'] is not True or source['binding_sha256'] != digest:
        raise ValueError('OWNED_PROFILER_INSTALLED_SOURCE_UNVERIFIED')
    source_comparison = {**assessment, 'inventory_sha256': source['inventory_sha256']}
    asset = capture_sources(transport, strategy['asset_profile'], target_sha256=target_sha256)
    assessment = strategy['assess_assets'](asset['inventory'])
    if asset['binding_sha256'] != digest:
        raise ValueError('OWNED_PROFILER_ASSET_BINDING_UNVERIFIED')
    return {'binding_sha256': digest, 'source_comparison': source_comparison,
            'asset_comparison': {**assessment, 'inventory_sha256': asset['inventory_sha256']}}


def collect(transport, strategy, *, target, target_sha256, kind='profiler', diagnostics=None):
    """Collect closed evidence and optionally record fixed codes on failure."""
    if kind not in {'profiler', 'request-identity', 'log-integrity', 'initialization', 'usage-network', 'model-selection', 'input-path', 'cuda-graph', 'stored-response', 'audit-auth', 'supply'}:
        raise ValueError('OWNED_OBSERVER_KIND_UNSUPPORTED')
    started = utcnow()
    stage = 'OWNED_OBSERVER_SOURCE_BEFORE_UNVERIFIED'
    reader_failure = None
    try:
        before = verify_sources(transport, strategy, target=target, target_sha256=target_sha256)
        stage = 'OWNED_OBSERVER_READER_UNAVAILABLE'
        engine = transport.binding['engine']
        packet = transport._call([f"--namespace={engine['namespace']}", 'exec', engine['pod'],
            f"--container={engine['container']}", '--', 'python3', '-I', '-S', '-c', strategy['reader_source']],
            cap=12 * 1024**2, budget=10)
        if type(packet) is dict and packet.get('error') == 'PROFILER_RECORD_CAPTURE_UNVERIFIED':
            reason = packet.get('reason')
            if packet.keys() == {'schema', 'error', 'reason'} and type(reason) is str and reason in _RECORD_FAILURES:
                reader_failure = reason
            raise ValueError('PROFILER_RECORD_CAPTURE_UNVERIFIED')
        stage = 'OWNED_OBSERVER_RECORD_INVALID'
        # Validate closed metadata before retaining any raw/foreign record contents.
        projection = strategy['project'](packet)
        stage = 'OWNED_OBSERVER_SOURCE_AFTER_UNVERIFIED'
        after = verify_sources(transport, strategy, target=target, target_sha256=target_sha256,
                               expected_binding_sha256=before['binding_sha256'])
        stage = 'OWNED_OBSERVER_TRANSPORT_INCOMPLETE'
        report = transport.report()
        if report['collection_gap'] or report['cleanup_errors']:
            raise KubernetesBindingError()
    except (AttributeError, KeyError, OSError, RuntimeError, TypeError, ValueError) as error:
        if diagnostics is not None:
            diagnostics.append(stage)
            if reader_failure is not None:
                diagnostics.append(reader_failure)
            if isinstance(error, KubernetesBindingError) and error.command_diagnostic is not None:
                diagnostics.append(error.command_diagnostic)
        raise
    return {'schema': 'guard-bound-candidate-' + kind + '-collection/1', 'projection': projection,
        'environment_ref': deepcopy(transport.environment_ref), 'target_sha256': target_sha256,
        'binding_sha256': before['binding_sha256'], 'packet_sha256': sha256_hex(canonical_json(packet)),
        'reader_source_sha256': strategy['reader_source_sha256'],
        'installed_source_comparisons': [row['source_comparison'] for row in (before, after)],
        'bootstrap_asset_comparisons': [row['asset_comparison'] for row in (before, after)],
        'started_at': started.isoformat(), 'finished_at': utcnow().isoformat(),
        'data_origin': 'EXAMPLE' if transport.process_observation_origin == 'EXAMPLE' else 'DECLARED',
        'container_identity_stable': True, 'producer_authenticated': False,
        'runtime_qualified': False, 'gpu_execution': False}
