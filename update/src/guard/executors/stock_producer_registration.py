"""Stock-overlay producer registration for REQ-08·09·10·19·20 (2026-12-04 user decision).

"남은 PASS 경로 세 갈래를 연다", third branch: the producer-hashed sensor files these
checks read may change, and the changed producers are re-qualified on the GPU and
registered per engine image. Until a registration row names the producer's *current*
source SHA-256 for the target's image, the stock overlay path of these checks does not
run: the pre-access gate (`kubernetes_lab_targets`) stops it as NOT_RUN with
`LAB_CAUSE_STOCK_PRODUCER_UNREGISTERED`, and each executor refuses again on its own.

Rules kept here, not in the qualification tool:
- The live registry (`adapters/assets/stock_producer_registrations.json`) is never
  written by code. The qualification tool (`tools/producer_requalification.py`) writes
  candidate rows to a separate review file; a reviewed commit moves them here.
- A row is accepted only with every negative control true, every positive case of its
  producer key true and the independent basis that producer needs (no self-observation
  only rows). A row of an older producer SHA stays as history and admits nothing.
- Registration is not authentication: rows keep `producer_authenticated: false` and
  `data_origin: DECLARED`, and evidence read under them stays DECLARED at most (D2).
- REQ-19·REQ-20 rows declare their judged scope: the V1 model runner and the actual
  cudagraph mode the qualified engine ran with. A different mode is not covered.
"""
from __future__ import annotations

import json
from pathlib import Path
import re

from guard.models import canonical_json, sha256_hex

SCHEMA = 'guard-stock-producer-registrations/1'
ROW_SCHEMA = 'guard-stock-producer-registration/1'
CANDIDATE_SCHEMA = 'guard-stock-producer-registration-candidates/1'
REGISTRY = Path(__file__).resolve().parents[1] / 'adapters' / 'assets' / 'stock_producer_registrations.json'
UNREGISTERED = 'STOCK_PRODUCER_UNREGISTERED'
REGISTRY_INVALID = 'STOCK_PRODUCER_REGISTRY_INVALID'
IMAGE_UNAVAILABLE = 'STOCK_PRODUCER_IMAGE_UNAVAILABLE'
PRODUCER_UNAVAILABLE = 'STOCK_PRODUCER_IDENTITY_UNAVAILABLE'
SCOPE_UNDECLARED = 'STOCK_PRODUCER_SCOPE_UNDECLARED'
# Check -> producer keys whose current identity must be registered for the target image.
CHECK_PRODUCERS = {
    'REQ-08': ('native_input',),
    'REQ-09': ('native_input',),
    # Sampling limits are joined to the existing V1 runner consumption rows (unchanged callback).
    'REQ-10': ('sampling_limits', 'runner_consumption'),
    'REQ-19': ('v1_kernel_graph',),
    'REQ-20': ('v1_kernel_graph',),
}
PRODUCER_KEYS = ('native_input', 'sampling_limits', 'runner_consumption', 'v1_kernel_graph')
# Negative controls every qualification must show (critique C, decision "음성 대조를 필수로").
NEGATIVE_CONTROLS = ('tampered_observer_source_refused', 'missing_record_incomplete')
# Per producer key: the positive qualification cases and the basis independent of the observer itself.
REQUIRED_EVIDENCE = {
    'native_input': {
        'positive': ('normal_before_after', 'token_id_rejection_all_pairs', 'length_rejection_all_pairs',
                     'reused_field_matrix_sent'),
        'independent_basis': ('outer_http_status',)},
    'sampling_limits': {
        'positive': ('in_bounds_values_consumed', 'out_of_bounds_rejected_without_runner_row',
                     'positive_control_in_same_window', 'concurrent_and_after_normal'),
        'independent_basis': ('concurrent_request', 'outer_http_response')},
    'runner_consumption': {
        'positive': ('in_bounds_values_consumed', 'join_exactly_one_fingerprint'),
        'independent_basis': ('outer_http_response',)},
    'v1_kernel_graph': {
        # graph_output_consumed: REQ-20 CONSUME point (2026-12-07 user decision), every replay step consumed.
        'positive': ('declared_points_observed', 'boundary_both_sides', 'capture_skipped_without_sync',
                     'graph_replay_observed', 'graph_output_consumed'),
        'independent_basis': ('independent_recomputation',)},
}
SCOPES = {
    'native_input': 'selected-original-http-input-validation-source-calls',
    'sampling_limits': 'v1-engine-entry-and-stop-sampling-limits',
    'runner_consumption': 'v1-runner-received-and-sampler-applied-values',
}
RUNNER_SCOPE = 'v1'
CUDAGRAPH_MODES = frozenset({'NONE', 'PIECEWISE', 'FULL', 'FULL_DECODE_ONLY', 'FULL_AND_PIECEWISE'})
_IMAGE = re.compile(r'(?:docker\.io/)?[a-z0-9][a-z0-9._/-]{0,254}@sha256:[0-9a-f]{64}')
# Engine identifier form of the shared contract (no fixed engine list here, CLAUDE.md 1).
_ENGINE = re.compile(r'[a-z][a-z0-9_.-]{0,63}')
_SHA = re.compile(r'[0-9a-f]{64}')
_VERSION = re.compile(r'[0-9]+\.[0-9]+\.[0-9]+')
ROW_KEYS = frozenset({'schema', 'producer_key', 'producer', 'engine', 'version', 'image', 'scope',
                      'qualification_export_sha256', 'qualification_review_sha256', 'positive_cases',
                      'negative_controls', 'independent_basis', 'data_origin', 'producer_authenticated'})


def normalize_image(image):
    """The image digest reference without the `docker.io/` prefix, or None."""
    return image.removeprefix('docker.io/') if type(image) is str and _IMAGE.fullmatch(image) else None


def _producer_functions():
    from guard.collectors import gpu_input_producers, native_input, requal_producers
    return {'native_input': native_input.producer,
            'sampling_limits': requal_producers.sampling_limits_producer,
            'runner_consumption': gpu_input_producers.consumption_producer,
            'v1_kernel_graph': requal_producers.v1_kernel_graph_producer}


def current_producers(keys=PRODUCER_KEYS):
    """{key: {name, version, source_sha256}} computed from the bytes in this checkout."""
    functions = _producer_functions()
    return {key: functions[key]() for key in keys}


def _valid_producer(value):
    return (type(value) is dict and set(value) == {'name', 'version', 'source_sha256'}
            and type(value['name']) is str and type(value['version']) is str
            and type(value['source_sha256']) is str and _SHA.fullmatch(value['source_sha256']) is not None)


def _valid_scope(key, scope):
    if key == 'v1_kernel_graph':
        return (type(scope) is dict and set(scope) == {'runner', 'cudagraph_mode'}
                and scope['runner'] == RUNNER_SCOPE and scope['cudagraph_mode'] in CUDAGRAPH_MODES)
    return scope == SCOPES.get(key)


def validate_row(row):
    """One registration (or candidate) row; raises ValueError when any rule fails."""
    if type(row) is not dict or set(row) != ROW_KEYS or row['schema'] != ROW_SCHEMA:
        raise ValueError(REGISTRY_INVALID)
    key = row['producer_key']
    if key not in REQUIRED_EVIDENCE or not _valid_producer(row['producer']):
        raise ValueError(REGISTRY_INVALID)
    required = REQUIRED_EVIDENCE[key]
    if (type(row['engine']) is not str or not _ENGINE.fullmatch(row['engine'])
            or type(row['version']) is not str or not _VERSION.fullmatch(row['version'])
            or normalize_image(row['image']) is None or not _valid_scope(key, row['scope'])
            or any(type(row[k]) is not str or not _SHA.fullmatch(row[k])
                   for k in ('qualification_export_sha256', 'qualification_review_sha256'))
            or type(row['positive_cases']) is not dict or set(row['positive_cases']) != set(required['positive'])
            or any(value is not True for value in row['positive_cases'].values())
            or type(row['negative_controls']) is not dict or set(row['negative_controls']) != set(NEGATIVE_CONTROLS)
            or any(value is not True for value in row['negative_controls'].values())
            or row['independent_basis'] != sorted(required['independent_basis'])
            or row['data_origin'] != 'DECLARED' or row['producer_authenticated'] is not False):
        raise ValueError(REGISTRY_INVALID)
    return row


def load_registry(path=REGISTRY):
    """Validated rows of the live registry. Any invalid row invalidates the whole file (fail closed)."""
    document = json.loads(Path(path).read_bytes())
    if type(document) is not dict or set(document) != {'schema', 'rows'} or document['schema'] != SCHEMA \
            or type(document['rows']) is not list:
        raise ValueError(REGISTRY_INVALID)
    rows = [validate_row(row) for row in document['rows']]
    keys = [(row['producer_key'], row['producer']['source_sha256'], normalize_image(row['image'])) for row in rows]
    if len(set(keys)) != len(keys):
        raise ValueError(REGISTRY_INVALID)
    return rows


def registration(check_id, image, *, rows=None, producers=None, cudagraph_mode=None):
    """{'registered', 'cause', 'rows', 'producers'} for one check on one engine image.

    `rows` defaults to the live registry and `producers` to the current checkout identities.
    REQ-19·REQ-20 rows cover only the declared cudagraph mode; with `cudagraph_mode` given
    a row of another mode does not count. Never raises for a registry or identity problem:
    those are causes.
    """
    keys = CHECK_PRODUCERS.get(check_id)
    if keys is None:
        raise ValueError('STOCK_PRODUCER_CHECK_UNSUPPORTED')
    result = {'registered': False, 'cause': None, 'rows': [], 'producers': {}}
    wanted = normalize_image(image)
    if wanted is None:
        result['cause'] = IMAGE_UNAVAILABLE
        return result
    try:
        rows = load_registry() if rows is None else [validate_row(row) for row in rows]
    except (OSError, ValueError, TypeError):
        result['cause'] = REGISTRY_INVALID
        return result
    try:
        producers = current_producers(keys) if producers is None else {key: producers[key] for key in keys}
        if not all(_valid_producer(value) for value in producers.values()):
            raise ValueError
    except Exception:
        result['cause'] = PRODUCER_UNAVAILABLE
        return result
    result['producers'] = producers
    matched = []
    for key in keys:
        found = [row for row in rows if row['producer_key'] == key and row['producer'] == producers[key]
                 and normalize_image(row['image']) == wanted]
        if key == 'v1_kernel_graph' and cudagraph_mode is not None:
            found = [row for row in found if row['scope']['cudagraph_mode'] == cudagraph_mode]
        if len(found) != 1:
            result['cause'] = UNREGISTERED
            return result
        matched.append(found[0])
    result.update(registered=True, rows=matched)
    return result


def registration_gap(check_id, image, **kwargs):
    """None when registered; otherwise the cause code."""
    result = registration(check_id, image, **kwargs)
    return None if result['registered'] else result['cause']


def registration_summary(result):
    """The report fragment: row digests and producer identities, never a claim of authentication."""
    return {'schema': ROW_SCHEMA, 'registered': result['registered'], 'cause': result['cause'],
            'row_sha256': [sha256_hex(canonical_json(row)) for row in result['rows']],
            'producers': result['producers'], 'producer_authenticated': False, 'data_origin_ceiling': 'DECLARED'}
