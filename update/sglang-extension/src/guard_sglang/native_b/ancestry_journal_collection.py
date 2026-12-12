"""Actual private journal read -> existing B126 source/episode inputs.

The independent collector is not writer authority, termination or cleanup.
Main retains original stdout beside the existing normal episode artifacts.
"""
import base64
from copy import deepcopy
from importlib.resources import files
import stat
from guard.models import canonical_json, sha256_hex
from guard.runtime.bounded import strict_json
from . import ancestry_journal, ancestry_journal_observation as raw, supply, config_replay
from .collection import _context, _integer
from ._journal_collection import fixed_journal_reader

SCHEMA = 'guard-sglang-ancestry-journal-collection/1'


def ancestry_journal_collection_contract(*, config_raw, config_sha256):
    config = config_replay._original(config_raw, config_sha256, 262144)
    raw.validate_config(config)
    if canonical_json(config) != config_raw:
        raise ValueError('SGLANG_ANCESTRY_COLLECTION_CONFIG_UNVERIFIED')
    helper = files(__package__).joinpath('ancestry_journal_observation.py').read_bytes()
    source = fixed_journal_reader(config_raw, config_sha256, base_source=supply.lifecycle_base(),
        helper_source=helper, schema=SCHEMA)
    return {'schema': SCHEMA, 'config_raw': config_raw, 'config_sha256': config_sha256,
        'reader_source': source, 'reader_source_sha256': sha256_hex(source.encode()),
        'reader_arguments': ['-I', '-B', '-'], 'reader_input': 'utf8_source_on_stdin',
        'execution_mode': 'owned_container_stdlib_readonly', 'producer_authenticated': False,
        'whole_check_verified': False}


def project_ancestry_journal_collection(*, config_raw, config_sha256, capture_raw,
        capture_sha256, reader_source_sha256, projection_inputs):
    recipe = ancestry_journal_collection_contract(config_raw=config_raw, config_sha256=config_sha256)
    config = strict_json(config_raw)
    if (type(capture_raw) is not bytes or not 0 < len(capture_raw) <= 524288
            or sha256_hex(capture_raw) != capture_sha256
            or reader_source_sha256 != recipe['reader_source_sha256']):
        raise ValueError('SGLANG_ANCESTRY_COLLECTION_CAPTURE_UNVERIFIED')
    packet = strict_json(capture_raw)
    if (type(packet) is not dict or set(packet) != {'schema','config_sha256','journal_b64','collector_packet'}
            or packet['schema'] != SCHEMA or packet['config_sha256'] != config_sha256
            or type(packet['journal_b64']) is not str):
        raise ValueError('SGLANG_ANCESTRY_COLLECTION_PACKET_UNVERIFIED')
    try:
        original = base64.b64decode(packet['journal_b64'], validate=True)
        if base64.b64encode(original).decode() != packet['journal_b64']: raise ValueError
    except (ValueError, UnicodeError):
        raise ValueError('SGLANG_ANCESTRY_COLLECTION_ENCODING_UNVERIFIED') from None
    p = packet['collector_packet']; expected = config['expected_context']
    if (type(p) is not dict or set(p) != {'sha256','collector_before','collector_after','started_ns','finished_ns','file_identity','producer_authenticated'}
            or p['sha256'] != sha256_hex(original) or not 0 < len(original) <= raw.MAX_JOURNAL
            or not _context(p['collector_before']) or p['collector_before'] != p['collector_after']
            or any(not _integer(p[k]) for k in ('started_ns','finished_ns')) or p['started_ns'] > p['finished_ns']
            or p['producer_authenticated'] is not False or type(p['file_identity']) is not list
            or len(p['file_identity']) != 8 or any(not _integer(v) for v in p['file_identity'])
            or p['file_identity'][2] != p['collector_before']['uid'] or p['file_identity'][2] != expected['uid']
            or not stat.S_ISREG(p['file_identity'][3]) or stat.S_IMODE(p['file_identity'][3]) != 0o600
            or p['file_identity'][4] != 1 or p['file_identity'][5] != len(original)
            or any(p['collector_before'][k] != expected[k] for k in ('boot_sha256','pid_namespace','time_namespace','time_offsets_sha256'))):
        raise ValueError('SGLANG_ANCESTRY_COLLECTION_READER_UNVERIFIED')
    if (type(projection_inputs) is not dict or set(projection_inputs) != ancestry_journal.PROJECTION_KEYS
            or type(projection_inputs['contract']) is not dict
            or set(projection_inputs['contract']) != {'config','config_sha256','source_sha256'}
            or projection_inputs['contract'].get('config') != config
            or projection_inputs['contract'].get('config_sha256') != config_sha256):
        raise ValueError('SGLANG_ANCESTRY_COLLECTION_SELECTION_UNVERIFIED')
    bundle = {'original_raw': original, 'projection_inputs': deepcopy(projection_inputs)}
    review = ancestry_journal.project_bundle(bundle)
    # B126 has checked the exact canonical chain. Collection must follow its
    # last event on the independently matched clock, never repair a timestamp.
    if strict_json(original.splitlines()[-1])['monotonic_ns'] > p['started_ns']:
        raise ValueError('SGLANG_ANCESTRY_COLLECTION_CLOCK_UNVERIFIED')
    return {'schema': SCHEMA, 'ancestry_journal_bundle': bundle, 'review': review,
        'capture_raw': capture_raw, 'capture_sha256': capture_sha256,
        'collector_packet': deepcopy(p), 'producer_authenticated': False, 'whole_check_verified': False}
