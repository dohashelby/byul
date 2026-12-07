"""Fixed stdlib reader transport for the existing native getter journal.

No engine import, install, seal, stop or policy action. Main provides actual
source/actor/binding audits; recipe pins cannot stand for those observations.
"""
import base64
from guard.models import canonical_json, sha256_hex
from guard.runtime.bounded import strict_json
from . import plugin_environment as environment
from . import config_replay
from ._journal_collection import fixed_journal_reader

SCHEMA = 'guard-sglang-plugin-environment-collection/1'
MAX_CAPTURE = 524288


def plugin_environment_collection_contract(*, config_raw, config_sha256):
    c = config_replay._original(config_raw, config_sha256, 262144)
    environment.raw.validate_config(c, environment.journal)
    recipe = environment.plugin_environment_contract(
        **{k: c[k] for k in ('version', 'session', 'directory', 'expected_context')}, **c['scope'])
    if config_raw != recipe['config_raw']:
        raise ValueError('SGLANG_PLUGIN_ENV_COLLECTION_CONFIG_UNVERIFIED')
    # Embed only package-pinned stdlib assets. They live in separate local
    # module objects; no sys.modules or global engine registry replacement.
    reader = fixed_journal_reader(config_raw, config_sha256, base_source=recipe['base_source'],
        helper_source=recipe['helper_source'], schema=SCHEMA)
    return {'schema': SCHEMA, 'config_raw': config_raw, 'config_sha256': config_sha256,
        'reader_source': reader, 'reader_source_sha256': sha256_hex(reader.encode()),
        'reader_arguments': ['-I', '-B', '-'], 'reader_input': 'utf8_source_on_stdin',
        'execution_mode': 'owned_container_stdlib_readonly', 'producer_authenticated': False,
        'whole_check_verified': False}


def project_plugin_environment_collection(*, config_raw, config_sha256, capture_raw,
        capture_sha256, reader_source_sha256, source_before, source_after,
        actor_before, actor_after, binding_before_sha256, binding_after_sha256,
        transport_report, **selection):
    recipe = plugin_environment_collection_contract(config_raw=config_raw, config_sha256=config_sha256)
    if (type(capture_raw) is not bytes or not 0 < len(capture_raw) <= MAX_CAPTURE
            or sha256_hex(capture_raw) != capture_sha256
            or reader_source_sha256 != recipe['reader_source_sha256']):
        raise ValueError('SGLANG_PLUGIN_ENV_COLLECTION_CAPTURE_UNVERIFIED')
    packet = strict_json(capture_raw)
    if (type(packet) is not dict or set(packet) != {'schema', 'config_sha256', 'journal_b64', 'collector_packet'}
            or packet['schema'] != SCHEMA or packet['config_sha256'] != config_sha256
            or type(packet['journal_b64']) is not str):
        raise ValueError('SGLANG_PLUGIN_ENV_COLLECTION_PACKET_UNVERIFIED')
    try:
        original = base64.b64decode(packet['journal_b64'], validate=True)
        if base64.b64encode(original).decode('ascii') != packet['journal_b64']:
            raise ValueError
    except (ValueError, UnicodeError):
        raise ValueError('SGLANG_PLUGIN_ENV_COLLECTION_ENCODING_UNVERIFIED') from None
    envelope = {'source_before': source_before, 'source_after': source_after,
        'actor_before': actor_before, 'actor_after': actor_after,
        'binding_before_sha256': binding_before_sha256, 'binding_after_sha256': binding_after_sha256,
        'collector_packet': packet['collector_packet'], 'transport_report': transport_report,
        'data_origin': 'EXAMPLE'}
    envelope_raw = canonical_json(envelope)
    inputs = {**selection, 'config_raw': config_raw, 'config_sha256': config_sha256,
        'journal_raw': original, 'journal_sha256': sha256_hex(original),
        'envelope_raw': envelope_raw, 'envelope_sha256': sha256_hex(envelope_raw)}
    review = environment.replay_plugin_environment(**inputs)
    return {'schema': SCHEMA, 'executor_inputs': inputs, 'review': review,
        'capture_raw': capture_raw, 'capture_sha256': capture_sha256,
        'producer_authenticated': False, 'whole_check_verified': False}
