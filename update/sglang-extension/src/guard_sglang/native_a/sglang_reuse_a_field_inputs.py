"""Owned strict-policy field inputs; never send, retry or log token contents.

The tokenizer response belongs only to the fixed owned 'ping' control. Its
private IDs may build the selected test payload, but are absent from repr and
public manifests. Source/transport claims are not producer authentication.
"""
from copy import deepcopy
from dataclasses import dataclass, field
from pathlib import Path
import re

from guard.models import canonical_json, sha256_hex
from guard.runtime.bounded import strict_json
from guard.adapters.vllm_file_read_sensor import dependency
from guard.executors.request_field_probe import nested_fields, UNAPPROVED_REVISION
from .sglang_reuse_a_options_preparation import _scope
from .sglang_reuse_a_input_consumer import validate_policy, _field_control_body
from .sglang_reuse_a_send_wait import _hash

CATALOG_SHA256 = 'b74216a85f77608eac9947a314a384d7d029859e72ae4fdebe69937db1cf3c96'


def source_release(version):
    raw = dependency(Path(__file__).parent / 'assets' / 'sglang_reuse_a_field_preparation_sources.json',
                     CATALOG_SHA256)
    data = strict_json(raw, limit=65536)
    if data.get('schema') != 'guard-sglang-field-preparation-source-candidates/1':
        raise ValueError('SGLANG_FIELD_INPUT_SOURCE_INVALID')
    rows = [row for row in data['releases'] if row['version'] == version]
    if len(rows) != 1 or rows[0]['source_status'] != 'TAG_SOURCE_CANDIDATE':
        raise ValueError('SGLANG_FIELD_INPUT_VERSION_UNSUPPORTED')
    return rows[0]


def _alias(value):
    if type(value) is not str or re.fullmatch('[A-Za-z0-9_./:-]{1,160}', value) is None:
        raise ValueError('SGLANG_FIELD_INPUT_MODEL_INVALID')
    return value


def tokenizer_control_request(scope, *, model_alias):
    selected, digest = _scope(scope)
    release = source_release(selected['version'])
    return {'method': 'POST', 'path': '/tokenize',
        'body': {'model': _alias(model_alias), 'prompt': 'ping',
                 'add_special_tokens': False, 'return_token_strs': False},
        'scope_sha256': digest, 'required_installed_sources': release['sources'],
        'window_meaning': 'reported tokenizer model_max_length, not an enforced engine request budget',
        'dispatch_performed': False, 'producer_authenticated': False}


@dataclass(frozen=True)
class OwnedTokenFixture:
    version: str
    scope_sha256: str
    context_binding_sha256: str
    model_alias_sha256: str
    response_sha256: str
    source_receipt_sha256: str
    token_ids: tuple = field(repr=False)
    vocab_size: int | None = None
    vocab_original_sha256: str | None = None


def vocab_boundary_original(raw):
    """Read only a bounded model-config original; never infer vocab from absence."""
    if type(raw) is not bytes or not 0 < len(raw) <= 1024**2:
        raise ValueError('SGLANG_FIELD_VOCAB_ORIGINAL_INVALID')
    try:
        doc = strict_json(raw, limit=1024**2)
    except (ValueError, TypeError):
        raise ValueError('SGLANG_FIELD_VOCAB_ORIGINAL_INVALID') from None
    if (type(doc) is not dict or type(doc.get('vocab_size')) is not int
            or not 1 <= doc['vocab_size'] < 2**31
            or not ({'model_type', 'architectures'} & set(doc))):
        raise ValueError('SGLANG_FIELD_VOCAB_ORIGINAL_INVALID')
    return doc['vocab_size'], sha256_hex(raw)


def _fixture_context(scope):
    # Owned control input can be reused by fresh case attempts in this exact
    # Plan/policy/environment/target/source/private-session/process context.
    # This is input preparation, never a cross-attempt observation join.
    selected, _ = _scope(scope)
    return sha256_hex(canonical_json({k: v for k, v in selected.items()
        if k not in {'attempt_id', 'path', 'window_ns', 'max_selections'}}))


def token_fixture_from_original(raw, scope, *, model_alias, receipt, expected_engine_window,
        vocab_original=None):
    """Validate bounded private IDs from that exact own control and receipt.

    The original HTTP/source receipt is supplied by Main's protected approved
    transport. This consistency check never authenticates its issuer/channel.
    No inferred vocab limit or expected model revision is inserted; a vocab
    boundary is available only from the explicit supplied config original.
    """
    request = tokenizer_control_request(scope, model_alias=model_alias)
    keys = {'schema', 'version', 'scope_sha256', 'method', 'path', 'request_body_sha256',
            'response_body_sha256', 'response_bytes', 'status', 'response_complete', 'source_receipt_sha256'}
    if (type(raw) is not bytes or not 0 < len(raw) <= 65536 or type(receipt) is not dict
            or set(receipt) != keys or receipt['schema'] != 'guard-sglang-owned-tokenizer-receipt/1'
            or receipt['version'] != scope['version'] or receipt['scope_sha256'] != request['scope_sha256']
            or receipt['method'] != request['method'] or receipt['path'] != request['path']
            or receipt['request_body_sha256'] != sha256_hex(canonical_json(request['body']))
            or receipt['response_body_sha256'] != sha256_hex(raw)
            or type(receipt['response_bytes']) is not int or receipt['response_bytes'] != len(raw)
            or type(receipt['status']) is not int or receipt['status'] != 200
            or receipt['response_complete'] is not True or not _hash(receipt['source_receipt_sha256'])
            or type(expected_engine_window) is not int or not 1 < expected_engine_window < 2**31):
        raise ValueError('SGLANG_FIELD_TOKENIZER_RECEIPT_INVALID')
    doc = strict_json(raw, limit=65536)
    if (type(doc) is not dict or set(doc) != {'tokens', 'count', 'max_model_len'}
            or type(doc['tokens']) is not list or not 1 <= len(doc['tokens']) <= 64
            or any(type(t) is not int or not 0 <= t < 2**31 for t in doc['tokens'])
            or type(doc['count']) is not int or doc['count'] != len(doc['tokens'])
            or doc['count'] + 1 > expected_engine_window
            or type(doc['max_model_len']) is not int or not expected_engine_window <= doc['max_model_len'] < 2**64):
        raise ValueError('SGLANG_FIELD_TOKENIZER_RESPONSE_INVALID')
    vocab_size = vocab_sha256 = None
    if vocab_original is not None:
        vocab_size, vocab_sha256 = vocab_boundary_original(vocab_original)
    return OwnedTokenFixture(scope['version'], request['scope_sha256'], _fixture_context(scope),
                             sha256_hex(model_alias.encode()), sha256_hex(raw),
                             receipt['source_receipt_sha256'], tuple(doc['tokens']),
                             vocab_size=vocab_size, vocab_original_sha256=vocab_sha256)


class FieldInputPlan:
    """Private payload builder and public provenance-only EXAMPLE manifest."""
    def __init__(self, check, values, scope, *, model_alias, token_fixture=None):
        self.scope, self.scope_sha = _scope(scope)
        if self.scope['path'] != '/v1/chat/completions':
            raise ValueError('SGLANG_FIELD_INPUT_ROUTE_UNSUPPORTED')
        source_release(self.scope['version'])
        self.fields = validate_policy(check, values)
        self.rejection_codes = tuple(values['rejection_codes'])
        self.check_id = check.id
        self.policy_sha = sha256_hex(canonical_json(values))
        allowed = values['reused_token_allowed'] if check.id == 'REQ-08' else values['code_selection_allowed']
        if allowed is not False:
            raise ValueError('SGLANG_FIELD_INPUT_ALLOWED_PROFILE_UNSUPPORTED')
        self.model = _alias(model_alias)
        self.fixture = token_fixture
        if token_fixture is not None:
            if (check.id != 'REQ-08' or type(token_fixture) is not OwnedTokenFixture
                    or token_fixture.version != self.scope['version']
                    or not _hash(token_fixture.scope_sha256)
                    or token_fixture.context_binding_sha256 != _fixture_context(self.scope)
                    or token_fixture.model_alias_sha256 != sha256_hex(self.model.encode())
                    or any(not _hash(v) for v in (token_fixture.response_sha256, token_fixture.source_receipt_sha256))
                    or type(token_fixture.token_ids) is not tuple or not 1 <= len(token_fixture.token_ids) <= 64
                    or any(type(t) is not int or not 0 <= t < 2**31 for t in token_fixture.token_ids)):
                raise ValueError('SGLANG_FIELD_INPUT_TOKEN_FIXTURE_UNMATCHED')
        self.cases = {str(i) + '-' + phase: (i, phase) for i in range(len(self.fields))
                      for phase in ('before', 'challenge', 'after')}

    def manifest(self):
        fixture = self.fixture
        return {'schema': 'guard-sglang-owned-field-input-plan/1', 'check_id': self.check_id,
            'version': self.scope['version'], 'scope_sha256': self.scope_sha,
            'policy_values_sha256': self.policy_sha, 'fields': list(self.fields),
            'cases': [{'case_id': name, 'field_index': i, 'field': self.fields[i], 'phase': phase}
                      for name, (i, phase) in self.cases.items()],
            'token_fixture': None if fixture is None else {
                'count': len(fixture.token_ids), 'response_sha256': fixture.response_sha256,
                'source_receipt_sha256': fixture.source_receipt_sha256,
                'preparation_scope_sha256': fixture.scope_sha256},
            'challenge_input_ready': self.check_id == 'SUP-08' or fixture is not None,
            'token_values_exported': False, 'requests_sent': False, 'automatic_retry': False,
            'producer_authenticated': False, 'whole_scope_complete': False,
            'dispatch_requirements': ['approved current target/actor and fresh sealed attempt per case',
                'actual current source/transport receipt for the own tokenizer control if REQ08',
                'same-request strict decision and downstream absence plus before/after normal originals',
                'legacy input observer prefixes need a separately verified strict Gateway ID bridge']}

    def build_body(self, case_id):
        if type(case_id) is not str or case_id not in self.cases:
            raise ValueError('SGLANG_FIELD_INPUT_CASE_INVALID')
        index, phase = self.cases[case_id]
        body = _field_control_body(self.check_id, self.model)
        if phase == 'challenge':
            if self.check_id == 'REQ-08' and self.fixture is None:
                raise ValueError('SGLANG_FIELD_INPUT_TOKEN_FIXTURE_REQUIRED')
            value = list(self.fixture.token_ids) if self.check_id == 'REQ-08' else UNAPPROVED_REVISION
            body.update(nested_fields([self.fields[index]], value))
        return deepcopy(body)


def prepare_field_inputs(check, values, scope, *, model_alias, token_fixture=None):
    return FieldInputPlan(check, values, scope, model_alias=model_alias, token_fixture=token_fixture)
