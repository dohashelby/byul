"""Exact persisted METHOD/path vs literal ASGI path; local EXAMPLE only.

Real unchanged Runtime record and validator ABI, no HTTP/engine/field evidence.
"""
from copy import deepcopy
from dataclasses import replace
import json
import pytest
from guard.models import canonical_json, sha256_hex
from guard_sglang.native_a.sglang_reuse_a_gateway_case_binding import (
    signed_gateway_case_header, _CaseIO, SglangOwnedGatewayCaseBinding)
from guard_sglang.native_a.sglang_reuse_a_gateway_permits import SglangOwnedPermitRecords
from guard_sglang.native_a.sglang_reuse_a_field_review import review_field_case
from test_native_a_gateway_case_binding import setup, IO
from test_native_a_reused_executor import trial


ROUTES = ('canonical', 'literal-path', 'get', 'lowercase', 'extra-space', 'other-path', 'missing')


def record_route(record, path, variant):
    value = {'canonical': 'POST '+path, 'literal-path': path, 'get': 'GET '+path,
             'lowercase': 'post '+path, 'extra-space': 'POST  '+path,
             'other-path': 'POST /v1/completions'}
    if variant == 'missing':
        record.pop('route', None)
    else:
        record['route'] = value[variant]


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
@pytest.mark.parametrize('variant', ROUTES)
def test_only_exact_persisted_route_claims_actual_read_body_and_registers(version, variant, tmp_path):
    plan, scopes, key, binding, records, flow, wrapped, request, order, published, failure = setup(tmp_path, version)
    req = request('0-before'); raw = canonical_json(req.body); rid = 'a'*32
    header = signed_gateway_case_header(req, encoded_body=raw, scope=scopes[req.case_id], key=key)
    # Unchanged real _start_request records qualified route and publishes before relay.
    assert wrapped.chat(IO(raw, header), rid) is raw
    assert order == [('commit', '0-before'), ('original-relay', rid)]
    rows, corrupt = records.original.store.read_all(); assert not corrupt
    record = deepcopy(rows[-1]); assert record['route'] == 'POST '+plan.scope['path']
    record_route(record, plan.scope['path'], variant)
    # A fresh own case performs its actual body read, with literal ASGI path.
    binding = SglangOwnedGatewayCaseBinding(scopes, key=key)
    state = binding._begin(header, plan.scope['path'], rid); assert state is not None
    assert _CaseIO(IO(raw, header), state).read_request_body(len(raw)) is raw
    token = binding.current.set(state)
    try:
        assert (binding.claim(record) is not None) is (variant == 'canonical')
    finally:
        binding.current.reset(token)
    # Exercise the sequential observer independently; same original append ABI.
    seen = []
    def publish(name, wire):
        seen.append(name)
        return dict(case_id=name, permit_sha256=sha256_hex(wire), committed=True)
    observer = SglangOwnedPermitRecords(records.original, scopes=scopes, key=key,
        expected=records.expected, publish=publish, source_receipt_sha256='a'*64)
    assert observer.append(record) is True
    assert seen == (['0-before'] if variant == 'canonical' else [])
    assert observer.registration_snapshot()['consumed_case_slots'] == int(variant == 'canonical')
    assert binding._begin(header, 'POST '+plan.scope['path'], 'b'*32) is None


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
@pytest.mark.parametrize('case_id', ['0-before', '0-challenge'])
@pytest.mark.parametrize('variant', ROUTES)
def test_field_review_requires_exact_route_for_normal_and_control(version, case_id, variant, tmp_path):
    plan, expected, originals, caps, pathcap = trial(tmp_path, version)
    rows = [json.loads(line) for line in originals[case_id].splitlines()]
    for row in rows:
        record_route(row, plan.scope['path'], variant)
    raw = b'\n'.join(canonical_json(row) for row in rows)
    capture = replace(caps[case_id], journal_sha256=sha256_hex(raw))
    result = review_field_case(plan, case_id, raw, expected=expected, capture=capture)
    assert result['qualified'] is (variant == 'canonical')
    if variant == 'canonical':
        assert result['decision'] == ('normal_completed' if case_id.endswith('before') else 'rejected_before_relay')
    else:
        assert result['gaps'] == ['field_original_identity_policy_or_actor_mismatch']
