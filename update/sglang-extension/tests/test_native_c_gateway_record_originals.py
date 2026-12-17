"""Reused C EXAMPLE builders; no Gateway/store/capability/sink producer."""
import ast
from copy import deepcopy
from datetime import datetime, timezone
import json
from types import SimpleNamespace
import threading
import pytest
from guard.models import canonical_json as wire, sha256_hex as digest
from tests.builders import ROOT
# This module reuses the C OBS-11 witness test stack that main does not carry.
# Skip only when the stack is absent; any other failure stays visible.
_WITNESS_STACK = (
    ROOT / 'tests' / 'test_sglang_reuse_c_obs11_witness.py',
    ROOT / 'tools' / 'sglang_reuse_c_obs11_witness.py',
    ROOT / 'src' / 'guard' / 'adapters' / 'sglang_audit_auth_obs11_witness.py',
)
if not all(path.is_file() for path in _WITNESS_STACK):
    # Module-level marker: collect normally, skip only this module's tests.
    # A collection-time pytest.skip would also break the modules that import data().
    pytestmark = pytest.mark.skip(reason='SGLANG_OBS11_WITNESS_STACK_NOT_IN_MAIN')
from guard_sglang.native_c import gateway_record_originals as gateway
from guard_sglang.obs11_notice_contract import scope_digest


def data(version, monkeypatch):
    # Only existing pure Runtime build functions are called. No Runtime install,
    # Writer constructor, app/engine launch, store or actual request is used.
    monkeypatch.syspath_prepend(str(ROOT.parent / 'runtime/src'))
    ns = dict(datetime=datetime, timezone=timezone, json=json, wire=wire, digest=digest,
        SimpleNamespace=SimpleNamespace, threading=threading,
        sha256_hex=digest, scope_digest=scope_digest)
    for name, constants, functions in [
        ('test_sglang_reuse_c_obs11_witness.py', {'E','BOOT','PINS','PROCESSES'}, {'epoch','mono','stamp','clock','example'}),
        ('test_sglang_reuse_c_runtime_originals.py', set(), {'originals','journal'}),
        ('test_sglang_reuse_c_obs11_gateway_records.py', set(), {'inputs'})]:
        path = ROOT / 'tests' / name; tree = ast.parse(path.read_text(encoding='utf-8'))
        nodes = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name in functions
            or isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id in constants for t in n.targets)]
        exec(compile(ast.Module(body=nodes, type_ignores=[]), str(path), 'exec'), ns)
    # Existing fixture's principal: hash domain, not an identity issuer.
    ns['principal_sha256'] = lambda value: digest(('principal:' + value).encode())
    return ns['inputs'](version)


@pytest.mark.parametrize('version', ['0.5.22','0.5.23'])
@pytest.mark.parametrize('state', ['normal', 'wrong_response', 'missing_start', 'wrong_policy'])
def test_native_gateway_policy_result_originals_remain_limited_without_actual_sinks_or_issuer(version, state, monkeypatch):
    args = data(version, monkeypatch); before = deepcopy(args)
    if state == 'wrong_response': args['response_body_raw'] = wire({'id':'different','model':'test-model'})
    if state == 'missing_start': args['journal_raw'] = args['journal_raw'].splitlines(keepends=True)[1]
    if state == 'wrong_policy': args['runtime_policy_raw'] = wire({'target_id':'different'})
    if state != 'normal':
        with pytest.raises(ValueError): gateway.review_gateway_records(**args)
        return
    reviewed = gateway.review_gateway_records(**args); assert args == before
    assert reviewed['normal_request_response_correlated']
    assert {r['record'] for r in reviewed['records']} == {'policy','result'}
    assert not reviewed['source_and_client_authenticated'] and not reviewed['independent_client_verified']
    assert all(not r['normal_record_qualified'] and not r['sink_receipt_present'] for r in reviewed['records'])
    assert not reviewed['policy_load_or_approval_event_verified'] and not reviewed['all_required_records_collected']
    assert not reviewed['notice_or_dependency_qualified'] and not reviewed['whole_scope_complete']
    # Only hashes/projections leave this consumer, never owned example bodies.
    encoded = wire(reviewed)
    assert b'EXAMPLE-PRIVATE-INPUT' not in encoded and b'EXAMPLE-PRIVATE-OUTPUT' not in encoded


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_mismatched_journal_capture_descriptor_cannot_supply_the_journal_role(version,monkeypatch):
    from guard_sglang.native_c.collection_capture import VerifiedCapture
    args=data(version,monkeypatch)
    # Negative-only descriptor stub, not a real publisher/receipt capability.
    authority=b'EXAMPLE-rejected-journal-capability';pins={'gateway_journal':'4'*64}
    def wrong_identity(role,scope,originals):
        if role!='gateway_journal':return None
        return VerifiedCapture(scope,role,originals,'0'*64,'a'*64,'4'*64,digest(authority))
    reviewed=gateway.review_gateway_records(**args,verify_live_capture=wrong_identity,
        trusted_source_pins=pins,capture_receipts={'gateway_journal':authority})
    assert 'gateway_journal' not in reviewed['verified_capture_receipts']
    assert not reviewed['source_and_client_authenticated'] and not reviewed['all_required_records_collected']
