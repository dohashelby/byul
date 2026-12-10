"""Finite private metadata state; permit fixtures confer no real authority."""
import ast,os
from copy import deepcopy
from pathlib import Path
import pytest
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_a.sglang_reuse_a_case_cohort import CaseInvocationRegistry,signed_case_permit,publish_case_permit
from guard_sglang.native_a.sglang_reuse_a_identity_sensor import fingerprint
from test_native_a_exact_asgi import fixture,context


def registry(tmp_path,version):
    root=tmp_path/'permits';root.mkdir(mode=0o700)
    scope=fixture(version)[0].scope
    scopes={name:{**deepcopy(scope),'attempt_id':scope['attempt_id']+'/'+name} for name in ('0-before','0-after')}
    obj=CaseInvocationRegistry(scopes,key=b'x'*32,directory=root,
        fingerprint=lambda domain,raw:fingerprint(b'x'*32,domain,raw),context_provider=context)
    return obj,root


def publish(obj,root,name,header):
    raw=signed_case_permit(case_id=name,scope=obj.scopes[name],header_sha256=sha256_hex(header),
        registration_sha256='a'*64,verification_receipt_sha256='b'*64,key=b'x'*32)
    publish_case_permit(root,name,raw)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_unregistered_snapshot_is_explicit_none_not_absence_of_requests_or_permission(version,tmp_path):
    obj,_=registry(tmp_path,version);value=obj.snapshot()
    assert value['cases']=={'0-before':None,'0-after':None}
    assert value['schema']=='guard-sglang-exact-case-cohort/1' and value['gaps']==[]
    assert not value['producer_authenticated'] and not value['request_authorization_verified'] and not value['whole_scope_complete']
    value['cases'].clear();assert len(obj.snapshot()['cases'])==2


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_existing_exact_receipt_and_consumed_state_are_preserved_without_exposing_header_or_key(version,tmp_path):
    obj,root=registry(tmp_path,version);header=b'1'*32;publish(obj,root,'0-before',header)
    # An unselected ordinary ID may load a protected permit, never select it.
    raw=dict(type='http',method='POST',path=obj.scope['path'],headers=[(b'x-request-id',b'2'*32)])
    assert obj.admit(raw) is None
    before=obj.snapshot();child=before['cases']['0-before']
    assert child==obj.children['0-before'].registration_receipt() and not child['consumed']
    assert before['cases']['0-after'] is None
    raw['headers']=[(b'x-request-id',header)];selected=obj.admit(raw)
    assert selected['case_id']=='0-before'
    after=obj.snapshot();assert after['cases']['0-before']['consumed']
    assert obj.admit(raw) is None and obj.snapshot()==after
    assert child['consumed'] is False  # detached earlier snapshot, no mutation.
    wire=canonical_json(after)
    assert header not in wire and b'x'*32 not in wire and not after['whole_scope_complete']
    assert all(after['cases']['0-before'][k] is False for k in ('request_authorization_verified','producer_authenticated','whole_scope_complete'))


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_duplicate_fixture_header_keeps_rejected_case_and_gap_distinct_from_consumed_case(version,tmp_path):
    obj,root=registry(tmp_path,version);header=b'1'*32
    for name in obj.scopes:publish(obj,root,name,header)
    obj.admit(dict(type='http',method='POST',path=obj.scope['path'],headers=[(b'x-request-id',header)]))
    snap=obj.snapshot();assert snap['cases']['0-before']['consumed'] and snap['cases']['0-after'] is None
    assert snap['gaps']==['case_header_collision'] and not snap['whole_scope_complete']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_preserved_actual_preimage_fails_on_the_same_existing_child_API(version,tmp_path):
    path=Path(os.environ['BYUL_A_CASE_SNAPSHOT_PREIMAGE']);tree=ast.parse(path.read_bytes())
    cls=next(n for n in tree.body if isinstance(n,ast.ClassDef) and n.name=='CaseInvocationRegistry')
    method=next(n for n in cls.body if isinstance(n,ast.FunctionDef) and n.name=='snapshot')
    scope={};exec(compile(ast.Module(body=[method],type_ignores=[]),str(path),'exec'),scope)
    obj,_=registry(tmp_path,version)
    assert not hasattr(obj.children['0-before'],'snapshot')
    with pytest.raises(AttributeError,match='snapshot'):scope['snapshot'](obj)
    assert obj.snapshot()['cases']=={'0-before':None,'0-after':None}
