"""Mandatory live identity join, original own EXAMPLE fixtures only."""
from dataclasses import replace
import json,pytest
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_a.sglang_reuse_a_factory import executor_factory
from test_native_a_reused_live import live_setup
from test_native_a_field_inputs import check,values


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_another_source_valid_gateway_id_cannot_borrow_existing_same_case_native_trace_or_normal_qualifier(version,tmp_path,monkeypatch):
    plan,config,env,events,_=live_setup(tmp_path,monkeypatch,version)
    collector=config['collector'];old_send=collector.send_case;old_verify=collector.verify_normal;verified=[]
    def send(spec):
        original=old_send(spec)
        if spec.case_id!='0-before':return original
        # Own semantic contract contrast: native fixture observed the original
        # header; returned Gateway records now refer to another valid32char ID.
        # This is not a real request or modification of archived evidence.
        rows=[json.loads(line) for line in original.journal.splitlines()]
        for row in rows:row['request_id']=row['upstream_request_id']='f'*32
        raw=b'\n'.join(canonical_json(row) for row in rows)
        cap=replace(original.capture,journal_sha256=sha256_hex(raw),request_id_sha256=sha256_hex(b'f'*32))
        return replace(original,journal=raw,capture=cap)
    def verify(**kwargs):verified.append(kwargs['case_id']);return old_verify(**kwargs)
    collector.send_case=send;collector.verify_normal=verify
    executor=executor_factory('input_validation','sglang-owned-strict-reused-input',version)({'sglang_owned_strict_reused_live':config})
    draft=executor.run(check('REQ-08'),env,values('REQ-08'),None,tmp_path/'draft')
    assert '0-before' not in verified and len(verified)==5
    assert not draft.observations['reused_matrix_complete'].value
    assert not draft.observations['reused_input_violations'].collected
    assert collector.snapshot()['gateway_native_identity_required'] is True
    assert collector.snapshot()['events'][-1]==dict(code='native_cohort_collected_once',normal_receipts=5)
    assert events.count('seal-once')==1 and len([v for v in events if v.startswith('send:')])==9


def test_live_factory_requires_same_private_session_and_key_mismatch_is_rejected_before_any_callback(tmp_path,monkeypatch):
    plan,config,env,events,_=live_setup(tmp_path,monkeypatch,'0.5.23');collector=config['collector']
    key=collector.private_session_original;collector.private_session_original=None
    with pytest.raises(ValueError,match='LIVE_CONFIGURATION_INVALID'):
        executor_factory('input_validation','sglang-owned-strict-reused-input','0.5.23')({'sglang_owned_strict_reused_live':config})
    bad=json.loads(key);bad['key_hex']='0'*64
    with pytest.raises(ValueError,match='PRIVATE_SESSION_MISMATCH'):
        type(collector)(collector.prepared,collector.check,collector.values,expected=collector.expected,
            send_case=collector.send_case,capture_native=collector.capture_native,verify_normal=collector.verify_normal,
            private_session_original=canonical_json(bad))
    assert events==[]
