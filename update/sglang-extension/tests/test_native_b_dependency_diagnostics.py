"""Source producer -> parser -> bound diagnostic consumer, EXAMPLE only."""
from copy import deepcopy
import pytest
from guard_sglang.native_b import dependency_diagnostics as host
from test_native_b_dependency_status import example
from test_native_b_live import ENV


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('mode',['error','unsupported','export'])
def test_optional_collection_failure_or_no_body_is_not_native_failure(tmp_path,monkeypatch,version,mode):
    receipt,capture,original,_=example(tmp_path,monkeypatch,version,mode)
    value=host.review_dependency_diagnostics(capture,receipt,environment_ref=ENV,target_sha256='b'*64)
    decision={'error':'callback_raised','unsupported':'suppressed_native_body_return_unverified','export':'export_callback_returned'}[mode]
    assert value['qualified_decision_counts']=={decision:1}
    assert value['diagnostics'][0]['same_source_worker_call_diagnostic_qualified']
    assert not value['native_failure_judged_from_export_error'] and not value['private_export_or_device_effect_verified']
    assert not value['whole_check_verified']


def test_unresolved_auxiliary_status_absence_and_duplicate_original_do_not_become_qualification(tmp_path,monkeypatch):
    receipt,capture,original,_=example(tmp_path,monkeypatch)
    rows=capture['projection']['recordings'];rows.append(deepcopy(rows[0]));aux=deepcopy(rows[0])
    aux['sha256']='1'*64;aux['summary']['context']['pid']+=1
    aux['summary']['worker_dependency_status']=[];aux['summary']['worker_config_references']=[]
    aux['summary']['gaps']=['EXAMPLE-empty-role-unresolved'];rows.append(aux)
    value=host.review_dependency_diagnostics(capture,receipt,environment_ref=ENV,target_sha256='b'*64)
    assert value['repeated_identical_diagnostic_rows']==1 and sum(value['qualified_decision_counts'].values())==1
    assert 'not_an_absence_or_role_exemption' in value['records'][-1]['state']
    assert not value['records'][-1]['role_exempted'] and value['records'][-1]['original_gaps']
