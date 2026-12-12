"""Declared reader metadata over actual local hook records, no live capture."""
import base64,stat,time
from copy import deepcopy
import pytest
from guard.models import sha256_hex
from guard_sglang.native_a.sglang_reuse_a_identity_collection import identity_capture_contract,CAPTURE_SCHEMA
from test_native_a_identity_cohort import observed,wire
from test_native_a_identity_collection import template


def packet(version,tmp_path,monkeypatch):
    rows,prepared,_,_=observed(version,tmp_path,monkeypatch);raw=wire(rows)
    ctx=rows[0]['payload']['context'];now=time.monotonic_ns()
    return dict(schema=CAPTURE_SCHEMA,session=prepared['session'],
        settings_sha256=prepared['assets']['request-identity-lif12-settings.json']['sha256'],
        action='seal',sealed_marker_verified=True,directory_identity=[1,2,ctx['uid'],stat.S_IFDIR|0o700,0,1,1],
        reader_context={**ctx,'pid':ctx['pid']+100},started_ns=now,finished_ns=now+1,
        files=[dict(name=f"pid-{ctx['pid']}-{ctx['start_ticks']}.jsonl",sha256=sha256_hex(raw),bytes=len(raw),
            identity=[1,3,ctx['uid'],stat.S_IFREG|0o600,len(raw),1,1],wire_b64=base64.b64encode(raw).decode(),
            context_before=ctx,context_after=ctx,same_executable_before=True,same_executable_after=True)],
        producer_authenticated=False),prepared


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_existing_immutable_reader_contract_projects_finite_scope2_without_promoting_declared_capture(version,tmp_path,monkeypatch):
    capture,prepared=packet(version,tmp_path,monkeypatch)
    contract=identity_capture_contract(prepared,reader_template=template(),action='seal')
    result=contract['project'](capture);summary=result['recordings'][0]['summary']
    assert result['sealed_observer_files_collected'] and summary['observed_assignment_count']==2
    assert len(summary['cohort_observed_scope_sha256'])==2
    assert contract['receipt_sha256']!=prepared['parent_prepared_sha256']
    assert not any(result[k] for k in ('current_target_and_assets_verified','producer_authenticated','runtime_qualified','gpu_execution','whole_scope_complete'))
    assert not contract['current_target_and_assets_verified'] and not contract['producer_authenticated']
    assert 'OWN-private-native' not in str(result) and 'OWN-opaque' not in str(result)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('damage',['seal','session','settings','private-scope'])
def test_absent_or_cross_session_cohort_capture_never_becomes_current_request_evidence(version,damage,tmp_path,monkeypatch):
    capture,prepared=packet(version,tmp_path,monkeypatch)
    contract=identity_capture_contract(prepared,reader_template=template(),action='seal')
    if damage=='seal':capture['sealed_marker_verified']=False
    elif damage=='session':capture['session']='0'*32
    elif damage=='settings':capture['settings_sha256']='0'*64
    else:
        changed=deepcopy(prepared);changed['cohort_selection_scopes']['0-before']['target_sha256']='0'*64
        with pytest.raises(ValueError):identity_capture_contract(changed,reader_template=template(),action='seal')
        return
    with pytest.raises(ValueError):contract['project'](capture)
