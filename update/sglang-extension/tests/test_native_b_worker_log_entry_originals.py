"""Actual owned entry status -> independent private read; no SGLang engine."""
from copy import deepcopy
import os
import pytest
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_b import worker_log_entry_originals as host,worker_log_entry_observation as entry
from test_native_b_worker_log_session import collect
import test_native_b_worker_log_entry as prior


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('native_raise',[False,True])
def test_real_entry_status_and_independent_store_collection_preserve_same_originals(version,native_raise,tmp_path,monkeypatch):
    original=entry.attach_worker_log_entry;results=[];statuses=[]
    def install(cause,base,**params):
        select=params['directory_for_context'];sink=params['on_session_status'];directories=[]
        def directory(context):
            value=select(context);directories.append(value);return value
        def status(value):
            sink(value);statuses.append(value)
            if os.name!='posix':return # Actual unsupported producer status, no invented Linux packet.
            config=value['resolved_input'];selected=directories[-1]
            _,envelope,review=collect(config,selected,{k:params[k] for k in ('observer_module','observer_source',
                'files_module','files_source','code_digest','context_reader')})
            raw=canonical_json(value);export=canonical_json(envelope)
            result=host.join_worker_log_entry_originals(raw,status_sha256=sha256_hex(raw),
                envelope_raw=export,envelope_sha256=sha256_hex(export),template=params['template'],directory=selected)
            assert result['originals']=={'entry_status_raw':raw,'collection_envelope_raw':export}
            assert result['worker_log_session_bundle']=={'directory':selected,'config':config,'envelope':envelope}
            assert result['review']==review and result['entry_close_and_collected_manifest_agree']
            assert result['entry_returned'] is (not native_raise)
            assert not result['status_sender_authenticated'] and not result['resource_reclamation_verified']
            assert not result['entry_return_is_ready_or_cleanup'] and not result['whole_check_verified']
            # Missing close evidence retains independent raw records; it does
            # not erase them or turn normal EOF into resource reclamation.
            absent=deepcopy(value);absent['session_close']=None;changed=canonical_json(absent)
            partial=host.join_worker_log_entry_originals(changed,status_sha256=sha256_hex(changed),
                envelope_raw=export,envelope_sha256=sha256_hex(export),template=params['template'],directory=selected)
            assert partial['worker_log_session_bundle']==result['worker_log_session_bundle']
            assert partial['review']==result['review'] and not partial['entry_and_independent_collection_correspondence_complete']
            assert 'worker_entry_session_close_unconfirmed' in partial['missing']
            results.append(result)
        return original(cause,base,**{**params,'directory_for_context':directory,'on_session_status':status})
    monkeypatch.setattr(entry,'attach_worker_log_entry',install)
    prior.test_source_checked_loader_installs_before_actual_entry_and_borrows_genuine_cause_owner(version,native_raise,tmp_path,monkeypatch)
    assert len(statuses)==1
    if os.name=='posix':assert len(results)==1
    else:assert not results and not statuses[0]['session_installed']


def fixture(tmp_path,monkeypatch):
    from test_native_b_worker_log_session import world
    _,config,_,_,template,_=world(tmp_path,monkeypatch)
    directory='/owned-example/selected-worker'
    status={'schema':'guard-sglang-worker-log-entry-status/1','version':template['version'],
        'context':deepcopy(config['expected_context']),'resolved_input':config,
        'input_sha256':sha256_hex(canonical_json(config)),'directory_sha256':sha256_hex(directory.encode()),
        'entry_returned':True,'session_installed':False,'session_close':None,'last_gap':'worker_session_install_unconfirmed',
        'entry_return_is_not_ready_or_cleanup':True,'whole_scope_complete':False}
    return status,template,directory


@pytest.mark.parametrize('damage',['version','context','template','directory','input','effect','extra','close'])
def test_status_of_other_selection_or_invented_effect_is_rejected_before_collection(damage,tmp_path,monkeypatch):
    status,template,directory=fixture(tmp_path,monkeypatch);code='STATUS_UNVERIFIED'
    if damage=='version':status['version']='0.5.22'
    elif damage=='context':status['context']['start_ticks']+=1;code='COLLECTION_SCOPE_UNVERIFIED'
    elif damage=='template':template['attempt_sha256']='0'*64;code='COLLECTION_SCOPE_UNVERIFIED'
    elif damage=='directory':directory='/owned-example/other-worker';code='COLLECTION_SCOPE_UNVERIFIED'
    elif damage=='input':status['input_sha256']='0'*64;code='COLLECTION_SCOPE_UNVERIFIED'
    elif damage=='effect':status['entry_return_is_not_ready_or_cleanup']=False
    elif damage=='extra':status['raw_error']='OWN-must-not-accept'
    else:status['session_close']={'schema':'not-the-produced-close'};code='CLOSE_UNVERIFIED'
    raw=canonical_json(status);envelope=b'{}'
    with pytest.raises(ValueError,match=code):
        host.join_worker_log_entry_originals(raw,status_sha256=sha256_hex(raw),envelope_raw=envelope,
            envelope_sha256=sha256_hex(envelope),template=template,directory=directory)


@pytest.mark.parametrize('which',['status','collection'])
def test_original_byte_hash_is_checked_before_replay(which,tmp_path,monkeypatch):
    status,template,directory=fixture(tmp_path,monkeypatch);raw=canonical_json(status);envelope=b'{}'
    with pytest.raises(ValueError):
        host.join_worker_log_entry_originals(raw,status_sha256='0'*64 if which=='status' else sha256_hex(raw),
            envelope_raw=envelope,envelope_sha256='0'*64 if which=='collection' else sha256_hex(envelope),
            template=template,directory=directory)
