"""Owned session outputs -> optional original archive -> stock Guard.

Entry status here is an explicit format-calibration fixture assembled from
the real session's resolved input/close output. B150 separately tests the
actual entry-status producer. Neither is a real SGLang boot or authority.
"""
from copy import deepcopy
import json,os
import pytest
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_b import normal_episode as archive
import test_native_b_worker_log_session as prior


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_original_entry_status_and_collection_replay_into_existing_Guard_without_cleanup_promotion(version,tmp_path,monkeypatch):
    original_install=prior.raw.install_current_worker_session
    original_collect=prior.collect;original_archive=archive.normal_startup_evidence_files
    saved={};archives=[]
    def install(template,*args,**kwargs):
        config,session=original_install(template,*args,**kwargs)
        saved.update(template=template,config=config,directory=kwargs['directory'])
        class Session:
            def close(self):
                result=session.close();saved['close']=result;return result
        return config,Session()
    def collect(*args,**kwargs):
        result=original_collect(*args,**kwargs);saved['envelope']=result[1];return result
    def retain(cli,**kwargs):
        if not kwargs.get('worker_error_log_bundles'):return original_archive(cli,**kwargs)
        status={'schema':'guard-sglang-worker-log-entry-status/1','version':version,
            'context':deepcopy(saved['config']['expected_context']),'resolved_input':saved['config'],
            'input_sha256':sha256_hex(canonical_json(saved['config'])),
            'directory_sha256':sha256_hex(saved['directory'].encode()),'entry_returned':True,
            'session_installed':True,'session_close':saved['close'],'last_gap':None,
            'entry_return_is_not_ready_or_cleanup':True,'whole_scope_complete':False}
        raw=canonical_json(status);envelope=canonical_json(saved['envelope'])
        bundle={'status_raw':raw,'status_sha256':sha256_hex(raw),'envelope_raw':envelope,
            'envelope_sha256':sha256_hex(envelope),'template':saved['template'],'directory':saved['directory']}
        selected={k:v for k,v in kwargs.items() if k!='worker_error_log_bundles'}
        result=original_archive(cli,**selected,worker_log_entry_bundles=[bundle])
        files={archive.RECEIPT:result['receipt_raw'],**result['private_files']}
        assert files['worker-log-entry-000-status.json']==raw
        assert files['worker-log-entry-000-collection.json']==envelope
        replay=archive.replay_normal_startup_files(files,receipt_sha256=sha256_hex(result['receipt_raw']))
        assert replay['review']==result['review'] and not replay['whole_check_verified']
        facts=result['review']['facts']['worker_entry_status_originals']
        assert len(facts)==1 and facts[0]['entry_close_and_collected_manifest_agree']
        assert not facts[0]['resource_reclamation_verified'] and not facts[0]['status_sender_authenticated']
        for damage in ('missing','bytes','count','implementation'):
            changed=deepcopy(files)
            if damage=='missing':changed.pop('worker-log-entry-000-status.json')
            elif damage=='bytes':changed['worker-log-entry-000-collection.json']+=b' '
            else:
                receipt=json.loads(changed[archive.RECEIPT])
                if damage=='count':
                    selection=json.loads(changed['normal-episode-input.json']);selection['worker_log_entry_count']=0
                    changed['normal-episode-input.json']=canonical_json(selection)
                    receipt['files']['normal-episode-input.json']={'sha256':sha256_hex(changed['normal-episode-input.json']),
                        'bytes':len(changed['normal-episode-input.json'])}
                else:receipt['implementation_pins']['worker_log_entry_originals.py']='0'*64
                changed[archive.RECEIPT]=canonical_json(receipt)
            with pytest.raises(ValueError,match='ARCHIVE_UNVERIFIED'):
                archive.replay_normal_startup_files(changed,receipt_sha256=sha256_hex(changed[archive.RECEIPT]))
        with pytest.raises(ValueError,match='DUPLICATE_ORIGINAL'):
            original_archive(cli,**selected,worker_log_entry_bundles=[bundle,bundle])
        foreign=deepcopy(bundle);foreign['template']['attempt_sha256']='0'*64
        with pytest.raises(ValueError):original_archive(cli,**selected,worker_log_entry_bundles=[foreign])
        archives.append(result)
        return result
    monkeypatch.setattr(prior.raw,'install_current_worker_session',install)
    monkeypatch.setattr(prior,'collect',collect)
    monkeypatch.setattr(archive,'normal_startup_evidence_files',retain)
    prior.test_private_store_originals_reach_existing_normal_EVD_RES_RPT_without_format_change(version,tmp_path,monkeypatch)
    if os.name=='posix':assert len(archives)==1
    else:assert not archives # Existing actual unsupported private writer gate.


@pytest.mark.parametrize('bad',[None,{},[{}],[{}]*17])
def test_archive_rejects_unbounded_or_unqualified_entry_originals_before_episode_review(bad):
    with pytest.raises(ValueError,match='WORKER_ENTRY_ARCHIVE_(BOUND|INPUT_UNVERIFIED)'):
        archive.normal_startup_evidence_files({},preparation={},worker_log_entry_bundles=bad)


@pytest.mark.parametrize("version", ["0.5.22", "0.5.23"])
def test_selected_start_retains_each_raw_input_without_extra_legacy_rows(monkeypatch, tmp_path, version):
    from types import SimpleNamespace
    from guard_sglang import obs02_startup_control as start
    from guard_sglang.native_b.episode_executor import POLICY_KEYS, SCOPE_KEYS

    selected = {key: "selected" for key in SCOPE_KEYS}
    selected["version"] = version
    envelope = {"data_origin": "EXAMPLE"}
    policy = SimpleNamespace(data_origin=start.DataOrigin.EXAMPLE,
                             values={"OBS-02": {key: [] for key in POLICY_KEYS}})
    store = SimpleNamespace(resolve=lambda ref: policy if ref == "policy" else
                            SimpleNamespace(inputs=SimpleNamespace(policy="policy")))
    session, entry, ancestry, stderr, collection = (object() for _ in range(5))
    monkeypatch.setattr(start, "prepare_selected_startup", lambda *args, **kwargs: selected)

    def writer(raw, **kwargs):
        assert raw is envelope and kwargs["preparation"] == selected
        assert kwargs["worker_log_session_bundles"] == (session,)
        assert kwargs["worker_log_entry_bundles"] == (entry,)
        assert kwargs["worker_log_collection_bundles"] == (collection,)
        assert kwargs["ancestry_collection_bundles"] == (ancestry,)
        assert kwargs["stderr_pipe_bundle"] is stderr
        assert kwargs["worker_error_log_bundles"] == ()
        return {"receipt": "original-file-receipt"}

    monkeypatch.setattr(archive, "write_normal_startup_evidence", writer)
    config = start.retain_selected_normal_originals(
        store, "plan", None, None, selected=selected, normal_arguments=[], normal_launch={},
        attempt_id="ATTEMPT-EXAMPLE", cli_envelope=envelope, directory=tmp_path,
        worker_log_session_bundles=(session,), worker_log_entry_bundles=(entry,),
        ancestry_collection_bundles=(ancestry,), stderr_pipe_bundle=stderr,
        worker_log_collection_bundles=(collection,),
    )["observation_state"]["normal_startup_episode"]
    assert config["expected_scope"] == selected
    assert config["receipt_sha256"] == sha256_hex(canonical_json({"receipt": "original-file-receipt"}))
