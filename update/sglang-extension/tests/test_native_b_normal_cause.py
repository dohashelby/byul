"""Existing caught-exception producer -> normal original archive, EXAMPLE."""
from copy import deepcopy
import pytest
from guard.models import sha256_hex
from guard_sglang.native_b import normal_episode as archive,parser_effects
from test_native_b_normal_episode import example


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_worker_function_return_after_formatted_failure_is_not_normal_start_or_exit_success(tmp_path,monkeypatch,version):
    cli,kwargs,bundle,files=example(tmp_path,monkeypatch,version)
    worker=bundle['review']['facts']['worker_states'][0]
    assert worker['source_process_returned_after_caught_failure_formatting']
    assert not worker['process_function_return_proves_normal_boot']
    assert not worker['formatted_exception_proves_actual_log_sink_or_exit_cause']
    cause=worker['historical_caught_failure']
    assert cause['caught_exception_formatting'][0]['unique_historical_stage_raise_fingerprint_correspondence']
    assert cause['source_function_exits'][0]['observed_return_meaning']=='returned_after_caught_exception_formatting'
    assert not cause['actual_engine_log_same_cause_verified'] and not cause['cleanup_verified']
    assert not cause['historical_collection']['facts']['historical_recording_summary']['physical_process_binding_verified']
    replay=archive.replay_normal_startup_files(files,receipt_sha256=sha256_hex(bundle['receipt_raw']))
    assert replay['review']==bundle['review'] and not replay['whole_check_verified']


@pytest.mark.parametrize('damage',['transport','exit','prefix'])
def test_unusable_retained_cause_original_does_not_supply_a_qualified_failure_link(tmp_path,monkeypatch,damage):
    cli,kwargs,bundle,files=example(tmp_path,monkeypatch)
    bad=deepcopy(kwargs);original=bad['worker_bundles'][0]['envelope']
    if damage=='transport':original['transport_report']['collection_gap']=True
    if damage=='exit':original['packet']['watch_packet']['pidfd_readable_observed']=False;original['packet']['watch_packet']['exit_between_monotonic_ns']=None
    if damage=='prefix':original['packet']['prefix_sha256']='0'*64
    if damage=='prefix':
        with pytest.raises(ValueError):parser_effects.review_normal_startup_episode(cli,**bad)
    else:
        review=parser_effects.review_normal_startup_episode(cli,**bad);worker=review['facts']['worker_states'][0]
        assert not worker['source_process_returned_after_caught_failure_formatting']
        assert not any(c['eligible_historical_source_pair'] for c in worker['historical_caught_failure']['caught_exception_formatting'])
        assert worker['historical_caught_failure']['historical_collection']['facts']['original_recording_sha256']
        assert not review['whole_check_verified']
