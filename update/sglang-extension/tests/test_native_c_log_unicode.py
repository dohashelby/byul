"""Owned callback decoding failure remains an unavailable source, never a leak."""
import json
import pytest
import test_native_c_log_collection as examples
from guard_sglang.native_c.log_collection import collect_log_originals,ARTIFACT
from guard_sglang.native_c.log_collection_report import review_collected_log_report


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('field',['text','stderr_text'])
@pytest.mark.parametrize('valid_utf8',[False,True])
def test_callback_unicode_is_checked_before_hash_projection_and_Guard_reporting(version,field,valid_utf8,tmp_path,monkeypatch):
    def collect(**kw):
        # Test-only inert source callback. No process/file/network log producer
        # is created and production functions/module registries are unchanged.
        kw['sources'][0]['kind']='docker_logs'
        original=kw['readers']['engine']
        def read(source,window,*,timeout):
            candidate=original(source,window,timeout=timeout)
            value='EXAMPLE-owned-emoji-'+chr(0x1f600) if valid_utf8 else 'EXAMPLE-private-invalid-'+chr(0xd800)
            if field=='text':candidate['text']=candidate['text'].replace('EXAMPLE-private-dump-value',value)
            else:candidate['stderr_text']=value
            return candidate
        kw['readers']['engine']=read
        return collect_log_originals(**kw)
    monkeypatch.setattr(examples,'collect_log_originals',collect)
    store,evd,result,report,calls,prepared,args=examples.original_graph(tmp_path,version)
    review=review_collected_log_report(store,report.ref(),evd.ref())
    a=next(a for a in evd.artifacts if a.name==ARTIFACT);receipt=json.loads((store.root/a.path).read_bytes());row,=receipt['rows']
    assert len(calls)==1 and review['original_security_verdict']==result.verdicts.security.value
    assert review['same_trial_source_reads_and_projection_verified']
    if valid_utf8:
        assert row['read_state']=='READ_RETURNED' and row['text_original_sha256'] is not None
    else:
        assert row['read_state']=='READ_FAILED_OR_INVALID'
        assert row['text_original_sha256'] is None and row['stderr_text_original_sha256'] is None
        assert review['read_gaps']==[{'source':'engine','read_state':'READ_FAILED_OR_INVALID'}]
        assert not review['projection_review']['analysis']['log_coverage_complete'] and result.verdicts.security.value!='PASS'
    for a in evd.artifacts:
        raw=(store.root/a.path).read_bytes()
        assert b'EXAMPLE-private-invalid' not in raw and b'EXAMPLE-owned-emoji' not in raw
        assert b'UnicodeEncodeError' not in raw
    assert not review['whole_check_verified'] and not review['actual_source_authority_verified']
    assert not review['independent_clock_verified'] and not prepared['requests_sent']
