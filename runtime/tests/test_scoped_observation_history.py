"""Retained older sensor rows must be selectable before the normal tail cut."""
import json
import os
import pytest
from serving_runtime.enforcement.events import ObservationQuery


def row(n=1, source='hubble'):
    return dict(source=source, kind='network_flow' if source=='hubble' else 'file_access',
                rule_id=None if source=='hubble' else 'TG-SECRET-01', event_key=f'{n:064x}',
                observed_at='2026-12-16T04:45:15Z',verdict='dropped' if source=='hubble' else 'observed',
                data_origin='real',reason='POLICY_DENIED')


def journal(tmp_path, rows):
    q=ObservationQuery(tmp_path/'observations.jsonl');q.store.check_writable()
    with q.store._open(os.O_WRONLY|os.O_APPEND) as stream:
        stream.write(b''.join(json.dumps(r).encode()+b'\n' for r in rows))
        stream.write((b'{"source":"hubble","observed_at":"2026-12-16T05:00:00Z","padding":"'+b'x'*1000+b'"}\n')*5000)
    return q


@pytest.mark.parametrize('source',['hubble','tetragon'])
def test_period_and_id_recover_older_rows_before_both_tail_caps(tmp_path,source):
    q=journal(tmp_path,[row(n,source) for n in range(1,9)])
    assert q.store.path.stat().st_size>4*1024*1024
    scope=dict(source=source,**{'from':'2026-12-16T04:45:00Z','to':'2026-12-16T04:46:00Z'})
    result=q.query(scope)
    assert result['counts']['total']==8
    assert {r['event_key'] for r in result['observations']}=={f'{n:064x}' for n in range(1,9)}
    assert not result['window']['truncated']
    detail=q.query({**scope,'event_id':f'feed:{1:064x}'})
    assert any(r.get('event_key')==f'{1:064x}' for r in detail['observations'])
    assert q.query({**scope,'from':'2026-12-16T04:45:16Z'})['counts']['total']==0


def test_scoped_query_permission_and_damage_remain_explicit(tmp_path):
    q=journal(tmp_path,[row()]);q.store.path.chmod(0o666)
    with pytest.raises(PermissionError):q.query({'source':'hubble','event_id':'feed:'+f'{1:064x}'})
    q.store.path.chmod(0o600)
    with q.store._open(os.O_WRONLY|os.O_APPEND) as stream:stream.write(b'broken\n{"source":')
    result=q.query({'source':'hubble','from':'2026-12-16T04:45:00Z','to':'2026-12-16T04:46:00Z'})
    assert result['counts']['total']==1
    assert result['window']['truncated'] and result['window']['counts_lower_bound']
    assert result['corrupt_lines']>=2


def test_exact_id_is_pinned_past_matching_record_ceiling(tmp_path):
    q=journal(tmp_path,[row(n) for n in range(1,4200)])
    result=q.query({'source':'hubble','event_id':'feed:'+f'{1:064x}'})
    assert any(r.get('event_key')==f'{1:064x}' for r in result['observations'])
    assert result['window']['truncated'] and len(result['observations'])<=50


def test_scan_byte_and_line_ceilings_do_not_claim_absence(tmp_path,monkeypatch):
    from serving_runtime.observation import scoped_journal
    q=journal(tmp_path,[row()])
    monkeypatch.setattr(scoped_journal,'SCAN_BYTES',1024)
    result=q.query({'source':'hubble','event_id':'feed:'+f'{1:064x}'})
    assert result['window']['truncated'] and result['window']['counts_lower_bound']
    assert not any(r.get('event_key')==f'{1:064x}' for r in result['observations'])
    monkeypatch.setattr(scoped_journal,'SCAN_BYTES',64*1024*1024)
    monkeypatch.setattr(scoped_journal,'SCAN_RECORDS',3)
    result=q.query({'source':'hubble','event_id':'feed:'+f'{1:064x}'})
    assert result['window']['truncated'] and result['window']['counts_lower_bound']


def test_scoped_missing_duplicate_unordered_time_and_symlink(tmp_path):
    q=ObservationQuery(tmp_path/'observations.jsonl')
    scope={'source':'tetragon','from':'2026-12-16T04:45:00Z','to':'2026-12-16T04:46:00Z'}
    assert q.query(scope)['counts']['total']==0
    q=journal(tmp_path,[row(1,'tetragon'),{**row(2,'tetragon'),'observed_at':'2026-12-16T04:00:00Z'},
                        row(3,'tetragon'),row(1,'tetragon')])
    result=q.query(scope)
    assert result['counts']['total']==2 and result['duplicate_event_keys']==1
    assert not result['window']['truncated']
    original=tmp_path/'original';q.store.path.rename(original);q.store.path.symlink_to(original)
    with pytest.raises(OSError):q.query(scope)


def test_changed_file_during_scoped_read_fails_closed(tmp_path,monkeypatch):
    from serving_runtime.observation.scoped_journal import read_scoped
    q=journal(tmp_path,[row()]);changed=[]
    def match(item):
        if not changed:
            changed.append(True)
            with q.store.path.open('ab') as handle:handle.write(b'{}\n')
        return True
    with pytest.raises(OSError,match='changed'):read_scoped(q.store,match)


def test_valid_producer_index_covers_time_scope_even_past_scan_limit(tmp_path,monkeypatch):
    from serving_runtime.observation.event_key_index import EventKeyIndex
    from serving_runtime.observation import scoped_journal
    q=journal(tmp_path,[row(1,'tetragon')])
    index=EventKeyIndex(q.store)
    try:
        monkeypatch.setattr(scoped_journal,'SCAN_BYTES',1024)
        scope={'source':'tetragon','from':'2026-12-16T04:45:00Z','to':'2026-12-16T04:46:00Z'}
        result=q.query(scope)
        assert result['counts']['total']==1 and not result['window']['truncated']
        # Identity-bound index becomes stale after append; bounded original search
        # must still report its omitted prefix instead of trusting stale ranges.
        with q.store._open(os.O_WRONLY|os.O_APPEND) as stream:stream.write(b'{}\n')
        result=q.query(scope)
        assert result['window']['truncated'] and result['counts']['total']==0
    finally:index.db.close()
