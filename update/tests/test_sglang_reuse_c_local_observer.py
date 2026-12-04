"""Reader clock samples, EXAMPLE production-shaped records, no live engine."""
import json

import pytest

from guard.models import canonical_json, sha256_hex
from tests.test_sglang_reuse_c_runtime_originals import originals, journal
from tools import sglang_reuse_c_local_observer as observer


def controlled(monkeypatch):
    from serving_runtime.observation import native_receipts
    start, final, expected, _ = originals()
    raw = journal(start, final)
    values = {'gateway_path': 'EXAMPLE-owned-journal', 'gateway_sha256': sha256_hex(raw),
              'expected': expected, 'reader_gid': 10010, 'gateway_owner_uid': 2000}
    calls = []
    monkeypatch.setattr(observer, '_linux', lambda: True)
    monkeypatch.setattr(observer, '_boot', lambda: 'b'*64)
    monkeypatch.setattr(observer, '_process', lambda: {'pid': 123, 'uid': 2001, 'gid': 10010})
    def reader(*args, **kwargs):
        calls.append((args,kwargs))
        return raw
    monkeypatch.setattr(native_receipts, 'read_protected', reader)
    monkeypatch.setattr(observer, '_clock', lambda: (100,200))
    return values, calls


def test_reader_samples_own_interval_and_keeps_arrival_unqualified(monkeypatch):
    values, calls = controlled(monkeypatch)
    samples = iter([(100,1000),(130,1040)])
    monkeypatch.setattr(observer, '_clock', lambda: next(samples))
    result = observer.collect(**values)
    assert result['read_interval_epoch_ns'] == [1000,1040]
    assert result['read_interval_monotonic_ns'] == [100,130]
    assert result['observed_clock_offset_span_ns'] == 10
    assert result['observer_clock_sampled'] and result['normal_record_read_completed']
    assert result['clock_reference_error_ns'] is result['within_collection_deadline'] is None
    assert not result['event_arrival_time_verified'] and not result['observer_process_authenticated']
    assert not result['whole_scope_complete'] and 'EXAMPLE-PRIVATE' not in json.dumps(result)
    assert calls == [(('EXAMPLE-owned-journal',10010),{'owner_uid':2000,'limit':2*1024**2})]


@pytest.mark.parametrize('condition', ['wall-backwards','boot-change','wrong-original','wrong-scope'])
def test_incompatible_clock_or_originals_cannot_produce_a_read_witness(monkeypatch,condition):
    values, _ = controlled(monkeypatch)
    if condition == 'wall-backwards':
        samples = iter([(100,1000),(130,900)])
        monkeypatch.setattr(observer, '_clock', lambda: next(samples))
    elif condition == 'boot-change':
        boots = iter(['b'*64,'c'*64])
        monkeypatch.setattr(observer, '_boot', lambda: next(boots))
    elif condition == 'wrong-original': values['gateway_sha256'] = 'c'*64
    elif condition == 'wrong-scope': values['expected']['actor_sha256'] = 'd'*64
    with pytest.raises(ValueError): observer.collect(**values)


def test_protected_reader_denial_propagates_and_non_linux_has_no_fallback(monkeypatch):
    values, _ = controlled(monkeypatch)
    from serving_runtime.observation import native_receipts
    def denied(*args,**kwargs): raise PermissionError('EXAMPLE')
    monkeypatch.setattr(native_receipts,'read_protected',denied)
    with pytest.raises(PermissionError): observer.collect(**values)
    monkeypatch.setattr(observer,'_linux',lambda:False)
    with pytest.raises(ValueError,match='LINUX_REQUIRED'): observer.collect(**values)


def test_cli_receipt_is_exclusive_and_exact_input_pinned(tmp_path,monkeypatch):
    values, _ = controlled(monkeypatch)
    path, out = tmp_path/'inputs.json', tmp_path/'read-receipt.json'
    path.write_bytes(canonical_json(values))
    argv = ['--inputs',str(path),'--inputs-sha256',sha256_hex(path.read_bytes()),'--out',str(out)]
    observer.main(argv)
    saved = json.loads(out.read_bytes())
    assert saved['normal_record_read_completed'] and not saved['event_arrival_time_verified']
    with pytest.raises(FileExistsError): observer.main(argv)
