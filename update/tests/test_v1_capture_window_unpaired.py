"""REQ-20 capture rule: an unpaired capture window is unmeasured, never silently dropped.

`capture_windows` judges `without_sync` over qualified CALL/RETURN pairs of `GPUModelRunner._capture_cudagraphs`.
A window whose RETURN is missing, raised or unqualified (or a RETURN without its qualified CALL) may still
have run a capture with an observer synchronize inside it; leaving it out would let one clean window pass
for the whole boot. Such a window counts as unmeasured, so `without_sync` stays false.
"""
from guard.adapters import vllm_v1_kernel_graph_callback as v1


def _row(phase, call, capture, *, qualified=True):
    row = {'schema': v1.SCHEMA, 'point': v1.CAPTURE, 'phase': phase, 'process_sha256': 'p', 'call_sha256': call,
           'fields': {'capture': capture}}
    return {**row, ('entry_qualified_before' if phase == 'CALL' else 'entry_qualified_after'): qualified}


def _closed(call, *, phase='RETURN', qualified=True, syncs=0):
    return _row(phase, call, {'declared_mode': 'FULL_AND_PIECEWISE', 'runtime_mode': 'FULL', 'batch_descriptors': 2,
                              'returned': phase == 'RETURN', 'captured': phase == 'RETURN',
                              'observer_rows_in_window': 0, 'syncs_in_window': syncs}, qualified=qualified)


def _opened(call, *, qualified=True):
    return _row('CALL', call, {'declared_mode': 'FULL_AND_PIECEWISE', 'runtime_mode': 'FULL', 'batch_descriptors': 2},
                qualified=qualified)


CLEAN = [_opened('w1'), _closed('w1')]


def test_a_clean_window_alone_is_without_sync():
    assert v1.capture_windows(CLEAN) == {'ran': 1, 'synced': 0, 'unmeasured': 0, 'observer_rows': 0,
                                         'without_sync': True}


def test_an_unpaired_window_next_to_a_clean_one_is_unmeasured():
    for extra in ([_opened('w2')],                                   # not closed
                  [_opened('w2'), _closed('w2', phase='RAISE')],     # raised
                  [_opened('w2'), _closed('w2', qualified=False)],   # unqualified exit
                  [_opened('w2', qualified=False), _closed('w2')],   # unqualified entry
                  [_closed('w2', syncs=3)]):                         # RETURN without its CALL
        facts = v1.capture_windows(CLEAN + extra)
        assert facts['ran'] == 1 and facts['unmeasured'] == 1 and facts['without_sync'] is False, extra
