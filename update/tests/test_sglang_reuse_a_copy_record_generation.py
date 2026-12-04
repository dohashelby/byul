"""Normal copy-call generation only; no device query, wait or runtime engine."""
from copy import deepcopy
import types

import pytest

from guard.adapters import sglang_scheduler_flow_sensor as sensor
from guard.adapters.sglang_scheduler_flow_recording import Parser
from guard.adapters.sglang_scheduler_flow_analysis import _join_copy_record_returns, passive_resource_boundaries
from guard.adapters.sglang_request_identity_recording import parse_recording
from guard.adapters.sglang_combined_preparation import candidate_session
from guard.adapters.sglang_scheduler_flow_sources import release
from tests.test_sglang_combined_bootstrap import fixture, loaded
from tests.test_sglang_request_identity_recording import events, wire
from tests.test_sglang_reuse_a_lifetime_evidence import sample

COPY_SOURCE = b'''class GenerationBatchResult:
    def __init__(self,event): self.copy_done=event
    def copy_to_cpu(self,return_logprob,return_hidden_states=True):
        self.copy_done.record()
        return self
'''


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_existing_copy_call_runs_once_and_only_lif10_records_its_generation(tmp_path, monkeypatch, version):
    module, _, _, _, bases, writers, _ = fixture(monkeypatch, version,
        include_request_flow=True, include_scheduler_flow=True)
    module.install()
    result_module = loaded(monkeypatch, module, tmp_path, sensor.RESULTS, COPY_SOURCE, bases)
    scheduler = types.ModuleType(sensor.SCHED);scheduler.GenerationBatchResult = result_module.GenerationBatchResult
    monkeypatch.setitem(sensor.sys.modules, sensor.SCHED, scheduler)

    class ExistingEvent:
        calls = 0
        def record(self): self.calls += 1  # Existing source call, never made by the observer.
        def query(self): pytest.fail('copy observer issued a device query')
        def synchronize(self): pytest.fail('copy observer added synchronization')

    event = ExistingEvent();result = result_module.GenerationBatchResult(event)
    assert result.copy_to_cpu(False) is result
    assert result.copy_to_cpu(True, False) is result
    assert event.calls == 2
    payloads = [p for e, p in writers['lif10'].events if e == 'SG_COPY_RECORD']
    assert [p['phase'] for p in payloads] == ['CALL', 'RETURN', 'CALL', 'RETURN']
    assert payloads[0]['copy_generation_hmac_sha256'] == payloads[1]['copy_generation_hmac_sha256']
    assert payloads[2]['copy_generation_hmac_sha256'] == payloads[3]['copy_generation_hmac_sha256']
    assert payloads[0]['copy_generation_hmac_sha256'] != payloads[2]['copy_generation_hmac_sha256']
    assert len({p['result_hmac_sha256'] for p in payloads}) == len({p['event_hmac_sha256'] for p in payloads}) == 1
    assert not any(e == 'SG_COPY_RECORD' for slot in ('lif12', 'req12') for e, p in writers[slot].events)
    parser = Parser({sensor.RESULTS})
    for seq, payload in enumerate(payloads): parser.consume_copy_record(payload, 100 + seq, seq, set())
    assert not parser.finish()[1] and len(parser.copy_records) == 2
    assert all(p['source_pair_verified'] and not p['native_event_record_verified'] for p in parser.copy_records)


def copy_payload(phase):
    return {'point': sensor.COPY_POINT, 'source_module': sensor.RESULTS, 'source_verified': True,
        'operation': 10, 'phase': phase, 'result_hmac_sha256': '1' * 64,
        'copy_generation_hmac_sha256': '2' * 64, 'event_hmac_sha256': '3' * 64,
        'native_event_record_verified': False, 'device_completion_verified': False,
        'allocator_return_verified': False, 'added_device_query': False, 'added_synchronization': False}


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_new_copy_pair_survives_existing_closed_record_parser_without_admission(version):
    _, _, prepared = candidate_session(version, include_request_flow=True, include_scheduler_flow=True)
    identity = prepared['request_identity']['lif10'];values = events(identity)
    metadata = release(version)['sources'][sensor.RESULTS.replace('.', '/') + '.py']
    values.insert(3, ('MODULE', {'module': sensor.RESULTS, 'verified': True,
        'source_sha256': metadata['sha256'], 'code_sha256': '4' * 64}))
    values[-1:-1] = [('SG_COPY_RECORD', copy_payload('CALL')), ('SG_COPY_RECORD', copy_payload('RETURN'))]
    _, summary = parse_recording(wire(values), identity)
    copy, = summary['scheduler_copy_records']
    assert copy['source_pair_verified'] is True and copy['call_seq'] < copy['return_seq']
    assert summary['gpu_completion_verified'] is summary['whole_check_complete'] is False


def joined_data():
    records, _, rows = sample();record = records[0];context = record['summary']['context']
    copy = {**copy_payload('RETURN'), 'started_ns': 31, 'finished_ns': 32,
        'call_seq': 7, 'return_seq': 8, 'source_pair_verified': True}
    record['summary']['scheduler_copy_records'] = [copy]
    rows[0].update(point='ModelRunner.forward', forward_step_hmac_sha256='5' * 64, finished_ns=30)
    processor = deepcopy(rows[0]);processor.update(point='SchedulerBatchResultProcessor.process_batch_result_decode',
        operation=12, started_ns=35, finished_ns=45,
        native_completion={'result_hmac_sha256':'1' * 64,'event_hmac_sha256':'3' * 64,
            'query_started_ns':40,'status':'observed','query_result':True})
    rows.append(processor)
    return records, rows


def test_copy_generation_join_uses_result_event_forward_interval_and_source_reference():
    records, rows = joined_data();_join_copy_record_returns(records, rows)
    candidate = rows[-1]['copy_record_generation_candidate']
    assert candidate['copy_operation'] == 10 and candidate['source_reference']['return_seq'] == 8
    assert candidate['copy_function_return_observed'] is True
    assert candidate['native_event_record_verified'] is candidate['device_completion_verified'] is False
    boundary, = passive_resource_boundaries(rows)['copy_observations']
    assert boundary['copy_record_generation_candidate'] == candidate


def test_ambiguous_or_absent_copy_record_does_not_invent_generation():
    records, rows = joined_data();records[0]['summary']['scheduler_copy_records'] *= 2
    _join_copy_record_returns(records, rows)
    assert rows[-1]['copy_record_generation_candidate'] is None
    assert rows[-1]['copy_record_generation_gap'] == 'copy_record_generation_ambiguous'
    records[0]['summary']['scheduler_copy_records'] = []
    _join_copy_record_returns(records, rows)
    assert rows[-1]['copy_record_generation_candidate'] is None
    assert rows[-1]['copy_record_generation_gap'] == 'copy_record_return_unobserved'


def test_candidate_rule_inputs_keep_collection_true_distinct_from_scope_false():
    from guard.executors.kubernetes_candidate_request_control import candidate_request_observations
    from tools.sglang_reuse_a_r32_replay import preview
    from tests.test_sglang_record_consumers import PACK
    summary = {'profile':'kubernetes-candidate-request-control/1','check_id':'LIF-10',
        'trials':[],'missing':['device_completion_unobserved','allocator_return_unobserved'],
        'whole_scope_complete':False,'native_producer_registered':False}
    specs = candidate_request_observations(summary)
    assert specs['activation_scope_complete'] == {'value':False,'collected':True}
    result = preview(PACK.checks['LIF-10'], specs)
    assert result['verdicts']['security'] == 'UNKNOWN'
    assert result['official_result_created'] is result['evidence_origin_upgraded'] is False


def test_copy_function_boundary_uses_close_interval_without_resource_completion():
    from tests.test_sglang_reuse_a_deadline_boundaries import sample as deadline_sample
    from tests.test_sglang_reuse_a_close_clock import packet, timed
    args = deadline_sample();transport,binding,_ = packet(args)
    child = args[2][0]['process_context']
    args[3][0]['batch_result_operation'] = 12
    args[2].append({'point':'SchedulerBatchResultProcessor.process_batch_result_decode','operation':12,
        'process_context':child,'finished_ns':48_000_000,
        'native_completion':{'kind':'existing_cuda_copy_done_query','status':'observed',
            'initialized_handle_observed':True,'query_result':True,'query_finished_ns':48_000_000},
        'copy_record_generation_candidate':{'finished_ns':45_000_000,'copy_operation':20,'process_context':child}})
    result = timed(args,transport,binding)
    sample_row, = [r for r in result['client_close_clock_comparison']['boundaries']
        if r['kind'] == 'normal_copy_function_return']
    assert sample_row['elapsed_from_client_close_ns'] == {'minimum':38_000_000,'maximum':40_000_000}
    assert sample_row['device_completion_verified'] is sample_row['allocator_return_verified'] is False
    assert result['termination_deadline_verified'] is False
