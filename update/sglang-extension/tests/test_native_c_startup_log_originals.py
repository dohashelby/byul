"""Exact retained log bytes reuse B's consumer; EXAMPLE only, no engine action."""
from copy import deepcopy
import json

import pytest
from guard.models import sha256_hex
from guard_sglang.native_c import startup_log_originals as consumer
from test_native_b_historical_cause import example as b_example


def inputs(tmp_path, monkeypatch, version='0.5.23'):
    config, receipt, envelope, _, message, key = b_example(tmp_path, monkeypatch, version)
    raw = b'EXAMPLE framing\n' + message['message_bytes'] + b'\nEXAMPLE tail'
    source = deepcopy(message['context'])
    reader = deepcopy(source)
    reader['pid'] += 10000
    metadata = {
        'schema': 'guard-sglang-retained-error-log-read/1',
        'source_context': source,
        'reader_context': reader,
        'observed_started_ns': message['observed_started_ns'],
        'observed_finished_ns': message['observed_finished_ns'],
        'original_sha256': sha256_hex(raw),
    }
    selections = [{'record_index': 3, 'byte_offset': len(b'EXAMPLE framing\n'),
                   'bytes': len(message['message_bytes'])}]
    kwargs = dict(read_metadata=metadata, selections=selections, envelope=envelope,
                  config=config, receipt=receipt, private_key_raw=key)
    return raw, kwargs, message['message_bytes'], key


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_exact_retained_span_reuses_historical_observations_without_cleanup_or_authority(tmp_path, monkeypatch, version):
    raw, kwargs, message, key = inputs(tmp_path, monkeypatch, version)
    before = deepcopy(kwargs)
    value = consumer.review_retained_startup_error_log(raw, **kwargs)
    assert kwargs == before
    assert value['version'] == version and value['original_log_sha256'] == sha256_hex(raw)
    assert value['selected_record_spans'] == kwargs['selections']
    link, = value['historical_cause_review']['formatted_log_correspondences']
    assert link['unique_historical_formatted_message_correspondence']
    assert link['origin_raw_sha256'] == sha256_hex(raw) and link['record_index'] == 3
    assert value['clock_domain_metadata_matches'] and value['read_interval_is_not_emission_time']
    assert isinstance(value['observations']['activation_steps']['value'], list)
    assert value['observations']['activation_violations']['collected'] is False
    for field in ('actual_log_writer_and_sink_authenticated', 'independent_clock_calibration_verified',
                  'same_actual_failure_cause_verified', 'actual_cleanup_effect_verified', 'whole_check_verified'):
        assert value[field] is False
    review = value['historical_cause_review']
    assert not review['cleanup_verified'] and not review['actual_engine_log_same_cause_verified']
    rendered = json.dumps(value)
    assert 'EXAMPLE-sensitive' not in rendered and key.decode() not in rendered
    assert message.decode() not in rendered
    assert json.loads(rendered) == value


@pytest.mark.parametrize('change', ['different-span', 'early-read', 'missing-messages'])
def test_no_normalization_or_early_read_or_missing_message_promotion(tmp_path, monkeypatch, change):
    raw, kwargs, _, _ = inputs(tmp_path, monkeypatch)
    if change == 'different-span':
        kwargs['selections'][0]['bytes'] += 1  # exact newline matters; never stripped
    elif change == 'early-read':
        kwargs['read_metadata'].update(observed_started_ns=0, observed_finished_ns=1)
    else:
        kwargs['selections'] = []
        kwargs['private_key_raw'] = None
    value = consumer.review_retained_startup_error_log(raw, **kwargs)
    assert not any(row['unique_historical_formatted_message_correspondence']
                   for row in value['historical_cause_review']['formatted_log_correspondences'])
    assert not value['same_actual_failure_cause_verified'] and not value['actual_cleanup_effect_verified']


@pytest.mark.parametrize('damage', ['hash', 'source', 'reader', 'clock', 'overlap', 'duplicate', 'bounds', 'projection'])
def test_wrong_original_reader_clock_and_span_fail_before_b_consumer(tmp_path, monkeypatch, damage):
    raw, kwargs, _, _ = inputs(tmp_path, monkeypatch)
    metadata = kwargs['read_metadata']
    if damage == 'hash':
        metadata['original_sha256'] = '0' * 64
    elif damage == 'source':
        metadata['source_context']['start_ticks'] += 1
    elif damage == 'reader':
        metadata['reader_context'] = deepcopy(metadata['source_context'])
    elif damage == 'clock':
        metadata['reader_context']['time_namespace'] += 1
    elif damage in {'overlap', 'duplicate'}:
        row = deepcopy(kwargs['selections'][0])
        if damage == 'overlap':
            row['record_index'] += 1
        kwargs['selections'].append(row)
    elif damage == 'bounds':
        kwargs['selections'][0]['byte_offset'] = len(raw)
    else:
        raw = b'{"redaction":"guard-log-predicate-projection/1","capture":{}}'
        metadata['original_sha256'] = sha256_hex(raw)
        kwargs['selections'] = []
    from guard_sglang.native_b import historical_cause
    def unexpected(*args, **kwargs):
        pytest.fail('malformed original reached B consumer')
    monkeypatch.setattr(historical_cause, 'historical_startup_cause_evidence_inputs', unexpected)
    with pytest.raises(ValueError, match='^C_STARTUP_LOG_'):
        consumer.review_retained_startup_error_log(raw, **kwargs)
