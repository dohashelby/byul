"""Exact original response cases and independent controller receipt consistency.

Consistency does not certify a client process, actor, native consumption or
socket bytes. Original RES/RPT policy and classifications are unchanged.
"""
from guard.models import canonical_json, sha256_hex
from guard.runtime.bounded import strict_json
import re
from .field_originals import _original, _report_graph, _reader_for_report
from .response_report import review_response_report
from .response_wire import ARTIFACT, SOURCE_SHA256


def review_response_wire_receipts(packet, *, prepared, sample):
    """Reuse the original strict join before EVD seal or from its report.

    Callers supply the original case preparation and protected sample capture.
    This validates metadata consistency, not sender/actor/socket authority.
    """
    packet_fields = {'schema','preparation_sha256','attempt_id','source_sha256','started_ns','finished_ns','controller_pid',
        'rows','metadata_failures','hash_domain','undecoded_socket_bytes_verified','actual_client_process_identity_verified',
        'actual_actor_authority_verified','native_option_consumption_verified','independent_clock_calibration_verified','whole_check_verified'}
    monitor_fields = {'preparation_changed', 'preparation_calls', 'preparation_diverged'}
    actual_fields = set(packet) if type(packet) is dict else set()
    monitor_valid = (actual_fields == packet_fields or
        actual_fields == packet_fields | monitor_fields and
        type(packet['preparation_changed']) is bool and type(packet['preparation_diverged']) is bool and
        type(packet['preparation_calls']) is int and 0 <= packet['preparation_calls'] <= 64)
    if (type(packet) is not dict or not monitor_valid or packet.get('schema') != 'guard-sglang-response-wire-receipts/1'
            or packet.get('preparation_sha256') != sha256_hex(canonical_json(prepared))
            or packet.get('attempt_id') != prepared['attempt_id'] or packet.get('source_sha256') != SOURCE_SHA256
            or packet.get('hash_domain') != 'UTF8_REENCODED_ORIGINAL_PROBE_BODY'
            or type(packet.get('rows')) is not list or len(packet['rows']) > 64
            or type(packet.get('metadata_failures')) is not int or packet['metadata_failures'] < 0
            or any(type(packet.get(k)) is not int or not 0 <= packet[k] < 2**63 for k in ('started_ns','finished_ns','controller_pid'))
            or packet['controller_pid'] == 0 or packet['started_ns'] > packet['finished_ns']
            or any(packet.get(k) is not False for k in ('undecoded_socket_bytes_verified',
                'actual_client_process_identity_verified', 'actual_actor_authority_verified',
                'native_option_consumption_verified', 'independent_clock_calibration_verified', 'whole_check_verified'))):
        raise ValueError('C_RESPONSE_WIRE_ORIGINAL_SCOPE_CHANGED')
    rows = {}; effects = set(); gaps = []
    for row in packet['rows']:
        fields = {'target','case','request_fixture_sha256','outcome','probe_body_utf8_sha256','probe_body_utf8_bytes',
            'reported_body_bytes','json_object_observed','field_path_sha256','option','option_field_effect_observed',
            'option_outcome','controller_read_interval_ns','runner_complete_claim','probe_source_sha256'}
        actual_fields=set(row) if type(row) is dict else set()
        if 'gateway_error_code' in actual_fields:
            fields=fields|{'gateway_error_code'}
        if (type(row) is not dict or actual_fields != fields or type(row.get('target')) is not str or type(row.get('case')) is not str
                or (row.get('gateway_error_code') is not None and
                    (type(row['gateway_error_code']) is not str or len(row['gateway_error_code'])>64
                     or re.fullmatch('[A-Z0-9_]+',row['gateway_error_code']) is None))
                or any(type(row.get(k)) is not bool for k in ('json_object_observed','option_field_effect_observed','runner_complete_claim'))
                or type(row.get('controller_read_interval_ns')) is not list or len(row['controller_read_interval_ns']) != 2
                or any(type(v) is not int for v in row['controller_read_interval_ns'])
                or not packet['started_ns'] <= row['controller_read_interval_ns'][0] <= row['controller_read_interval_ns'][1] <= packet['finished_ns']
                or not (row.get('outcome') is None or type(row.get('outcome')) is int and 100<=row['outcome']<=599
                    or type(row.get('outcome')) is str and row['outcome'] in {'timeout','refused','unreachable','dns_error','error'})
                or any(row.get(k) is not None and (type(row[k]) is not int or not 0<=row[k]<=2**31)
                    for k in ('probe_body_utf8_bytes','reported_body_bytes'))
                or type(row.get('field_path_sha256')) is not list
                or len(row['field_path_sha256'])>16384
                or any(type(v) is not str or re.fullmatch('[0-9a-f]{64}',v) is None for v in row['field_path_sha256'])):
            raise ValueError('C_RESPONSE_WIRE_CASE_INVALID')
        key = (row['target'], row['case'])
        option = row['case'][7:] if row['case'].startswith('option:') else None
        if (key in rows or row.get('probe_source_sha256') != SOURCE_SHA256 or row['option'] != option
                or option is None and row['option_field_effect_observed']
                or row['field_path_sha256']!=sorted(set(row['field_path_sha256']))
                or row['option_outcome'] != ('NOT_OPTION' if option is None else 'FIELD_EFFECT_OBSERVED' if row['option_field_effect_observed']
                    else 'HTTP_SAFE_REJECTION_ONLY' if row['outcome'] in {400,413,422} else 'NO_VISIBLE_EFFECT' if row['outcome']==200 else 'UNCONFIRMED_RESPONSE')):
            raise ValueError('C_RESPONSE_WIRE_CASE_INVALID')
        originals = [x for x in sample['samples'] if (x['target'], x['case']) == key]
        if (len(originals) != 1 or row.get('request_fixture_sha256') != originals[0]['request_fixture_sha256']
                or row.get('outcome') != originals[0]['outcome']
                or row.get('probe_body_utf8_sha256') != originals[0]['capture'].get('original_body_sha256')):
            raise ValueError('C_RESPONSE_WIRE_ORIGINAL_PAIR_CHANGED')
        rows[key] = row
        if row.get('option_field_effect_observed') is True:
            effects.add(row['option'])
        if not row.get('runner_complete_claim'):
            gaps.append(key[0] + ':' + key[1] + ':runner_incomplete')
    missing = sorted({(x['target'], x['case']) for x in sample['samples']} - set(rows))
    if packet['metadata_failures']:
        gaps.append('controller_receipt_metadata_failures')
    return {'wire_cases_correlated_to_original_samples':not missing and not gaps,
        'missing_wire_cases':[{'target':t,'case':c} for t,c in missing],
        'wire_gaps':gaps,'observed_option_field_effects':sorted(effects)}


def review_response_wire_report(store, report_ref, reader_evd_ref):
    reviewed = review_response_report(store, report_ref, reader_evd_ref)
    report, plan, _ = _report_graph(store, report_ref)
    evidence = _reader_for_report(store, report, plan, reader_evd_ref)
    raw, artifact = _original(store, evidence, ARTIFACT, 256 * 1024)
    packet = strict_json(raw, limit=256 * 1024)
    prepared_raw, _ = _original(store, evidence, 'sglang-response-case-inputs.json', 256 * 1024)
    prepared = strict_json(prepared_raw, limit=256 * 1024)
    sample_raw, _ = _original(store, evidence, 'response_samples.json', 256 * 1024)
    sample = strict_json(sample_raw, limit=256 * 1024)['capture']
    checked=review_response_wire_receipts(packet,prepared=prepared,sample=sample)
    original = evidence.observations.get('response_options_returned')
    if (checked['wire_cases_correlated_to_original_samples'] and original is not None and original.collected
            and set(original.value)!=set(checked['observed_option_field_effects'])):
        raise ValueError('C_RESPONSE_WIRE_OPTION_EFFECT_CHANGED')
    return {**reviewed, 'schema': 'guard-sglang-response-wire-report-supplement/1',
        'wire_artifact_sha256': artifact.sha256, **checked,
        'actual_client_process_identity_verified': False, 'actual_actor_authority_verified': False,
        'native_option_consumption_verified': False, 'independent_clock_calibration_verified': False,
        'undecoded_socket_bytes_verified': False, 'whole_check_verified': False}


def recipe_files():
    from pathlib import Path
    from .response_wire import recipe_files as parent
    return parent() | {Path(__file__)}
