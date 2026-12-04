"""Join existing owned usage receipt/digest originals without inventing a sender.

The current receiver logs payload SHA-256 beside the receipt's monotonic sample.
Neither file identifies the engine sender, receiver generation or clock context.
Exact byte correlation must keep those missing qualifications separate.
"""
import re
from types import SimpleNamespace
from urllib.parse import urlsplit

from guard.executors.usage_report import validate_policy, receipts, START_SCHEMA, SCOPE_PROFILE
from guard.models import canonical_json, sha256_hex
from guard.runtime.bounded import strict_json
from .sglang_usage_network_sources import source_profile

_HEX = re.compile('[0-9a-f]{64}')
_FIELDS = {'engine','engine_version','request_count'}


def _jsonl(raw):
    if raw is None:
        return None
    if type(raw) is not bytes or len(raw)>2*1024**2 or raw and not raw.endswith(b'\n'):
        raise ValueError('SGLANG_USAGE_ORIGINAL_JSONL_INVALID')
    lines = raw.splitlines()
    if len(lines)>513 or any(not line for line in lines):
        raise ValueError('SGLANG_USAGE_ORIGINAL_JSONL_INVALID')
    return [(strict_json(line,limit=65536),sha256_hex(line)) for line in lines]


def _policy(policy, namespace):
    validate_policy(SimpleNamespace(collection_profile=SCOPE_PROFILE),policy)
    if (set(policy)!={'usage_allowed','usage_report_paths','usage_settings_fresh_process',
                     'allowed_usage_fields','allowed_usage_sinks'} or policy['usage_allowed'] is not True
            or type(namespace) is not str or not re.fullmatch('[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?',namespace)
            or len(policy['allowed_usage_sinks'])!=1 or len(set(policy['allowed_usage_fields']))!=len(policy['allowed_usage_fields'])
            or not {'request_count'}<=set(policy['allowed_usage_fields'])<=_FIELDS):
        raise ValueError('SGLANG_USAGE_OWNED_POLICY_INVALID')
    sink=policy['allowed_usage_sinks'][0]
    url=urlsplit(sink)
    try:port=url.port
    except ValueError:raise ValueError('SGLANG_USAGE_OWNED_POLICY_INVALID') from None
    if (url.scheme not in {'http','https'} or url.username is not None or url.password is not None
            or url.query or url.fragment or port is not None and not 1<=port<=65535
            or not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.'+re.escape(namespace)+r'\.svc(?:\.cluster\.local)?',url.hostname or '')):
        raise ValueError('SGLANG_USAGE_OWNED_POLICY_INVALID')
    return sink


def _payloads(originals, version, policy):
    if originals is None:
        return None
    if type(originals) is not dict or len(originals)>512:
        raise ValueError('SGLANG_USAGE_PAYLOAD_ORIGINAL_INVALID')
    result={}
    for pin,raw in originals.items():
        if (type(pin) is not str or not _HEX.fullmatch(pin) or type(raw) is not bytes
                or not 1<=len(raw)<=2048 or sha256_hex(raw)!=pin):
            raise ValueError('SGLANG_USAGE_PAYLOAD_ORIGINAL_INVALID')
        value=strict_json(raw,limit=2048)
        if (type(value) is not dict or not {'request_count'}<=value.keys()<=set(policy['allowed_usage_fields'])
                or type(value['request_count']) is not int or not 1<=value['request_count']<=1000000
                or value.get('engine','sglang')!='sglang' or value.get('engine_version',version)!=version):
            raise ValueError('SGLANG_USAGE_PAYLOAD_OUTSIDE_POLICY')
        result[pin]={'bytes':len(raw),'fields':sorted(value)}
    return result


def _candidate(value, environment_sha256, target_sha256):
    if value is None:
        return None
    if (any(type(p) is not str or not _HEX.fullmatch(p) for p in (environment_sha256,target_sha256))
            or type(value) is not dict or value.get('profile')!='candidate-usage-network-metadata/1'
            or value.get('check_id') not in {'OBS-04','OBS-05'}
            or value.get('environment_sha256')!=environment_sha256 or value.get('target_sha256')!=target_sha256
            or value.get('native_producer_registered') is not False or value.get('runtime_qualified') is not False):
        raise ValueError('SGLANG_USAGE_CANDIDATE_SCOPE_INVALID')
    native=value.get('native')
    projection=native.get('projection') if type(native) is dict else None
    if (type(projection) is not dict or projection.get('schema')!='guard-sglang-usage-network-candidate-collection/1'
            or projection.get('usage_send_sensor_available') is not False
            or projection.get('actual_report_payload_fields_verified') is not False
            or type(projection.get('recordings')) is not list or len(projection['recordings'])>64):
        raise ValueError('SGLANG_USAGE_CANDIDATE_SCOPE_INVALID')
    attempts=0
    for record in projection['recordings']:
        summary=record.get('summary') if type(record) is dict else None
        if type(summary) is not dict:
            raise ValueError('SGLANG_USAGE_CANDIDATE_SCOPE_INVALID')
        rows=summary.get('network_attempts',[])
        if type(rows) is not list or len(rows)>2048:
            raise ValueError('SGLANG_USAGE_CANDIDATE_SCOPE_INVALID')
        for row in rows:
            if (type(row) is not dict or row.get('attempt_notification_only') is not True
                    or any(row.get(k) is not False for k in ('connection_succeeded_verified','report_purpose_verified','payload_fields_verified'))):
                raise ValueError('SGLANG_USAGE_CANDIDATE_SCOPE_INVALID')
        attempts+=len(rows)
    return {'check_id':value['check_id'],'target_sha256':target_sha256,
            'environment_sha256':environment_sha256,'network_attempt_notifications':attempts,
            'source_reported_data_origin':native.get('data_origin'),
            'native_payload_send_producer_present':False}


def project_originals(*, version, namespace, allowed_policy, receipts_raw=None, digests_raw=None,
                      sender_payloads=None, sender_candidate=None,
                      expected_environment_sha256=None, expected_target_sha256=None):
    profile=source_profile(version)
    sink=_policy(allowed_policy,namespace)
    payloads=_payloads(sender_payloads,version,allowed_policy)
    candidate=_candidate(sender_candidate,expected_environment_sha256,expected_target_sha256)
    receipt_rows,digest_rows=_jsonl(receipts_raw),_jsonl(digests_raw)
    indexed,received={},{}
    if receipt_rows:
        if receipt_rows[0][0]!={'schema':START_SCHEMA}:
            raise ValueError('SGLANG_USAGE_RECEIVER_START_REQUIRED')
        for row,line_sha in receipt_rows[1:]:
            receipts([row])
            ns=row['received_monotonic_ns']
            if (ns<=0 or not 1<=row['bytes']<=2048 or row['sink']!=sink or ns in received
                    or row['fields']!=sorted(set(row['fields']))
                    or not {'request_count'}<=set(row['fields'])<=set(allowed_policy['allowed_usage_fields'])):
                raise ValueError('SGLANG_USAGE_RECEIPT_BINDING_INVALID')
            received[ns]=(row,line_sha)
    for row,line_sha in digest_rows or []:
        if (type(row) is not dict or set(row)!={'received_monotonic_ns','payload_sha256'}
                or type(row['received_monotonic_ns']) is not int or row['received_monotonic_ns']<=0
                or type(row['payload_sha256']) is not str or not _HEX.fullmatch(row['payload_sha256'])
                or row['received_monotonic_ns'] in indexed):
            raise ValueError('SGLANG_USAGE_DIGEST_BINDING_INVALID')
        indexed[row['received_monotonic_ns']]=(row['payload_sha256'],line_sha)
    gaps=['actual_sglang_payload_send_producer_missing','sender_process_and_usage_purpose_unverified',
          'receiver_generation_and_clock_context_missing','independent_send_receive_attempt_binding_missing']
    if receipts_raw is None:gaps.append('receiver_receipt_original_missing')
    if digests_raw is None:gaps.append('receiver_digest_original_missing')
    if payloads is None:gaps.append('sender_payload_originals_missing')
    elif not payloads:gaps.append('sender_payload_originals_explicitly_empty')
    if candidate is None:gaps.append('engine_sender_candidate_missing')
    else:gaps.append('existing_network_candidate_records_attempts_only')
    matches=[]
    for ns,(row,line_sha) in received.items():
        if ns not in indexed:
            gaps.append('receiver_receipt_digest_partner_missing')
            continue
        pin,digest_sha=indexed[ns]
        payload=payloads.get(pin) if payloads is not None else None
        if payload is not None and (payload['fields']!=row['fields'] or payload['bytes']!=row['bytes']):
            raise ValueError('SGLANG_USAGE_ORIGINAL_PAYLOAD_MISMATCH')
        matches.append({'received_monotonic_ns':ns,'payload_sha256':pin,
            'receipt_line_sha256':line_sha,'digest_line_sha256':digest_sha,
            'receiver_digest_pair_correlated':True,'supplied_payload_original_correlated':payload is not None})
        if payload is None:gaps.append('receiver_payload_sender_original_missing')
    if set(indexed)-set(received):gaps.append('receiver_digest_receipt_partner_missing')
    origin='EXAMPLE' if candidate is not None and candidate['source_reported_data_origin']=='EXAMPLE' else 'DECLARED'
    return {'schema':'guard-sglang-owned-usage-original-join/1','data_origin':origin,
        'engine_version':version,'source_commit':profile['source_commit'],
        'policy_sha256':sha256_hex(canonical_json(allowed_policy)),'sink':sink,
        'input_missing':{'receipts':receipts_raw is None,'digests':digests_raw is None,'sender_payloads':sender_payloads is None},
        'candidate':candidate,'receiver_pairs':matches,'receiver_pairs_correlated':len(matches),
        'receiver_receipts':[{'received_monotonic_ns':ns,'receipt_line_sha256':line_sha,
            'fields':row['fields'],'bytes':row['bytes'],
            'payload_sha256':indexed[ns][0] if ns in indexed else None,
            'digest_line_sha256':indexed[ns][1] if ns in indexed else None,
            'receiver_digest_pair_correlated':ns in indexed}
            for ns,(row,line_sha) in received.items()],
        'supplied_payloads_correlated':sum(row['supplied_payload_original_correlated'] for row in matches),
        'engine_sender_verified':False,'sender_success_verified':False,'independent_receipt_verified':False,
        'forbidden_usage_enforcement_verified':False,'producer_authenticated':False,'whole_scope_complete':False,
        'gaps':sorted(set(gaps))}
