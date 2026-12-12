"""Request/connection metadata correspondence, not exclusive cost or return."""
from collections import defaultdict
import hmac,hashlib
from guard.models import canonical_json,sha256_hex
from .sglang_reuse_a_buffer_capture import project_buffer_capture
from .sglang_reuse_a_membership_collection import project_membership_capture
from .sglang_reuse_a_buffer_preparation import SglangReuseABufferInputPlan,ROLES
from .sglang_reuse_a_buffer_gateway_review import review_buffer_gateway_original
from .sglang_reuse_a_identity_sensor import decode_key,fingerprint
from .sglang_reuse_a_input_path_sensor import SglangReuseANativeMembership
from .sglang_reuse_a_field_review import _parse


def review_buffer_request_correspondence(packet,*,receipt,prepared,membership_originals,
        plan=None,gateway_originals=None,gateway_context=None,target_identity=None,private_session_original=None):
    projection=project_buffer_capture(packet,receipt=receipt,prepared=prepared,action='seal');scopes=prepared['cohort_selection_scopes']
    if (type(membership_originals) is not dict or not set(membership_originals)<=set(scopes)
            or any(type(raw) is not bytes or not 0<len(raw)<=16384 for raw in membership_originals.values())):
        raise ValueError('SGLANG_BUFFER_MEMBERSHIP_ORIGINAL_SET_INVALID')
    key=None;gateway={};gateway_ids=defaultdict(set)
    if private_session_original is not None:
        session,key,digest=decode_key(private_session_original)
        if session!=prepared['session'] or digest!=prepared['private_files']['input-path-req08-key.json']['sha256']:
            raise ValueError('SGLANG_BUFFER_GATEWAY_PRIVATE_SESSION_UNMATCHED')
    if gateway_originals is not None:
        if (type(plan) is not SglangReuseABufferInputPlan or plan.prepared!=prepared or type(gateway_originals) is not dict
                or not set(gateway_originals)<=set(scopes) or type(private_session_original) is not bytes):
            raise ValueError('SGLANG_BUFFER_GATEWAY_ORIGINAL_SET_INVALID')
        roles={name:role for role,name in ROLES.items()}
        for name,original in gateway_originals.items():
            review=review_buffer_gateway_original(plan,roles[name],original,expected=gateway_context,target_identity=target_identity)
            gateway[name]=review
            if review['gateway_identity_metadata_consistent']:gateway_ids[review['request_id_sha256']].add(name)
    entries=[];closes=[];source_gaps=set()
    for record in projection['recordings']:
        summary=record['summary'];source_gaps.update(summary['gaps'])
        if (not summary['recording_closed'] or not summary['physical_process_binding_verified']
                or set(summary['gaps'])-{'selected_buffer_cases_uncollected'}):continue
        for sample in summary['source_samples']:
            reference=dict(recording_name=record['name'],recording_sha256=record['sha256'],recording_bytes=record['bytes'],
                sample_sequence=sample['sequence'],sample_sha256=sha256_hex(canonical_json(sample)))
            (closes if sample['case_id'] is None else entries).append((sample,reference))
    rows=[];native_cases=defaultdict(set);invocation_cases=defaultdict(set);members={}
    for name,raw in membership_originals.items():
        try:member=project_membership_capture(raw,prepared=prepared,case_id=name)['capture']
        except (ValueError,TypeError,KeyError):continue
        if key is not None:
            # Reuse the original helper's canonical bytes/domain. This checks
            # record/value digest correspondence, never source/actor authority.
            encode=SglangReuseANativeMembership.canonical;value=member['value']
            signed=encode(dict(value=value,hmac_sha256=hmac.new(key,
                b'guard-sglang-native-membership/1\0'+encode(value),hashlib.sha256).hexdigest()))
            if sha256_hex(signed)!=member['record_sha256'] or len(signed)!=member['file_identity'][4]:continue
        members[name]=member
        native_cases[member['value']['native_request_hmac_sha256']].add(name)
        invocation_cases[member['value']['asgi_invocation_hmac_sha256']].add(name)
    for name,scope in scopes.items():
        digest=sha256_hex(canonical_json(scope));raw=membership_originals.get(name);member=members.get(name)
        samples=[entry for entry in entries if entry[0]['case_id']==name and entry[0]['scope_sha256']==digest]
        row=dict(case_id=name,scope_sha256=digest,source_member_correspondence_verified=False,gateway_source_case_consistent=False,
            membership_original_sha256=None if raw is None else sha256_hex(raw),source_references=[],
            connection_lost_candidate_references=[],samples_before_membership_publication=0,samples_at_or_after_membership_publication=0,gaps=[])
        if not samples:row['gaps'].append('buffer_selected_source_samples_unobserved')
        if raw is None:row['gaps'].append('buffer_native_membership_original_uncollected')
        elif member is None:row['gaps'].append('buffer_native_membership_original_invalid')
        if samples and member is not None:
            value=member['value'];bindings=set();connections=set()
            if (len(native_cases[value['native_request_hmac_sha256']])!=1
                    or len(invocation_cases[value['asgi_invocation_hmac_sha256']])!=1):
                row['gaps'].append('buffer_native_or_invocation_identity_reused_across_cases')
            for sample,_ in samples:
                if (sample['external_request_hmac_sha256']!=value['asgi_request_hmac_sha256']
                        or sample['asgi_invocation_hmac_sha256']!=value['asgi_invocation_hmac_sha256']
                        or any(sample['context'][k]!=value['clock_context'][k]
                            for k in ('uid','boot_sha256','pid_namespace','time_namespace','time_offsets_sha256'))):
                    row['gaps'].append('buffer_source_membership_identity_or_clock_unmatched')
                bindings.add((sample['asgi_invocation_hmac_sha256'],sample['attempt_hmac_sha256']))
                connections.add(sample['connection_hmac_sha256'])
                field='samples_before_membership_publication' if sample['observed_ns']<value['published_monotonic_ns'] else 'samples_at_or_after_membership_publication'
                row[field]+=1
            if len(bindings)!=1:row['gaps'].append('buffer_source_invocation_or_attempt_changed')
            if len(connections)!=1:row['gaps'].append('buffer_selected_invocation_multiple_connections')
            if not row['gaps']:
                row.update(source_member_correspondence_verified=True,membership_record_sha256=member['record_sha256'],
                    source_references=[reference for _,reference in samples],connection_hmac_sha256=next(iter(connections)),
                    asgi_request_hmac_sha256=value['asgi_request_hmac_sha256'],asgi_invocation_hmac_sha256=value['asgi_invocation_hmac_sha256'],
                    native_request_hmac_sha256=value['native_request_hmac_sha256'],source_attempt_hmac_sha256=next(iter(bindings))[1],
                    connection_lost_candidate_references=[reference for sample,reference in closes
                        if sample['connection_hmac_sha256'] in connections and digest in sample['associated_scope_sha256']
                        and value['asgi_request_hmac_sha256'] in sample['associated_requests']])
        g=gateway.get(name)
        if g is None:row['gaps'].append('buffer_gateway_original_or_context_unprovided')
        elif not g['gateway_identity_metadata_consistent']:row['gaps'].append('buffer_gateway_original_metadata_unmatched')
        elif len(gateway_ids[g['request_id_sha256']])!=1:row['gaps'].append('buffer_gateway_request_id_reused_across_cases')
        elif row['source_member_correspondence_verified']:
            rid=_parse(gateway_originals[name].journal)[0]['request_id']
            if fingerprint(key,'asgi-header',rid.encode())!=member['value']['asgi_request_hmac_sha256']:
                row['gaps'].append('buffer_gateway_header_source_membership_hmac_unmatched')
            else:row.update(gateway_source_case_consistent=True,gateway_journal_sha256=g['journal_sha256'])
        row['gaps']=sorted(set(row['gaps']));rows.append(row)
    return dict(schema='guard-sglang-buffer-request-correspondence/1',version=receipt['version'],cases=rows,
        buffer_receipt_sha256=sha256_hex(canonical_json(receipt)),source_gaps=sorted(source_gaps),
        all_selected_source_member_correspondences_verified=bool(rows) and all(r['source_member_correspondence_verified'] for r in rows),
        all_selected_gateway_source_cases_consistent=bool(rows) and all(r['gateway_source_case_consistent'] for r in rows),
        observed_membership_is_complete_connection_inventory=False,connection_is_request_exclusive=False,
        membership_record_digest_recomputation_enabled=key is not None,
        source_return_is_buffer_release=False,actual_buffer_cost_inventory_or_release_verified=False,
        actual_client_close_or_recipient_verified=False,independent_client_clock_verified=False,
        downstream_nonarrival_verified=False,
        actual_worker_or_device_consumption_verified=False,source_target_actor_qualified=False,
        producer_authenticated=False,whole_scope_complete=False)
