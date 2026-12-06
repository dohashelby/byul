"""Count already collected selected Python calls, never GPU/total executions.

Called after the existing protected current-case qualifier. No engine call,
tensor value, nearest-time guess, missing-to-zero default or source issuer.
"""
from guard.models import canonical_json,sha256_hex
from .sglang_reuse_a_recording_context import _context,_integer
from .sglang_reuse_a_send_wait import _hash
from .sglang_reuse_a_sampling_processing import processing_source_release,MODULE
from .sglang_reuse_a_sampling_info_return import FIELDS
from .sglang_reuse_a_sampling_seed import HELPERS

GAPS=frozenset({'sampling_sampler_pair_original_missing','sampling_sampler_pair_identity_or_clock_unmatched',
    'sampling_sampler_operation_replayed','sampling_sampler_constructor_generation_unmatched',
    'sampling_incomplete_entry_original_missing','sampling_incomplete_entry_unmatched',
    'sampling_selected_native_return_unobserved','sampling_seed_helper_original_missing',
    'sampling_seed_helper_call_metadata_missing','sampling_seed_helper_operation_replayed',
    'sampling_seed_helper_constructor_generation_unmatched',
    'sampling_seed_helper_sampler_enclosure_unmatched','sampling_recording_bound_or_coverage_unverified'})

def review_sampling_invocations(case,matched,*,version,case_id,capture_sha256):
    if type(case) is not dict or type(matched) is not list or not _hash(capture_sha256):
        raise ValueError('SGLANG_SAMPLING_INVOCATION_INPUT_INVALID')
    result=dict(schema='guard-sglang-sampling-invocation-review/1',case_id=case_id,
        protected_capture_sha256=capture_sha256,scope_sha256=case.get('scope_sha256'),
        native_request_hmac_sha256=case.get('native_request_hmac_sha256'),
        completed_sampler_observations=None,unreturned_sampler_observations=None,
        constructor_bound_sampler_observations=None,attributed_seed_helper_observations=None,
        constructor_bound_seed_helper_observations=None,none_seed_helper_observations=None,
        scalar_argument_path_observations={k:None for k in FIELDS},
        invocations=[],gaps=[],actual_invocation_total=None,generation_coverage_complete=False,
        sampler_values_verified=False,device_effect_verified=False,
        producer_authenticated=False,whole_scope_complete=False)
    gaps=set();pin=processing_source_release(version)['sha256'];seen=set();calls=[]
    fixed=('scope_sha256','native_request_hmac_sha256','membership_record_sha256',
        'source_receipt_sha256','row_index','sampling_info_object_hmac_sha256','context')
    def selected(row):
        return (type(row) is dict and _context(row.get('context')) and _integer(row.get('row_index'))
            and row['row_index']<64 and _integer(row.get('thread_id'),1) and _integer(row.get('monotonic_ns'))
            and row.get('scope_sha256')==case.get('scope_sha256')
            and row.get('native_request_hmac_sha256')==case.get('native_request_hmac_sha256')
            and all(_hash(row.get(k)) for k in ('scope_sha256','native_request_hmac_sha256',
                'membership_record_sha256','source_receipt_sha256','sampling_info_object_hmac_sha256')))
    def event(row,stage):
        return (selected(row) and row.get('schema')=='guard-sglang-sampling-processing-event/2'
            and row.get('version')==version and row.get('module')==MODULE and row.get('point')=='Sampler.forward'
            and row.get('source_sha256')==pin and _hash(row.get('code_sha256'))
            and _hash(row.get('operation_sha256')) and row.get('stage')==stage
            and row.get('native_python_return_observed') is (stage=='native_python_return')
            and all(row.get(k) is False for k in ('device_values_verified','device_completion_verified',
                'raw_output_observed','producer_authenticated','whole_scope_complete')))
    def identity(row):
        return sha256_hex(canonical_json(row['context'])),row['operation_sha256'],row['row_index']
    originals=case.get('sampler_processing_candidates')
    if type(originals) is not list:
        gaps.add('sampling_sampler_pair_original_missing')
    elif len(originals)>256:raise ValueError('SGLANG_SAMPLING_INVOCATION_BOUND')
    else:
        for pair in originals:
            start=pair.get('entered') if type(pair) is dict else None
            end=pair.get('returned') if type(pair) is dict else None
            if (not event(start,'forward_enter') or not event(end,'native_python_return')
                    or any(start[k]!=end[k] for k in (*fixed,'operation_sha256','thread_id','source_sha256','code_sha256'))
                    or end['monotonic_ns']<start['monotonic_ns']):
                gaps.add('sampling_sampler_pair_identity_or_clock_unmatched');continue
            ident=identity(start)
            if ident in seen:gaps.add('sampling_sampler_operation_replayed');continue
            seen.add(ident)
            generations=[]
            for info,path_ok in matched:
                if (path_ok is not True or any(info.get(k)!=start[k] for k in fixed)
                        or not _hash(info.get('native_parent_operation_sha256'))
                        or type(info.get('host_operation_sha256_by_field')) is not dict
                        or set(info['host_operation_sha256_by_field'])!=set(FIELDS)
                        or any(not _hash(v) for v in info['host_operation_sha256_by_field'].values())
                        or not _integer(info.get('constructor_returned_ns'))
                        or info['constructor_returned_ns']>start['monotonic_ns']):continue
                paths=[p for p in info.get('paths',[]) if p.get('sampler_operation_sha256')==start['operation_sha256']
                    and p.get('sampler_entered_ns')==start['monotonic_ns'] and p.get('sampler_returned_ns')==end['monotonic_ns']
                    and p.get('thread_id')==start['thread_id']
                    and all(p.get(k) is True for k in ('same_constructor_and_sampler_tensor_references',
                        'sampler_program_progress_observed','sampler_native_python_return_observed'))]
                if len(paths)==1:generations.append(info)
            bound=(len(generations)==1 and pair.get('sampling_program_progress_observed') is True
                and pair.get('tensor_reference_snapshots_consistent') is True)
            if not bound:gaps.add('sampling_sampler_constructor_generation_unmatched')
            calls.append(dict(start=start,end=end,generation=generations[0] if bound else None))
        result['completed_sampler_observations']=len(calls)
        result['constructor_bound_sampler_observations']=sum(c['generation'] is not None for c in calls)
        result['scalar_argument_path_observations']={k:result['constructor_bound_sampler_observations'] for k in FIELDS}
    incomplete=case.get('sampler_incomplete_entries')
    if type(incomplete) is not list:gaps.add('sampling_incomplete_entry_original_missing')
    elif len(incomplete)>256:raise ValueError('SGLANG_SAMPLING_INVOCATION_BOUND')
    else:
        count=0
        for entry in incomplete:
            if not event(entry,'forward_enter'):gaps.add('sampling_incomplete_entry_unmatched');continue
            if identity(entry) in seen:gaps.add('sampling_sampler_operation_replayed');continue
            seen.add(identity(entry));count+=1
        result['unreturned_sampler_observations']=count
        if count:gaps.add('sampling_selected_native_return_unobserved')
    helpers=case.get('seed_helper_candidates');helper_seen=set()
    if type(helpers) is not list:gaps.add('sampling_seed_helper_original_missing')
    elif len(helpers)>256:raise ValueError('SGLANG_SAMPLING_INVOCATION_BOUND')
    else:
        attributed=bound_count=none_count=0
        for helper in helpers:
            if (type(helper) is not dict or not _context(helper.get('context'))
                    or type(helper.get('helper_point')) is not str or not _integer(helper.get('row_index'))
                    or helper['row_index']>=64
                    or not _hash(helper.get('helper_operation_sha256'))
                    or helper.get('helper_point') not in HELPERS or helper.get('helper_source_sha256')!=pin
                    or not _hash(helper.get('helper_code_sha256')) or helper.get('helper_python_entry_return_verified') is not True
                    or not _integer(helper.get('helper_entered_ns')) or not _integer(helper.get('helper_returned_ns'))
                    or helper['helper_returned_ns']<helper['helper_entered_ns'] or not _integer(helper.get('thread_id'),1)):
                gaps.add('sampling_seed_helper_call_metadata_missing');continue
            ident=(sha256_hex(canonical_json(helper['context'])),helper['helper_operation_sha256'],helper.get('row_index'))
            if ident in helper_seen:gaps.add('sampling_seed_helper_operation_replayed');continue
            helper_seen.add(ident)
            enclosing=[c for c in calls if all(helper.get(k)==c['start'][k] for k in fixed)
                and helper['thread_id']==c['start']['thread_id']
                and c['start']['monotonic_ns']<=helper['helper_entered_ns']<=helper['helper_returned_ns']<=c['end']['monotonic_ns']]
            if len(enclosing)!=1:gaps.add('sampling_seed_helper_sampler_enclosure_unmatched');continue
            call=enclosing[0];attributed+=1
            same=(call['generation'] is not None and helper.get('matching_constructor_generations')==1
                and type(helper.get('matching_constructor_generations')) is int
                and helper.get('native_parent_operation_sha256')==call['generation'].get('native_parent_operation_sha256')
                and helper.get('helper_argument_matches_parent_info') is True)
            if not same or helper.get('seed_argument_kind')=='tensor' and helper.get('seed_helper_argument_bound_to_constructor') is not True:
                gaps.add('sampling_seed_helper_constructor_generation_unmatched')
            if same and helper.get('seed_helper_argument_bound_to_constructor') is True:bound_count+=1
            if same and helper.get('seed_argument_kind')==helper.get('parent_seed_kind')=='none':none_count+=1
            call.setdefault('helpers',[]).append(helper['helper_operation_sha256'])
        result.update(attributed_seed_helper_observations=attributed,
            constructor_bound_seed_helper_observations=bound_count,none_seed_helper_observations=none_count)
    if case.get('sampler_recording_bounds_observed') is not False:
        gaps.add('sampling_recording_bound_or_coverage_unverified')
    for call in calls:
        start,end=call['start'],call['end'];gen=call['generation']
        result['invocations'].append(dict(sampler_operation_sha256=start['operation_sha256'],
            context_sha256=sha256_hex(canonical_json(start['context'])),row_index=start['row_index'],
            entered_ns=start['monotonic_ns'],returned_ns=end['monotonic_ns'],thread_id=start['thread_id'],
            constructor_operation_sha256=gen['native_parent_operation_sha256'] if gen else None,
            host_operation_sha256_by_field=dict(gen['host_operation_sha256_by_field']) if gen else {},
            seed_helper_operation_sha256=list(call.get('helpers',[]))))
    result['gaps']=sorted(gaps)
    return result


def validate_sampling_invocation_accounting(value,*,case_id,capture_sha256):
    """Reject non-produced fields before copying a private review to a report."""
    counts={'completed_sampler_observations','unreturned_sampler_observations',
        'constructor_bound_sampler_observations','attributed_seed_helper_observations',
        'constructor_bound_seed_helper_observations','none_seed_helper_observations'}
    flags={'generation_coverage_complete','sampler_values_verified','device_effect_verified',
        'producer_authenticated','whole_scope_complete'}
    keys={'schema','case_id','protected_capture_sha256','scope_sha256','native_request_hmac_sha256',
        'scalar_argument_path_observations','invocations','gaps','actual_invocation_total',*counts,*flags}
    if (type(value) is not dict or set(value)!=keys or value['schema']!='guard-sglang-sampling-invocation-review/1'
            or value['case_id']!=case_id or value['protected_capture_sha256']!=capture_sha256
            or any(not _hash(value[k]) for k in ('protected_capture_sha256','scope_sha256','native_request_hmac_sha256'))
            or any(value[k] is not False for k in flags) or value['actual_invocation_total'] is not None
            or any(value[k] is not None and (not _integer(value[k]) or value[k]>256) for k in counts)
            or type(value['scalar_argument_path_observations']) is not dict
            or set(value['scalar_argument_path_observations'])!=set(FIELDS)
            or any(v!=value['constructor_bound_sampler_observations'] or type(v) is not type(value['constructor_bound_sampler_observations'])
                for v in value['scalar_argument_path_observations'].values())
            or type(value['invocations']) is not list or len(value['invocations'])>256
            or type(value['gaps']) is not list or len(value['gaps'])>64
            or any(type(g) is not str or g not in GAPS for g in value['gaps'])):
        raise ValueError('SGLANG_SAMPLING_INVOCATION_REVIEW_INVALID')
    seen=set();helper_seen=set();bound=helper_count=0
    for row in value['invocations']:
        if (type(row) is not dict or set(row)!={'sampler_operation_sha256','context_sha256','row_index',
                'entered_ns','returned_ns','thread_id','constructor_operation_sha256','host_operation_sha256_by_field',
                'seed_helper_operation_sha256'}
                or any(not _hash(row[k]) for k in ('sampler_operation_sha256','context_sha256'))
                or any(not _integer(row[k],1 if k=='thread_id' else 0) for k in ('row_index','entered_ns','returned_ns','thread_id'))
                or row['row_index']>=64 or row['returned_ns']<row['entered_ns']
                or row['constructor_operation_sha256'] is not None and not _hash(row['constructor_operation_sha256'])
                or type(row['host_operation_sha256_by_field']) is not dict
                or set(row['host_operation_sha256_by_field'])!=(set() if row['constructor_operation_sha256'] is None else set(FIELDS))
                or any(not _hash(v) for v in row['host_operation_sha256_by_field'].values())
                or type(row['seed_helper_operation_sha256']) is not list or len(row['seed_helper_operation_sha256'])>256
                or any(not _hash(v) for v in row['seed_helper_operation_sha256'])):
            raise ValueError('SGLANG_SAMPLING_INVOCATION_ROW_INVALID')
        ident=row['context_sha256'],row['sampler_operation_sha256'],row['row_index']
        if ident in seen:raise ValueError('SGLANG_SAMPLING_INVOCATION_ROW_REPLAY')
        seen.add(ident);bound+=row['constructor_operation_sha256'] is not None
        for helper in row['seed_helper_operation_sha256']:
            key=row['context_sha256'],helper,row['row_index']
            if key in helper_seen:raise ValueError('SGLANG_SAMPLING_INVOCATION_HELPER_REPLAY')
            helper_seen.add(key)
        helper_count+=len(row['seed_helper_operation_sha256'])
    if (value['completed_sampler_observations'] not in (None,len(seen))
            or value['completed_sampler_observations'] is None and seen
            or value['constructor_bound_sampler_observations'] not in (None,bound)
            or value['constructor_bound_sampler_observations'] is None and bound
            or value['attributed_seed_helper_observations'] not in (None,helper_count)
            or any(value[k] is not None and value['attributed_seed_helper_observations'] is not None
                and value[k]>value['attributed_seed_helper_observations'] for k in (
                    'constructor_bound_seed_helper_observations','none_seed_helper_observations'))):
        raise ValueError('SGLANG_SAMPLING_INVOCATION_COUNTS_UNMATCHED')
    return value
