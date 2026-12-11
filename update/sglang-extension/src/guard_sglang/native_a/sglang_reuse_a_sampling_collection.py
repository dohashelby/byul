"""Dedicated sealed sampling journal parser over the existing bounded reader.

Hash/source/clock/FD consistency is not producer or target authority. No new
common collector, remote transport or engine dependency is introduced.
"""
from functools import partial
from guard.models import canonical_json,sha256_hex
from guard.runtime.bounded import strict_json
from .sglang_reuse_a_identity_collection import parse_files,READER_TEMPLATE_SHA256
from .sglang_reuse_a_recording_context import _context,_integer
from .sglang_reuse_a_sampling_preparation import validate_sampling_session
from .sglang_reuse_a_sampling_session import SCHEMA,PROFILE
from .sglang_reuse_a_sampling_worker import sampling_source_release,SglangReuseASamplingSite,review_sampling_host_calls
from .sglang_reuse_a_sampling_binding import binding_source_release
from .sglang_reuse_a_send_wait import _hash
from .sglang_reuse_a_input_path_sensor import BASE_SHA256

CAPTURE_SCHEMA='guard-sglang-owned-a-sampling-recording-capture/1'


def parse_sampling_recording(raw,*,receipt,prepared):
    validate_sampling_session(receipt,prepared)
    release=sampling_source_release(receipt['version']);binding_sources=binding_source_release(receipt['version'])['modules']
    if type(raw) is not bytes or not 0<len(raw)<=2*1024**2 or not raw.endswith(b'\n'):
        raise ValueError('SGLANG_SAMPLING_RECORDING_INVALID')
    lines=raw.splitlines(keepends=True)
    if not 2<=len(lines)<=2048:raise ValueError('SGLANG_SAMPLING_RECORDING_BOUND')
    previous='0'*64;stamp=-1;closed=False;rows=[];sites={};events=[];gaps=set();context=None;reason=None;sources=set();frontend=[]
    processing_site=None;processing_events=[];processing_source=False;seed_dispatches=[]
    renderer=[];tokens=[];frontend_errors=[]
    transfer_site=None;transfer=[];transfer_gaps=[]
    forward_site=None;forward=[];forward_gaps=[]
    info_returns=[];info_return_gaps=[]
    minimum_returns=[];minimum_return_gaps=[]
    minimum_apply_site=None;minimum_apply=[];minimum_apply_gaps=[]
    stop_site=None;stop_events=[];stop_gaps=[]
    seed_sites=[];seed_events=[];seed_gaps=[];seed_runtime_source=None;seed_runtime_gap=None
    input_validations=[];input_validation_positions=[]
    for seq,line in enumerate(lines):
        row=strict_json(line,limit=16384)
        if (type(row) is not dict or set(row)!={'seq','event','monotonic_ns','previous_sha256','payload'}
                or type(row['seq']) is not int or row['seq']!=seq or row['previous_sha256']!=previous
                or not _integer(row['monotonic_ns']) or row['monotonic_ns']<stamp
                or type(row['event']) is not str or type(row['payload']) is not dict or closed
                or canonical_json(row)+b'\n'!=line):
            raise ValueError('SGLANG_SAMPLING_RECORDING_ROW_INVALID')
        previous=sha256_hex(line);stamp=row['monotonic_ns'];payload=row['payload'];event=row['event']
        if seq==0:
            expected={'schema':SCHEMA,'profile':PROFILE,'commit':release['source_commit'],
                'session':receipt['session'],'input_session':receipt['input_session'],
                'cohort_sha256':receipt['cohort_sha256'],'settings_sha256':receipt['config_sha256'],
                'sensor_sha256':receipt['assets']['owned_a/sglang_reuse_a_sampling_session.py']['sha256'],
                'writer_helper_sha256':BASE_SHA256,'context':payload.get('context'),'producer_authenticated':False}
            if event!='START' or payload!=expected or not _context(expected['context']):
                raise ValueError('SGLANG_SAMPLING_START_INVALID')
            context=expected['context']
        elif event=='SITE':
            if set(payload)!={'version','point','module','source_sha256','code_sha256','offsets','producer_authenticated'}:
                raise ValueError('SGLANG_SAMPLING_SITE_INVALID')
            point=payload['point'];pin=release['points'].get(point) if type(point) is str else None
            offsets=payload['offsets'];wanted={'temperature','top_p','top_k','min_p'} if point=='SamplingBatchInfo.from_schedule_batch' else {'min_new_tokens'}
            if (pin is None or point in sites or payload['version']!=receipt['version']
                    or payload['module']!=pin['module'] or payload['source_sha256']!=pin['sha256']
                    or not _hash(payload['code_sha256']) or payload['producer_authenticated'] is not False
                    or type(offsets) is not list or len(offsets)!=len(wanted)
                    or any(type(p) is not list or len(p)!=2 or not _integer(p[0]) or type(p[1]) is not str for p in offsets)
                    or {p[1] for p in offsets}!=wanted or len({p[0] for p in offsets})!=len(offsets)):
                raise ValueError('SGLANG_SAMPLING_SITE_INVALID')
            sites[point]=SglangReuseASamplingSite(payload['version'],point,payload['module'],payload['source_sha256'],
                payload['code_sha256'],tuple(tuple(p) for p in offsets),None)
        elif event=='SEED_SITE':
            if seed_runtime_source is not None or seed_runtime_gap is not None:
                raise ValueError('SGLANG_SEED_RUNTIME_SOURCE_ORDER_INVALID')
            from .sglang_reuse_a_sampling_seed import seed_site_from_descriptor
            site=seed_site_from_descriptor(payload,version=receipt['version'])
            if any(s.point==site.point for s in seed_sites):raise ValueError('SGLANG_SEED_SITE_REUSED')
            seed_sites.append(site)
        elif event=='SEED_RUNTIME_SOURCE':
            from .sglang_reuse_a_sampling_seed import review_seed_runtime_source_probe
            if not seed_sites or seed_runtime_source is not None or seed_runtime_gap is not None:
                raise ValueError('SGLANG_SEED_RUNTIME_SOURCE_ORDER_INVALID')
            seed_runtime_source=review_seed_runtime_source_probe(payload,tuple(seed_sites),version=receipt['version'],
                context=context,scope_sha256=receipt['cohort_sha256'])
        elif event=='SEED_RUNTIME_SOURCE_GAP':
            if (not seed_sites or seed_runtime_source is not None or seed_runtime_gap is not None
                    or payload!={'code':'SEED_RUNTIME_PUBLIC_SOURCE_UNAVAILABLE','producer_authenticated':False}):
                raise ValueError('SGLANG_SEED_RUNTIME_SOURCE_GAP_INVALID')
            seed_runtime_gap=payload['code']
        elif event=='SEED_HELPER':
            if (payload.get('point') not in {s.point for s in seed_sites} or payload.get('context')!=context
                    or not _integer(payload.get('monotonic_ns')) or payload['monotonic_ns']>stamp):
                raise ValueError('SGLANG_SEED_HELPER_CONTEXT_INVALID')
            seed_events.append(payload)
        elif event=='SEED_GAP':
            from .sglang_reuse_a_sampling_seed import HELPERS
            if (set(payload)!={'point','code','producer_authenticated'} or type(payload['point']) is not str
                    or payload['point'] not in {*HELPERS,'all'}
                    or payload['code'] not in {'SEED_HELPER_SOURCE_ABI_UNAVAILABLE','SEED_HELPER_MONITOR_UNAVAILABLE','SEED_HELPER_PRIOR_RETURN_UNOBSERVED'}
                    or payload['producer_authenticated'] is not False):raise ValueError('SGLANG_SEED_GAP_INVALID')
            seed_gaps.append(payload['code'])
        elif event=='SEED_DISPATCH':
            if (payload.get('context')!=context or not _integer(payload.get('monotonic_ns'))
                    or payload['monotonic_ns']>stamp
                    or not any(s.point==payload.get('point') for s in seed_sites)):
                raise ValueError('SGLANG_SEED_DISPATCH_CONTEXT_INVALID')
            seed_dispatches.append(payload)
        elif event=='STOP_SITE':
            from .sglang_reuse_a_sampling_stop import stop_site_from_descriptor
            if stop_site is not None:raise ValueError('SGLANG_STOP_SITE_REUSED')
            stop_site=stop_site_from_descriptor(payload,version=receipt['version'])
        elif event in {'STOP_COMPARE','STOP_EMPTY'}:
            if (stop_site is None or payload.get('context')!=context or not _integer(payload.get('monotonic_ns'))
                    or payload['monotonic_ns']>stamp):raise ValueError('SGLANG_STOP_CONTEXT_INVALID')
            if payload.get('schema')!=('guard-sglang-stop-comparison-event/1' if event=='STOP_COMPARE'
                    else 'guard-sglang-empty-stop-branch-event/1'):raise ValueError('SGLANG_STOP_EVENT_KIND_INVALID')
            stop_events.append(payload)
        elif event=='STOP_GAP':
            if (set(payload)!={'code','producer_authenticated'}
                    or payload['code']!='STOP_COMPARISON_SOURCE_ABI_OR_MONITOR_UNAVAILABLE'
                    or payload['producer_authenticated'] is not False):raise ValueError('SGLANG_STOP_GAP_INVALID')
            stop_gaps.append('sampling_stop_source_abi_or_monitor_unavailable')
        elif event=='SOURCE':
            if (set(payload)!={'module','verified','source_sha256','code_sha256','producer_authenticated'}
                    or type(payload['module']) is not str or payload['module'] not in binding_sources
                    or type(payload['verified']) is not bool or payload['producer_authenticated'] is not False):
                raise ValueError('SGLANG_SAMPLING_MODULE_SOURCE_INVALID')
            if payload['verified']:
                if payload['source_sha256']!=binding_sources[payload['module']]['sha256'] or not _hash(payload['code_sha256']):
                    raise ValueError('SGLANG_SAMPLING_MODULE_SOURCE_INVALID')
                sources.add(payload['module'])
            elif payload['source_sha256'] is not None or payload['code_sha256'] is not None:
                raise ValueError('SGLANG_SAMPLING_MODULE_SOURCE_INVALID')
            else:gaps.add('sampling_binding_module_source_unqualified')
        elif event=='SG_SAMPLING_HOST_CALL':
            if (payload.get('context')!=context or not _integer(payload.get('monotonic_ns'))
                    or payload['monotonic_ns']>stamp):raise ValueError('SGLANG_SAMPLING_EVENT_CONTEXT_INVALID')
            scope=next((s for s in prepared['cohort_selection_scopes'].values()
                if sha256_hex(canonical_json(s))==payload.get('scope_sha256')),None)
            if scope is None or not scope['window_ns']['start_ns']<=payload['monotonic_ns']<=scope['window_ns']['end_ns']:
                raise ValueError('SGLANG_SAMPLING_EVENT_SCOPE_INVALID')
            if type(payload.get('point')) is not str or payload['point'] not in sites:raise ValueError('SGLANG_SAMPLING_EVENT_SITE_UNBOUND')
            events.append(payload)
        elif event=='INPUT_VALIDATE':
            if payload.get('context')!=context or not _integer(payload.get('monotonic_ns')) or payload['monotonic_ns']>stamp:
                raise ValueError('SGLANG_INPUT_VALIDATION_CONTEXT_INVALID')
            input_validations.append(payload)
            input_validation_positions.append(dict(operation_sha256=payload.get('operation_sha256'),phase=payload.get('phase'),seq=seq))
        elif event in {'PARAMS','DTO'}:
            if payload.get('context')!=context or not _integer(payload.get('monotonic_ns')) or payload['monotonic_ns']>stamp:
                raise ValueError('SGLANG_SAMPLING_FRONTEND_CONTEXT_INVALID')
            frontend.append(payload)
        elif event=='PARAMS_ERROR':
            if payload.get('context')!=context or not _integer(payload.get('monotonic_ns')) or payload['monotonic_ns']>stamp:
                raise ValueError('SGLANG_SAMPLING_ERROR_CONTEXT_INVALID')
            frontend_errors.append(payload)
        elif event=='SAMPLING_INFO_RETURN':
            if payload.get('context')!=context or not _integer(payload.get('monotonic_ns')) or payload['monotonic_ns']>stamp:
                raise ValueError('SGLANG_SAMPLING_INFO_RETURN_CONTEXT_INVALID')
            info_returns.append(payload)
        elif event=='SAMPLING_INFO_RETURN_GAP':
            if (set(payload)!={'code','producer_authenticated'} or payload['code']!='SAMPLING_INFO_RETURN_SOURCE_OR_MONITOR_UNAVAILABLE'
                    or payload['producer_authenticated'] is not False):raise ValueError('SGLANG_SAMPLING_INFO_RETURN_GAP_INVALID')
            info_return_gaps.append(payload['code'])
        elif event=='MINIMUM_PREPARE_RETURN':
            if payload.get('context')!=context or not _integer(payload.get('monotonic_ns')) or payload['monotonic_ns']>stamp:
                raise ValueError('SGLANG_MINIMUM_RETURN_CONTEXT_INVALID')
            minimum_returns.append(payload)
        elif event=='MINIMUM_PREPARE_RETURN_GAP':
            if (set(payload)!={'code','producer_authenticated'} or payload['code']!='MINIMUM_PREPARE_RETURN_SOURCE_OR_MONITOR_UNAVAILABLE'
                    or payload['producer_authenticated'] is not False):raise ValueError('SGLANG_MINIMUM_RETURN_GAP_INVALID')
            minimum_return_gaps.append(payload['code'])
        elif event=='MINIMUM_APPLY_SITE':
            from .sglang_reuse_a_sampling_minimum_apply import apply_site_from_descriptor
            if minimum_apply_site is not None:raise ValueError('SGLANG_MINIMUM_APPLY_SITE_REUSED')
            minimum_apply_site=apply_site_from_descriptor(payload,version=receipt['version'])
        elif event=='MINIMUM_APPLY':
            if payload.get('context')!=context or not _integer(payload.get('monotonic_ns')) or payload['monotonic_ns']>stamp:
                raise ValueError('SGLANG_MINIMUM_APPLY_CONTEXT_INVALID')
            minimum_apply.append(payload)
        elif event=='MINIMUM_APPLY_GAP':
            if (set(payload)!={'code','producer_authenticated'} or payload['code']!='MINIMUM_APPLY_SOURCE_ABI_OR_MONITOR_UNAVAILABLE'
                    or payload['producer_authenticated'] is not False):raise ValueError('SGLANG_MINIMUM_APPLY_GAP_INVALID')
            minimum_apply_gaps.append(payload['code'])
        elif event=='RENDER':
            if payload.get('context')!=context or not _integer(payload.get('monotonic_ns')) or payload['monotonic_ns']>stamp:
                raise ValueError('SGLANG_RENDERER_EVENT_CONTEXT_INVALID')
            renderer.append(payload)
        elif event=='TOKEN':
            if payload.get('context')!=context or not _integer(payload.get('monotonic_ns')) or payload['monotonic_ns']>stamp:
                raise ValueError('SGLANG_TOKEN_WITNESS_CONTEXT_INVALID')
            tokens.append(payload)
        elif event=='TOKEN_TRANSFER_SITE':
            from .sglang_reuse_a_token_transfer import transfer_site_from_descriptor
            if transfer_site is not None:raise ValueError('SGLANG_TOKEN_TRANSFER_SITE_REUSED')
            transfer_site=transfer_site_from_descriptor(payload,version=receipt['version'])
        elif event=='TOKEN_TRANSFER':
            if payload.get('context')!=context or not _integer(payload.get('monotonic_ns')) or payload['monotonic_ns']>stamp:
                raise ValueError('SGLANG_TOKEN_TRANSFER_CONTEXT_INVALID')
            transfer.append(payload)
        elif event=='TOKEN_TRANSFER_GAP':
            if (set(payload)!={'code','producer_authenticated'} or type(payload['code']) is not str
                    or payload['code'] not in {'TOKEN_TRANSFER_SOURCE_ABI_UNAVAILABLE','TOKEN_TRANSFER_MONITOR_UNAVAILABLE'}
                    or payload['producer_authenticated'] is not False):raise ValueError('SGLANG_TOKEN_TRANSFER_GAP_INVALID')
            transfer_gaps.append(payload['code'])
        elif event=='TOKEN_FORWARD_SITE':
            from .sglang_reuse_a_token_forward import forward_site_from_descriptor
            if forward_site is not None:raise ValueError('SGLANG_TOKEN_FORWARD_SITE_REUSED')
            forward_site=forward_site_from_descriptor(payload,version=receipt['version'])
        elif event=='TOKEN_FORWARD':
            if payload.get('context')!=context or not _integer(payload.get('monotonic_ns')) or payload['monotonic_ns']>stamp:
                raise ValueError('SGLANG_TOKEN_FORWARD_CONTEXT_INVALID')
            forward.append(payload)
        elif event=='TOKEN_FORWARD_GAP':
            if (set(payload)!={'code','producer_authenticated'} or type(payload['code']) is not str
                    or payload['code'] not in {'TOKEN_FORWARD_SOURCE_ABI_UNAVAILABLE','TOKEN_FORWARD_MONITOR_UNAVAILABLE'}
                    or payload['producer_authenticated'] is not False):raise ValueError('SGLANG_TOKEN_FORWARD_GAP_INVALID')
            forward_gaps.append(payload['code'])
        elif event=='PROCESS_SITE':
            from .sglang_reuse_a_sampling_processing import processing_site_from_descriptor
            if processing_site is not None:raise ValueError('SGLANG_SAMPLING_PROCESSING_SITE_REPEATED')
            processing_site=processing_site_from_descriptor(payload,version=receipt['version'])
        elif event=='PROCESS_SOURCE':
            from .sglang_reuse_a_sampling_processing import processing_source_release
            pin=processing_source_release(receipt['version'])
            if (set(payload)!={'module','verified','source_sha256','code_sha256','producer_authenticated'}
                    or payload['module']!=pin['module'] or type(payload['verified']) is not bool
                    or payload['producer_authenticated'] is not False
                    or payload['verified'] and (payload['source_sha256']!=pin['sha256'] or not _hash(payload['code_sha256']))
                    or not payload['verified'] and (payload['source_sha256'] is not None or payload['code_sha256'] is not None)):
                raise ValueError('SGLANG_SAMPLING_PROCESSING_SOURCE_INVALID')
            processing_source=payload['verified']
        elif event=='PROCESS':
            if (payload.get('context')!=context or not _integer(payload.get('monotonic_ns'))
                    or payload['monotonic_ns']>stamp):raise ValueError('SGLANG_SAMPLING_PROCESSING_CONTEXT_INVALID')
            processing_events.append(payload)
        elif event=='PROCESS_GAP':
            if (set(payload)!={'code','producer_authenticated'} or type(payload['code']) is not str
                    or payload['code'] not in {'SAMPLING_PROCESSING_SOURCE_ABI_UNAVAILABLE','SAMPLING_PROCESSING_MONITOR_UNAVAILABLE'}
                    or payload['producer_authenticated'] is not False):raise ValueError('SGLANG_SAMPLING_PROCESSING_GAP_INVALID')
            gaps.add(payload['code'])
        elif event=='GAP':
            if (set(payload)!={'point','code','producer_authenticated'} or type(payload['point']) is not str
                    or payload['point'] not in release['points'] or payload['code']!='SAMPLING_SITE_SOURCE_ABI_OR_TOOL_UNAVAILABLE'
                    or payload['producer_authenticated'] is not False):raise ValueError('SGLANG_SAMPLING_GAP_INVALID')
            gaps.add(payload['code'])
        elif event=='END':
            if set(payload)!={'reason'} or type(payload['reason']) is not str or payload['reason'] not in {'SEALED','PROCESS_EXIT','BOUND_REACHED','CONTROL_UNAVAILABLE'}:
                raise ValueError('SGLANG_SAMPLING_END_INVALID')
            reason=payload['reason'];closed=True
        else:raise ValueError('SGLANG_SAMPLING_EVENT_UNSUPPORTED')
        rows.append(row)
    review=review_sampling_host_calls(events,tuple(sites.values()))
    from .sglang_reuse_a_sampling_normalized import review_sampling_frontend
    frontend_review=review_sampling_frontend(frontend,version=receipt['version'],scopes=prepared['cohort_selection_scopes'])
    from .sglang_reuse_a_sampling_rejections import review_sampling_errors
    frontend_error_review=review_sampling_errors(frontend_errors,frontend_review,version=receipt['version'],scopes=prepared['cohort_selection_scopes'])
    from .sglang_reuse_a_sampling_processing import review_processing_events
    processing_review=review_processing_events(processing_events,processing_site,scopes=prepared['cohort_selection_scopes'])
    from .sglang_reuse_a_sampling_info_return import review_info_returns,info_processing_candidates
    info_return_review=review_info_returns(info_returns,tuple(sites.values()),scopes=prepared['cohort_selection_scopes'])
    info_return_review['gaps']=sorted(set(info_return_gaps))
    info_processing_review=info_processing_candidates(info_return_review,review,processing_review)
    from .sglang_reuse_a_sampling_minimum_return import review_minimum_returns,minimum_prepare_candidates
    minimum_return_review=review_minimum_returns(minimum_returns,tuple(sites.values()),scopes=prepared['cohort_selection_scopes'])
    minimum_return_review['gaps']=sorted(set(minimum_return_gaps))
    minimum_prepare_review=minimum_prepare_candidates(minimum_return_review,review)
    from .sglang_reuse_a_sampling_minimum_apply import review_minimum_apply_events,minimum_apply_candidates
    minimum_apply_review=review_minimum_apply_events(minimum_apply,minimum_apply_site,scopes=prepared['cohort_selection_scopes'])
    minimum_apply_review['gaps']=sorted(set(minimum_apply_gaps))
    minimum_apply_source_review=minimum_apply_candidates(minimum_return_review,minimum_prepare_review,minimum_apply_review)
    from .sglang_reuse_a_sampling_stop import review_stop_events
    stop_review=review_stop_events(stop_events,stop_site,scopes=prepared['cohort_selection_scopes'])
    stop_review['gaps']=sorted(set(stop_gaps))
    from .sglang_reuse_a_sampling_seed import review_seed_helper_events,seed_helper_candidates
    seed_review=review_seed_helper_events(seed_events,tuple(seed_sites),scopes=prepared['cohort_selection_scopes'])
    seed_review['gaps']=sorted(set(seed_gaps))
    seed_source_review=seed_helper_candidates(info_return_review,seed_review)
    from .sglang_reuse_a_sampling_seed import review_seed_dispatch_events
    dispatch_review=review_seed_dispatch_events(seed_dispatches,tuple(seed_sites),scopes=prepared['cohort_selection_scopes'])
    from .sglang_reuse_a_sampling_frontend import review_input_validation_events
    input_validation_review=review_input_validation_events(input_validations,version=receipt['version'],scopes=prepared['cohort_selection_scopes'])
    from .sglang_reuse_a_renderer_recording import review_renderer_events
    renderer_review=review_renderer_events(renderer,version=receipt['version'],scopes=prepared['cohort_selection_scopes'])
    from .sglang_reuse_a_token_witness import review_token_witness_events
    token_review=review_token_witness_events(tokens,version=receipt['version'],scopes=prepared['cohort_selection_scopes'])
    from .sglang_reuse_a_token_transfer import review_transfer_events
    transfer_review=review_transfer_events(transfer,transfer_site,scopes=prepared['cohort_selection_scopes'])
    transfer_review['gaps']=sorted(set(transfer_gaps))
    from .sglang_reuse_a_token_forward import review_forward_events
    forward_review=review_forward_events(forward,forward_site,scopes=prepared['cohort_selection_scopes'])
    forward_review['gaps']=sorted(set(forward_gaps))
    if not closed:gaps.add('sampling_recording_end_unobserved')
    if reason!='SEALED':gaps.add('sampling_sealed_cutoff_unverified')
    if len(events)>=256:gaps.add('sampling_monitor_event_bound_reached')
    if len(frontend)>=256:gaps.add('sampling_frontend_event_bound_reached')
    if review['incomplete_call_count']:gaps.add('sampling_native_call_return_incomplete')
    if not review['pairs']:gaps.add('sampling_host_scalar_native_return_unobserved')
    if sources!=set(binding_sources):gaps.add('sampling_current_binding_source_set_incomplete')
    if frontend_review['incomplete_calls']:gaps.add('sampling_frontend_call_return_incomplete')
    if not processing_source:gaps.add('sampling_processing_current_module_source_unqualified')
    if processing_site is None:gaps.add('sampling_processing_current_site_unobserved')
    if processing_review['incomplete_native_returns']:gaps.add('sampling_processing_native_return_incomplete')
    if processing_review['event_bound_reached']:gaps.add('sampling_processing_event_bound_reached')
    if not processing_review['pairs']:gaps.add('sampling_processing_native_return_unobserved')
    if renderer_review['incomplete_calls']:gaps.add('renderer_native_call_return_incomplete')
    if renderer_review['event_bound_reached']:gaps.add('renderer_observation_bound_reached')
    return rows,dict(schema='guard-sglang-sampling-recording-summary/1',context=context,recording_closed=closed,
        sites=[dict(version=s.version,point=s.point,module=s.module,source_sha256=s.source_sha256,
            code_sha256=s.code_sha256,offsets=[list(p) for p in s.offsets]) for s in sites.values()],
        host_call_review=review,frontend_review=frontend_review,processing_review=processing_review,
        frontend_error_review=frontend_error_review,input_validation_review=input_validation_review,
        input_validation_source_positions=input_validation_positions,
        info_return_review=info_return_review,info_processing_review=info_processing_review,
        minimum_return_review=minimum_return_review,minimum_prepare_review=minimum_prepare_review,
        minimum_apply_review=minimum_apply_review,
        minimum_apply_source_review=minimum_apply_source_review,
        stop_comparison_review=stop_review,
        seed_helper_review=seed_review,seed_helper_source_review=seed_source_review,seed_dispatch_review=dispatch_review,
        seed_runtime_source_diagnostic=dict(observed=seed_runtime_source is not None,record=seed_runtime_source,gap=seed_runtime_gap,
            argument_reader_verified=False,approved_source_verified=False,scope_meaning='current bootstrap cohort, not a per-request argument observation'),
        renderer_review=renderer_review,token_review=token_review,transfer_review=transfer_review,forward_review=forward_review,
        gaps=sorted(gaps),physical_process_binding_verified=False,
        producer_authenticated=False,current_target_and_source_qualified=False,whole_scope_complete=False)


def project_sampling_capture(packet,*,receipt,prepared,action='seal'):
    validate_sampling_session(receipt,prepared)
    records=parse_files(packet,session=receipt['session'],settings_sha256=receipt['config_sha256'],action=action,
        capture_schema=CAPTURE_SCHEMA,recording_parser=partial(parse_sampling_recording,receipt=receipt,prepared=prepared))
    return dict(schema='guard-sglang-sampling-capture-projection/1',session=receipt['session'],
        input_session=receipt['input_session'],recordings=records,
        all_current_process_contexts_verified=all(r['summary']['physical_process_binding_verified'] for r in records),
        producer_authenticated=False,current_target_and_source_qualified=False,whole_scope_complete=False)


def sampling_capture_contract(receipt,prepared,*,reader_template,action='seal'):
    validate_sampling_session(receipt,prepared)
    if (type(reader_template) is not bytes or sha256_hex(reader_template)!=READER_TEMPLATE_SHA256
            or type(action) is not str or action not in {'read','seal'}):
        raise ValueError('SGLANG_SAMPLING_CAPTURE_SOURCE_UNVERIFIED')
    source=reader_template.decode()
    substitutions={'__GUARD_SESSION__':receipt['session'],'__GUARD_SETTINGS_SHA256__':receipt['config_sha256'],
        '__GUARD_ACTION__':action,'__GUARD_SETTINGS_NAME__':receipt['settings_name'],'__GUARD_CAPTURE_SCHEMA__':CAPTURE_SCHEMA}
    for token,value in substitutions.items():
        if source.count(token)!=1:raise ValueError('SGLANG_SAMPLING_CAPTURE_SOURCE_UNVERIFIED')
        source=source.replace(token,repr(value))
    return dict(reader_source=source,reader_source_sha256=sha256_hex(source.encode()),
        required_assets=receipt['assets'],required_directory=receipt['config']['output_dir'],
        project=partial(project_sampling_capture,receipt=receipt,prepared=prepared,action=action),
        current_target_and_assets_verified=False,producer_authenticated=False)
