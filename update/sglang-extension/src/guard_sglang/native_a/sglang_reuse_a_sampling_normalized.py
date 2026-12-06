"""Closed frontend normalization/DTO metadata and host scalar correspondence.

These source candidates are never their own channel/actor qualification and do
not establish tensor contents, device completion or whole-check verification.
"""
from .sglang_reuse_a_recording_context import _context,_integer
from .sglang_reuse_a_send_wait import canonical_json,sha256_hex,_hash
from .sglang_reuse_a_sampling_binding import binding_source_release,PARAMS
from .sglang_reuse_a_input_sources import release as input_release
from .sglang_reuse_a_input_path_sensor import TOKENIZER
from .sglang_reuse_a_request_options_sensor import SCALARS
from .sglang_reuse_a_request_options_recording import _state

_CATEGORIES={'absent','none','bool','int','int_out_of_range','finite_float','nan',
             'positive_infinity','negative_infinity','unsupported'}


def _scalar_state(state):
    valid=(type(state) is dict and set(state) in ({'snapshot','scalar_categories'},{'snapshot','scalar_categories','auxiliary_sampling'})
        and _state(state['snapshot']) and state['snapshot']['kind']=='sampling_params'
        and type(state['scalar_categories']) is dict and set(state['scalar_categories'])==set(SCALARS)
        and all(type(v) is str and v in _CATEGORIES for v in state['scalar_categories'].values()))
    if not valid:return False
    if 'auxiliary_sampling' in state:
        from .sglang_reuse_a_sampling_auxiliary import valid_auxiliary
        if not valid_auxiliary(state['auxiliary_sampling']):return False
    for name,category in state['scalar_categories'].items():
        row=state['snapshot']['scalars'][name];value=row['value']
        if category=='absent':
            if row['present']:return False
        elif not row['present']:return False
        elif category=='none':
            if value is not None or not row['type_supported']:return False
        elif category=='bool':
            if type(value) is not bool or not row['type_supported']:return False
        elif category=='int':
            if type(value) is not int or not row['type_supported']:return False
        elif category=='finite_float':
            if type(value) is not float or not row['type_supported']:return False
        elif value is not None or row['type_supported']:return False
    return True


def review_sampling_frontend(events,*,version,scopes):
    if type(events) is not list or len(events)>1024 or type(scopes) is not dict:
        raise ValueError('SGLANG_SAMPLING_FRONTEND_EVENTS_INVALID')
    selected={sha256_hex(canonical_json(s)):s for s in scopes.values()}
    parameter_pin=binding_source_release(version)['modules'][PARAMS]
    tokenizer_pin=input_release(version)['sources'][TOKENIZER.replace('.','/')+'.py']
    calls={};pairs=[];dtos=[]
    common={'schema','version','point','module','source_sha256','code_sha256','source_receipt_sha256',
        'scope_sha256','context','asgi_request_hmac_sha256','asgi_invocation_hmac_sha256','monotonic_ns',
        'producer_authenticated','token_values_observed','whole_scope_complete','state'}
    for event in events:
        if type(event) is not dict:raise ValueError('SGLANG_SAMPLING_FRONTEND_EVENT_INVALID')
        dto=event.get('schema')=='guard-sglang-sampling-dto-return/1'
        expected=common|({'native_request_hmac_sha256','dto_object_hmac_sha256',
            'params_object_hmac_sha256','membership_published'} if dto else
            {'operation_sha256','owner_object_hmac_sha256','phase','asgi_context_active'})
        if dto and 'request_count' in event:
            from .sglang_reuse_a_sampling_auxiliary import valid_request_count
            count=event['request_count']
            count_scope=selected.get(event.get('scope_sha256')) if type(event.get('scope_sha256')) is str else None
            count_keys={'request_object_hmac_sha256','scope_sha256','asgi_request_hmac_sha256',
                'asgi_invocation_hmac_sha256','source_module','source_sha256','observed_monotonic_ns','snapshot'}
            if (type(count) is not dict or set(count)!=count_keys
                    or count['source_module']!='sglang.srt.managers.io_struct'
                    or count['source_sha256']!=input_release(version)['sources']['sglang/srt/managers/io_struct.py']['sha256']
                    or not _hash(count['request_object_hmac_sha256'])
                    or any(count[k]!=event.get(k) for k in ('scope_sha256','asgi_request_hmac_sha256','asgi_invocation_hmac_sha256'))
                    or not _integer(count['observed_monotonic_ns'])
                    or count_scope is None or not count_scope['window_ns']['start_ns']<=count['observed_monotonic_ns']<=count_scope['window_ns']['end_ns']
                    or count['observed_monotonic_ns']>event['monotonic_ns']
                    or not valid_request_count(count['snapshot'])):
                raise ValueError('SGLANG_SAMPLING_DTO_COUNT_BINDING_INVALID')
            expected=expected|{'request_count'}
        if set(event)!=expected:raise ValueError('SGLANG_SAMPLING_FRONTEND_EVENT_INVALID')
        hashes={k for k in expected if k.endswith('_sha256')}
        scope=selected.get(event['scope_sha256']) if type(event['scope_sha256']) is str else None
        if (scope is None or event['version']!=version or not _context(event['context'])
                or sha256_hex(canonical_json(event['context']))!=scope['context_sha256']
                or any(not _hash(event[k]) for k in hashes) or not _integer(event['monotonic_ns'])
                or any(event[k] is not False for k in ('producer_authenticated','token_values_observed','whole_scope_complete'))
                or not _scalar_state(event['state'])):
            raise ValueError('SGLANG_SAMPLING_FRONTEND_BINDING_INVALID')
        if dto:
            if (event['module']!=TOKENIZER or event['source_sha256']!=tokenizer_pin['sha256']
                    or event['point']!='TokenizerManager._create_tokenized_object'
                    or event['membership_published'] is not False
                    or not scope['window_ns']['start_ns']<=event['monotonic_ns']<=scope['window_ns']['end_ns']):
                raise ValueError('SGLANG_SAMPLING_DTO_SOURCE_INVALID')
            dtos.append(event);continue
        if (event['schema']!='guard-sglang-sampling-frontend-call/1' or event['module']!=PARAMS
                or event['source_sha256']!=parameter_pin['sha256']
                or event['point'] not in {'SamplingParams.normalize','SamplingParams.verify'}
                or type(event['phase']) is not str or event['phase'] not in {'CALL','RETURN','RAISE'}
                or type(event['asgi_context_active']) is not bool):
            raise ValueError('SGLANG_SAMPLING_PARAMETER_SOURCE_INVALID')
        key=(event['context']['pid'],event['context']['start_ticks'],event['operation_sha256'])
        if event['phase']=='CALL':
            if (key in calls or event['asgi_context_active'] is not True
                    or not scope['window_ns']['start_ns']<=event['monotonic_ns']<=scope['window_ns']['end_ns']):
                raise ValueError('SGLANG_SAMPLING_PARAMETER_CALL_INVALID')
            calls[key]=event
        else:
            call=calls.get(key)
            identity=expected-{'state','phase','monotonic_ns','asgi_context_active'}
            if (call is None or any(call[k]!=event[k] for k in identity)
                    or call['monotonic_ns']>event['monotonic_ns']
                    or any(pair['call']==call for pair in pairs)):
                raise ValueError('SGLANG_SAMPLING_PARAMETER_RETURN_INVALID')
            pairs.append(dict(call=call,returned=event,asgi_active_through_call=call['asgi_context_active']
                and event['asgi_context_active'] and event['monotonic_ns']<=scope['window_ns']['end_ns']))
    candidates=[]
    for dto in dtos:
        linked=[p for p in pairs if p['returned']['phase']=='RETURN' and p['asgi_active_through_call']
            and p['returned']['owner_object_hmac_sha256']==dto['params_object_hmac_sha256']
            and all(p['returned'][k]==dto[k] for k in ('context','scope_sha256','asgi_request_hmac_sha256','asgi_invocation_hmac_sha256'))
            and p['returned']['monotonic_ns']<=dto['monotonic_ns']]
        normalize=[p for p in linked if p['returned']['point']=='SamplingParams.normalize']
        verify=[p for p in linked if p['returned']['point']=='SamplingParams.verify']
        valid=(len(normalize)==len(verify)==1 and normalize[0]['returned']['monotonic_ns']<=verify[0]['call']['monotonic_ns']
            and verify[0]['returned']['state']==dto['state'])
        candidates.append(dict(dto=dto,normalize=normalize[0] if len(normalize)==1 else None,
            verify=verify[0] if len(verify)==1 else None,normalized_object_to_native_dto=valid,
            actual_worker_consumption_verified=False))
    return dict(schema='guard-sglang-sampling-frontend-review/1',version=version,pairs=pairs,
        native_dto_candidates=candidates,incomplete_calls=len(calls)-len(pairs),
        producer_authenticated=False,current_source_and_actor_qualified=False,whole_scope_complete=False)


def compare_normalized_host_arguments(frontend_reviews,host_reviews):
    if type(frontend_reviews) is not list or type(host_reviews) is not list:
        raise ValueError('SGLANG_SAMPLING_NORMALIZED_HOST_INPUT_INVALID')
    dtos=[d for r in frontend_reviews for d in r['native_dto_candidates'] if d['normalized_object_to_native_dto']]
    pairs=[p for r in host_reviews for p in r['pairs']]
    result=[]
    clock=('boot_sha256','pid_namespace','time_namespace','time_offsets_sha256')
    for pair in pairs:
        call=pair['call'];returned=pair['returned']
        matching=[d for d in dtos if d['dto']['scope_sha256']==call['scope_sha256']
            and d['dto']['native_request_hmac_sha256']==call['native_request_hmac_sha256']
            and all(d['dto']['context'][k]==call['context'][k] for k in clock)
            and d['dto']['context']!=call['context'] and d['dto']['monotonic_ns']<=call['monotonic_ns']]
        dto=matching[0]['dto'] if len(matching)==1 else None
        field=call['field'];scalar=dto['state']['snapshot']['scalars'].get(field) if dto else None
        category=dto['state']['scalar_categories'].get(field) if dto else None
        known=(scalar is not None and scalar['present'] and scalar['type_supported']
            and category in {'int','finite_float'} and call['scalar_argument_observed']
            and returned['scalar_argument_observed'])
        equal=bool(known and scalar['value']==call['scalar']==returned['scalar'] and pair['scalar_argument_stable'])
        result.append(dict(scope_sha256=call['scope_sha256'],native_request_hmac_sha256=call['native_request_hmac_sha256'],
            field=field,host_operation_sha256=call['operation_sha256'],matching_native_dtos=len(matching),
            native_parent_operation_sha256=call.get('native_parent_operation_sha256'),
            normalized_scalar_category=category,normalized_to_host_scalar_equal=equal,
            host_native_callable_return_observed=True,device_values_verified=False,
            actual_source_and_policy_qualified=False,whole_scope_complete=False))
    return dict(schema='guard-sglang-normalized-host-sampling-candidates/1',candidates=result,
        producer_authenticated=False,whole_scope_complete=False)
