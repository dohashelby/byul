"""Closed same input-domain renderer metadata and native DTO correspondence.

Object/length provenance is explicitly not numeric token equality. No prompt,
token or returned decoded text is read or exported by this consumer.
"""
from guard.models import canonical_json,sha256_hex
from .sglang_reuse_a_recording_context import _context,_integer
from .sglang_reuse_a_send_wait import _hash
from .sglang_reuse_a_input_sources import release as input_release
from .sglang_reuse_a_input_path_sensor import CHAT
from .sglang_reuse_a_request_options_recording import _state


def review_renderer_events(events,*,version,scopes):
    if type(events) is not list or len(events)>1024 or type(scopes) is not dict:
        raise ValueError('SGLANG_RENDERER_EVENT_SET_INVALID')
    selected={sha256_hex(canonical_json(s)):s for s in scopes.values()}
    pin=input_release(version)['sources'][CHAT.replace('.','/')+'.py']
    hashes={'source_sha256','code_sha256','source_receipt_sha256','scope_sha256',
        'asgi_request_hmac_sha256','asgi_invocation_hmac_sha256','operation_sha256','owner_object_hmac_sha256'}
    keys={'schema','version','point','module','context','producer_authenticated','token_values_observed',
        'whole_scope_complete','phase','monotonic_ns','asgi_context_active','state','render_result',*hashes}
    active={};seen=set();pairs=[]
    for event in events:
        if type(event) is not dict or set(event)!=keys:raise ValueError('SGLANG_RENDERER_EVENT_INVALID')
        scope=selected.get(event['scope_sha256']) if type(event['scope_sha256']) is str else None
        if (scope is None or scope['path']!='/v1/chat/completions' or event['version']!=version
                or event['schema']!='guard-sglang-renderer-frontend-call/1'
                or event['point']!='OpenAIServingChat._render_and_encode_chat_template' or event['module']!=CHAT
                or event['source_sha256']!=pin['sha256'] or any(not _hash(event[k]) for k in hashes)
                or not _context(event['context']) or sha256_hex(canonical_json(event['context']))!=scope['context_sha256']
                or not _integer(event['monotonic_ns'])
                or not scope['window_ns']['start_ns']<=event['monotonic_ns']<=scope['window_ns']['end_ns']
                or any(event[k] is not False for k in ('producer_authenticated','token_values_observed','whole_scope_complete'))
                or type(event['asgi_context_active']) is not bool or type(event['phase']) is not str
                or event['phase'] not in {'CALL','RETURN','RAISE'}
                or not _state(event['state']) or event['state']['kind']!='renderer'):
            raise ValueError('SGLANG_RENDERER_EVENT_BINDING_INVALID')
        result=event['render_result']
        if (result is not None and (type(result) is not dict or set(result)!={'kind','length','object_hmac_sha256'}
                or result['kind']!='list' or not _integer(result['length']) or not _hash(result['object_hmac_sha256']))
                or event['phase']!='RETURN' and result is not None):
            raise ValueError('SGLANG_RENDERER_RESULT_INVALID')
        key=(sha256_hex(canonical_json(event['context'])),event['operation_sha256'])
        if event['phase']=='CALL':
            if key in seen:raise ValueError('SGLANG_RENDERER_OPERATION_REUSED')
            seen.add(key);active[key]=event;continue
        first=active.pop(key,None)
        if (first is None or event['monotonic_ns']<first['monotonic_ns']
                or any(first[k]!=event[k] for k in hashes)):
            raise ValueError('SGLANG_RENDERER_CALL_RETURN_UNPAIRED')
        before=first['state']['template_candidate'];after=event['state']['template_candidate']
        stable=(before==after and before['kind']=='literal_jinja_string')
        pairs.append(dict(entered=first,finished=event,native_return_observed=event['phase']=='RETURN',
            asgi_active_through_call=first['asgi_context_active'] and event['asgi_context_active'],
            selected_template_sha256=before['sha256'] if stable else None,
            template_candidate_stable=stable,rendered_result_observed=event['phase']=='RETURN' and result is not None,
            token_values_exact_match_verified=False,whole_scope_complete=False))
    return dict(schema='guard-sglang-renderer-frontend-review/1',version=version,pairs=pairs,
        incomplete_calls=len(active),event_bound_reached=len(events)>=256,
        producer_authenticated=False,current_target_and_template_qualified=False,whole_scope_complete=False)


def renderer_input_candidates(renderer_reviews,input_records):
    """Same frontend source/context/object -> actual typed native DTO metadata.

    Caller provides outputs of existing strict packet parsers; this candidate
    function grants no source/channel or exact-token authority of its own.
    """
    if type(renderer_reviews) is not list or type(input_records) is not list:
        raise ValueError('SGLANG_RENDERER_INPUT_CANDIDATE_SET_INVALID')
    pairs=[p for review in renderer_reviews for p in review['pairs']
           if p['native_return_observed'] and p['rendered_result_observed'] and p['asgi_active_through_call']]
    result=[]
    for pair in pairs:
        rendered=pair['finished'];value=rendered['render_result'];candidates=[]
        for record in input_records:
            summary=record['summary']
            if summary['context']!=rendered['context']:continue
            for call in summary['calls']:
                if (call['point']!='TokenizerManager._create_tokenized_object' or call['phase']!='RETURN'
                        or not call['source_pair_verified'] or not call['asgi_active_through_call']
                        or any(call[k]!=rendered[k] for k in ('asgi_request_hmac_sha256','asgi_invocation_hmac_sha256'))
                        or call['started_ns']<rendered['monotonic_ns']):continue
                state=call['state'];ids=state['native_request_hmac_sha256'];input_value=state['input']
                if type(ids) is not list or len(ids)!=1 or not _hash(ids[0]):continue
                candidates.append(dict(native_request_hmac_sha256=ids[0],dto_object_hmac_sha256=state['object_hmac_sha256'],
                    rendered_list_object_hmac_sha256=value['object_hmac_sha256'],
                    dto_input_object_hmac_sha256=input_value['object_hmac_sha256'],
                    rendered_tokens=value['length'],dto_input_tokens=input_value['length'],
                    same_frontend_list_object=input_value['kind']=='list' and input_value['object_hmac_sha256']==value['object_hmac_sha256'],
                    rendered_to_dto_length_equal=input_value['kind']=='list' and input_value['length']==value['length']))
        result.append(dict(scope_sha256=rendered['scope_sha256'],asgi_request_hmac_sha256=rendered['asgi_request_hmac_sha256'],
            asgi_invocation_hmac_sha256=rendered['asgi_invocation_hmac_sha256'],
            renderer_operation_sha256=rendered['operation_sha256'],selected_template_sha256=pair['selected_template_sha256'],
            candidates=candidates,unique_native_dto=len(candidates)==1,
            token_values_exact_match_verified=False,current_source_and_policy_qualified=False,whole_scope_complete=False))
    return dict(schema='guard-sglang-renderer-native-input-candidates/1',cases=result,
        producer_authenticated=False,whole_scope_complete=False)


def renderer_original_candidates(input_packet,pipeline_packet,*,prepared,receipt):
    """Raw current sealed packets through original strict parsers, then join."""
    from guard.runtime.bounded import strict_json
    from .sglang_reuse_a_input_collection import project_input_capture
    from .sglang_reuse_a_sampling_collection import project_sampling_capture
    if any(type(raw) is not bytes or not 0<len(raw)<=12*1024**2 for raw in (input_packet,pipeline_packet)):
        raise ValueError('SGLANG_RENDERER_ORIGINAL_PACKETS_INVALID')
    inputs=project_input_capture(strict_json(input_packet,limit=12*1024**2),prepared=prepared,action='seal')
    pipeline=project_sampling_capture(strict_json(pipeline_packet,limit=12*1024**2),receipt=receipt,prepared=prepared,action='seal')
    result=renderer_input_candidates([r['summary']['renderer_review'] for r in pipeline['recordings']],inputs['recordings'])
    return {**result,'original_pair':dict(input_packet_sha256=sha256_hex(input_packet),
        pipeline_packet_sha256=sha256_hex(pipeline_packet),input_prepared_sha256=sha256_hex(canonical_json(prepared)),
        pipeline_receipt_sha256=sha256_hex(canonical_json(receipt))),
        'input_process_contexts_consistent':inputs['all_current_process_contexts_verified'],
        'renderer_process_contexts_consistent':pipeline['all_current_process_contexts_verified'],
        'renderer_incomplete_calls':sum(r['summary']['renderer_review']['incomplete_calls'] for r in pipeline['recordings']),
        'current_source_and_template_qualified':False,'token_values_exact_match_verified':False}
