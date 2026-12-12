"""Exact original frontend RAISE site, selected scalar rule and ASGI binding.

Source/metadata consistency does not authenticate its issuer, target or actor.
No exception text or arguments, prompts, tokens or model outputs are consumed.
"""
import ast,dis,math,types
from pathlib import PurePosixPath
from guard.models import canonical_json,sha256_hex
from guard.adapters.vllm_lifecycle_sensor import code_digest
from .sglang_reuse_a_sampling_binding import binding_source_release,PARAMS
from .sglang_reuse_a_recording_context import _context,_integer
from .sglang_reuse_a_sampling_error_site import valid_error_site
from .sglang_reuse_a_send_wait import _hash

PREFIXES={'temperature_nonnegative_finite':'temperature must be a non-negative finite number',
    'top_p_open_zero_closed_one':'top_p must be in (0, 1]',
    'minimum_not_above_maximum':'min_new_tokens must be in [0, max_new_tokens('}


def verification_rule_sites(version,source_original,*,source_filename):
    pin=binding_source_release(version)['modules'][PARAMS]
    if (type(source_original) is not bytes or len(source_original)!=pin['bytes'] or sha256_hex(source_original)!=pin['sha256']
            or type(source_filename) is not str or not 0<len(source_filename)<=1024
            or not PurePosixPath(source_filename).is_absolute() or '\x00' in source_filename):
        raise ValueError('SGLANG_SAMPLING_ERROR_RULE_SOURCE_INVALID')
    tree=ast.parse(source_original);owner=next(n for n in tree.body if type(n) is ast.ClassDef and n.name=='SamplingParams')
    method=next(n for n in owner.body if type(n) is ast.FunctionDef and n.name=='verify')
    found=[]
    def visit(code):
        if code.co_qualname=='SamplingParams.verify':found.append(code)
        for child in code.co_consts:
            if type(child) is types.CodeType:visit(child)
    visit(compile(source_original,source_filename,'exec',dont_inherit=True,optimize=0))
    if len(found)!=1:raise ValueError('SGLANG_SAMPLING_ERROR_RULE_CODE_UNSUPPORTED')
    code=found[0];rules={}
    for rule,prefix in PREFIXES.items():
        nodes=[]
        for node in ast.walk(method):
            if (type(node) is not ast.Raise or type(node.exc) is not ast.Call or type(node.exc.func) is not ast.Name
                    or node.exc.func.id!='ValueError' or not node.exc.args):continue
            arg=node.exc.args[0]
            text=arg.values[0].value if type(arg) is ast.JoinedStr and arg.values and type(arg.values[0]) is ast.Constant else None
            if type(text) is str and text.startswith(prefix):nodes.append(node)
        if len(nodes)!=1:raise ValueError('SGLANG_SAMPLING_ERROR_RULE_AST_UNSUPPORTED')
        n=nodes[0]
        offsets=[i.offset for i in dis.get_instructions(code) if i.opname=='RAISE_VARARGS'
            and i.positions.lineno is not None and n.lineno<=i.positions.lineno<=n.end_lineno]
        if len(offsets)!=1:raise ValueError('SGLANG_SAMPLING_ERROR_RULE_OFFSET_UNSUPPORTED')
        rules[rule]=offsets[0]
    return dict(schema='guard-sglang-sampling-verify-rule-sites/1',version=version,module=PARAMS,
        source_sha256=pin['sha256'],source_filename_sha256=sha256_hex(source_filename.encode()),
        code_sha256=code_digest(code),point='SamplingParams.verify',rules=rules,
        current_source_target_qualified=False,producer_authenticated=False)


def review_sampling_errors(events,frontend_review,*,version,scopes):
    if type(events) is not list or len(events)>1024 or type(scopes) is not dict:
        raise ValueError('SGLANG_SAMPLING_ERROR_EVENTS_INVALID')
    pin=binding_source_release(version)['modules'][PARAMS];selected={sha256_hex(canonical_json(s)):s for s in scopes.values()}
    hashes={'source_sha256','code_sha256','source_receipt_sha256','scope_sha256','asgi_request_hmac_sha256',
        'asgi_invocation_hmac_sha256','operation_sha256','owner_object_hmac_sha256'}
    flags={'producer_authenticated','token_values_observed','whole_scope_complete'}
    keys={'schema','version','point','module','context','monotonic_ns','asgi_context_active','error_site',*hashes,*flags}
    pairs=[];seen=set()
    for event in events:
        if type(event) is not dict or set(event)!=keys:raise ValueError('SGLANG_SAMPLING_ERROR_EVENT_INVALID')
        scope=selected.get(event['scope_sha256']) if _hash(event['scope_sha256']) else None
        if (event['schema']!='guard-sglang-sampling-frontend-error/1' or event['version']!=version or event['module']!=PARAMS
                or event['point'] not in {'SamplingParams.normalize','SamplingParams.verify'} or event['source_sha256']!=pin['sha256']
                or any(not _hash(event[k]) for k in hashes) or any(event[k] is not False for k in flags)
                or not _context(event['context']) or scope is None or sha256_hex(canonical_json(event['context']))!=scope['context_sha256']
                or not _integer(event['monotonic_ns']) or not scope['window_ns']['start_ns']<=event['monotonic_ns']<=scope['window_ns']['end_ns']
                or type(event['asgi_context_active']) is not bool or not valid_error_site(event['error_site'])):
            raise ValueError('SGLANG_SAMPLING_ERROR_BINDING_INVALID')
        matches=[p for p in frontend_review['pairs'] if p['returned']['phase']=='RAISE'
            and all(p['returned'][k]==event[k] for k in hashes|{'context','point','module','version'})
            and p['returned']['monotonic_ns']<=event['monotonic_ns']]
        key=(sha256_hex(canonical_json(event['context'])),event['operation_sha256'])
        if key in seen or len(matches)!=1:raise ValueError('SGLANG_SAMPLING_ERROR_RAISE_PAIR_INVALID')
        seen.add(key);pairs.append(dict(error=event,call=matches[0]['call'],raised=matches[0]['returned'],
            asgi_active_through_error=matches[0]['asgi_active_through_call'] and event['asgi_context_active'],
            current_source_target_qualified=False))
    return dict(schema='guard-sglang-sampling-frontend-error-review/1',pairs=pairs,
        producer_authenticated=False,whole_scope_complete=False)


def scalar_rejection_candidates(error_review,rule_sites):
    result=[]
    for pair in error_review['pairs']:
        event=pair['error'];site=event['error_site'];rule=None
        if (event['point']==rule_sites['point'] and event['version']==rule_sites['version']
                and event['source_sha256']==rule_sites['source_sha256'] and event['code_sha256']==rule_sites['code_sha256']
                and site['original_raise_instruction_observed'] and pair['asgi_active_through_error']):
            matches=[name for name,offset in rule_sites['rules'].items() if offset==site['instruction_offset']]
            if len(matches)==1:rule=matches[0]
        state=pair['raised']['state'];scalars=state['snapshot']['scalars'];categories=state['scalar_categories']
        def value(name):
            scalar=scalars[name]
            return scalar['value'] if scalar['present'] and scalar['type_supported'] and categories[name] in {'int','finite_float'} else None
        temperature=value('temperature');top_p=value('top_p');minimum=value('min_new_tokens');maximum=value('max_new_tokens')
        violated=(rule=='temperature_nonnegative_finite' and (categories['temperature'] in {'nan','positive_infinity','negative_infinity'}
            or type(temperature) in (int,float) and temperature<0)
            or rule=='top_p_open_zero_closed_one' and type(top_p) in (int,float) and not 0<top_p<=1
            or rule=='minimum_not_above_maximum' and type(minimum) is int and type(maximum) is int and minimum>maximum)
        result.append(dict(scope_sha256=event['scope_sha256'],asgi_request_hmac_sha256=event['asgi_request_hmac_sha256'],
            asgi_invocation_hmac_sha256=event['asgi_invocation_hmac_sha256'],operation_sha256=event['operation_sha256'],
            source_receipt_sha256=event['source_receipt_sha256'],context=event['context'],rule=rule,
            call_ns=pair['call']['monotonic_ns'],error_ns=event['monotonic_ns'],
            parameter_source_sha256=event['source_sha256'],parameter_code_sha256=event['code_sha256'],
            exact_source_raise_and_snapshot_constraint_matched=bool(violated),
            normalized_state_sha256=sha256_hex(canonical_json(state)),error_event_sha256=sha256_hex(canonical_json(event)),
            rule_sites_sha256=sha256_hex(canonical_json(rule_sites)),current_source_target_qualified=False,
            downstream_nonarrival_verified=False,whole_scope_complete=False))
    return dict(schema='guard-sglang-sampling-scalar-rejection-candidates/1',candidates=result,
        producer_authenticated=False,whole_scope_complete=False)


def bind_rejection_asgi(candidate,input_records,frontend_reviews):
    """One closed original invocation; observed absence remains unqualified.

    No HMAC is reconstructed from a public ID and no clock domains are mixed.
    Installed hooks, private-ID identity and trace completeness still require
    Main's independent current source/target receipt, not an empty call list.
    """
    from copy import deepcopy
    result=deepcopy(candidate);matches=[]
    identity=('asgi_request_hmac_sha256','asgi_invocation_hmac_sha256')
    def same(row):return all(row.get(k)==candidate[k] for k in identity)
    for record in input_records:
        summary=record['summary']
        if summary['context']!=candidate['context']:continue
        entries=[e for e in summary['asgi'] if same(e) and e['phase']=='APP_ENTER'
            and e.get('selection_scope_sha256')==candidate['scope_sha256']]
        ends=[e for e in summary['asgi'] if same(e) and e['phase'] in {'APP_RETURN','APP_RAISE'}]
        statuses=[e for e in summary['asgi'] if same(e) and e['phase']=='RESPONSE_START_SEND_RETURN']
        if len(entries)!=1 or len(ends)!=1 or len(statuses)!=1:continue
        enter,end,status=entries[0],ends[0],statuses[0]
        if not enter['monotonic_ns']<=candidate['call_ns']<=candidate['error_ns']<=status['monotonic_ns']<=end['monotonic_ns']:continue
        # In both pinned versions verify runs INSIDE _create_tokenized_object.
        # Its original RAISE is the expected enclosing boundary, not a DTO
        # RETURN or downstream dispatch. Require the source-qualified parent.
        parents=[c for c in summary['calls'] if same(c) and c['point']=='TokenizerManager._create_tokenized_object']
        parent=parents[0] if len(parents)==1 else None
        parent_bound=bool(parent and parent['phase']=='RAISE' and parent['source_pair_verified']
            and parent['asgi_active_through_call']
            and parent['started_ns']<=candidate['call_ns']<=candidate['error_ns']<=parent['finished_ns']<=status['monotonic_ns'])
        downstream=[c for c in summary['calls'] if same(c) and c['point']=='TokenizerManager._send_one_request']
        dto=[d['dto'] for f in frontend_reviews for d in f['native_dto_candidates']
            if d['dto']['context']==candidate['context'] and same(d['dto'])]
        gaps=summary['gaps']
        bounded=summary['recording_closed'] and not any(g in gaps for g in (
            'recording_end_unobserved','sealed_cutoff_unverified','native_call_end_unobserved',
            'asgi_end_unobserved','source_module_unverified','native_call_source_unverified'))
        matches.append(dict(http_status=status['http_status'],closed_trace=bounded,
            create_parent_raise_bound=parent_bound,
            app_terminal_phase=end['phase'],observed_dto_or_dispatch_calls=len(downstream)+len(dto),
            input_trace_sha256=sha256_hex(canonical_json(summary)),
            app_entry_ns=enter['monotonic_ns'],app_terminal_ns=end['monotonic_ns']))
    trace=matches[0] if len(matches)==1 else None
    result['asgi_rejection_trace']=trace
    result['same_asgi_rejection_trace_bound']=bool(trace and trace['closed_trace'] and trace['create_parent_raise_bound']
        and trace['http_status'] in {400,422} and trace['observed_dto_or_dispatch_calls']==0)
    result['downstream_nonarrival_verified']=False
    return result
