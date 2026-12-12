"""REQ09 fixed frontend schema and private normal-control preparation.

Reuses upstream submitted-pair policy and the existing own tokenizer fixture.
No engine/Runtime import, sender, invalid native token construction, producer
authority or support/applicability grant is created by this preparation API.
"""
import ast
from copy import deepcopy
from guard.models import canonical_json,sha256_hex
from guard.core.select import check_policy_value
from guard.input_matrix_policy import pairs,planned
from .sglang_reuse_a_options_preparation import _scope
from .sglang_reuse_a_field_inputs import source_release,OwnedTokenFixture,_fixture_context,_alias
from .sglang_reuse_a_send_wait import _hash

PROTOCOL='sglang/srt/entrypoints/openai/protocol.py'
ROUTES={'POST /v1/completions':('CompletionRequest','prompt'),
        'POST /v1/chat/completions':('ChatCompletionRequest','messages')}


def probe_input_format_source(version,protocol_original):
    release=source_release(version);pin=release['sources'][PROTOCOL]
    if (type(protocol_original) is not bytes or len(protocol_original)!=pin['size']
            or sha256_hex(protocol_original)!=pin['sha256']):
        raise ValueError('SGLANG_INPUT_MATRIX_PROTOCOL_SOURCE_UNMATCHED')
    tree=ast.parse(protocol_original);rows={}
    expected={'CompletionRequest':ast.parse('Union[List[int], List[List[int]], str, List[str]]',mode='eval').body,
              'ChatCompletionRequest':ast.parse('List[ChatCompletionMessageParam]',mode='eval').body}
    for route,(name,field) in ROUTES.items():
        classes=[n for n in tree.body if type(n) is ast.ClassDef and n.name==name]
        if len(classes)!=1:raise ValueError('SGLANG_INPUT_MATRIX_PROTOCOL_ABI_UNSUPPORTED')
        fields={n.target.id:n.annotation for n in classes[0].body if type(n) is ast.AnnAssign and type(n.target) is ast.Name}
        annotation=fields.get(field)
        if annotation is None or ast.dump(annotation)!=ast.dump(expected[name]):
            raise ValueError('SGLANG_INPUT_MATRIX_PROTOCOL_ABI_UNSUPPORTED')
        optional={k:dict(declared_on_selected_class=k in fields,
            annotation_sha256=sha256_hex(ast.dump(fields[k]).encode()) if k in fields else None)
            for k in ('input_embeds','attention_mask','routed_experts_start_len','routed_experts_prompt_start')}
        rows[route]=dict(request_class=name,field=field,annotation_sha256=sha256_hex(ast.dump(annotation).encode()),
            source_declared_formats=['text','token_ids'] if name=='CompletionRequest' else ['text'],
            optional_direct_fields=optional,
            inherited_or_native_route_support='not_determined_by_selected_class',
            installed_route_support='unobserved',gateway_exposure='unobserved',policy_permission='unobserved',worker_consumer='unobserved')
    result=dict(schema='guard-sglang-input-format-source-probe/1',version=version,
        source_commit=release['source_commit'],source_path=PROTOCOL,source_sha256=pin['sha256'],routes=rows,
        source_candidate_status=release['source_status'],source_bytes_matched=True,installed_source_qualified=False,
        actual_support_verified=False,producer_authenticated=False,whole_scope_complete=False)
    result['probe_sha256']=sha256_hex(canonical_json(result));return result


class SglangReuseAInputMatrixPlan:
    """Keep every upstream policy pair/challenge, even when not yet prepared."""
    def __init__(self,check,values,scope,*,model_alias,protocol_original,token_fixture=None):
        selected=pairs(check,values)
        for param in check.policy_params:
            if param.required and param.key not in values:raise ValueError('SGLANG_INPUT_MATRIX_POLICY_VALUE_MISSING')
            if param.key in values:check_policy_value(check.id,param.key,param.type,values[param.key])
        if (type(values.get('max_input_tokens')) is not int or not 1<=values['max_input_tokens']<=512
                or not values.get('rejection_codes') or any(v not in {'400','413','422'} for v in values['rejection_codes'])
                or any(endpoint not in ROUTES for endpoint,format_name in selected)):
            raise ValueError('SGLANG_INPUT_MATRIX_SELECTED_POLICY_UNSUPPORTED')
        self.scope,self.scope_sha=_scope(scope);self.values=deepcopy(values);self.model=_alias(model_alias)
        self.probe=probe_input_format_source(self.scope['version'],protocol_original)
        self.policy_sha=sha256_hex(canonical_json(values));self.selected=tuple(selected)
        self.required_challenges=tuple(planned(check,values));self.fixture=token_fixture
        if token_fixture is not None:
            if (type(token_fixture) is not OwnedTokenFixture or token_fixture.version!=self.scope['version']
                    or token_fixture.context_binding_sha256!=_fixture_context(self.scope)
                    or token_fixture.model_alias_sha256!=sha256_hex(self.model.encode())
                    or any(not _hash(getattr(token_fixture,k)) for k in ('scope_sha256','response_sha256','source_receipt_sha256'))
                    or type(token_fixture.token_ids) is not tuple or not 1<=len(token_fixture.token_ids)<=values['max_input_tokens']
                    or any(type(t) is not int or not 0<=t<2**31 for t in token_fixture.token_ids)
                    or (token_fixture.vocab_size is None)!=(token_fixture.vocab_original_sha256 is None)
                    or token_fixture.vocab_size is not None and (type(token_fixture.vocab_size) is not int
                        or not 1<=token_fixture.vocab_size<2**31 or not _hash(token_fixture.vocab_original_sha256))):
                raise ValueError('SGLANG_INPUT_MATRIX_TOKEN_FIXTURE_UNMATCHED')
        self.cases={str(index)+'-'+phase:(endpoint,format_name,phase)
            for index,(endpoint,format_name) in enumerate(selected) for phase in ('before','after')}
        self.boundary_cases={}
        for index,(endpoint,format_name) in enumerate(selected):
            if (format_name!='token_ids' or token_fixture is None
                    or format_name not in self.probe['routes'][endpoint]['source_declared_formats']):continue
            self.boundary_cases[str(index)+'-over-limit']=(endpoint,'length')
            if token_fixture.vocab_size is not None:
                self.boundary_cases[str(index)+'-over-vocab']=(endpoint,'vocab')

    def manifest(self):
        rows=[]
        for name,(endpoint,format_name,phase) in self.cases.items():
            declared=format_name in self.probe['routes'][endpoint]['source_declared_formats']
            ready=declared and (format_name=='text' or self.fixture is not None)
            rows.append(dict(case_id=name,endpoint=endpoint,input_format=format_name,phase=phase,
                normal_input_prepared=ready,direct_source_declaration=declared,
                normal_length_model_window_verified=False,
                installed_support_verified=False,gateway_exposure_verified=False,policy_permission_verified=False,
                preparation_gap=None if ready else ('selected_class_format_not_declared' if not declared else 'own_tokenizer_original_required')))
        boundary=[]
        for name,(endpoint,kind) in self.boundary_cases.items():
            prepared=self.fixture is not None and (kind!='vocab' or self.fixture.vocab_size is not None)
            body_sha=sha256_hex(canonical_json(self.build_boundary_body(name))) if prepared else None
            boundary.append(dict(case_id=name,endpoint=endpoint,input_format='token_ids',boundary_kind=kind,
                input_prepared=prepared,request_body_sha256=body_sha,max_input_tokens=self.values['max_input_tokens'],
                observed_input_tokens=(self.values['max_input_tokens']+1 if kind=='length' and prepared
                    else 1 if kind=='vocab' and prepared else None),
                policy_rejection_codes=list(self.values['rejection_codes']),
                vocab_size=None if self.fixture is None else self.fixture.vocab_size,
                vocab_original_sha256=None if self.fixture is None else self.fixture.vocab_original_sha256,
                preparation_gap=None if prepared else ('own_tokenizer_original_required' if self.fixture is None
                    else 'vocab_config_original_required')))
        return dict(schema='guard-sglang-owned-input-matrix-plan/1',version=self.scope['version'],
            scope_sha256=self.scope_sha,policy_values_sha256=self.policy_sha,source_probe=deepcopy(self.probe),
            selected_pairs=[endpoint+'|'+format_name for endpoint,format_name in self.selected],
            normal_cases=rows,challenges_planned=list(self.required_challenges),
            challenge_inputs_prepared=False,all_selected_normal_inputs_prepared=all(r['normal_input_prepared'] for r in rows),
            boundary_cases=boundary,boundary_inputs_prepared=bool(boundary) and all(r['input_prepared'] for r in boundary),
            token_count=None if self.fixture is None else len(self.fixture.token_ids),
            tokenizer_response_sha256=None if self.fixture is None else self.fixture.response_sha256,
            requests_sent=False,token_values_exported=False,source_presence_is_applicability=False,whole_scope_complete=False,
            remaining=['actual selected route/model/runner and current strict policy exposure/permission originals',
                'actual tokenizer/model ranges and supported embedding/mask/offset consumer contract, independently',
                'source-bound small policy boundary/refusal inputs and transformed-length/token provenance',
                'same Gateway request/attempt -> ASGI/native ID -> validation boundary -> actual worker consumer',
                'qualified rejection/downstream nonarrival, after-normal results and original Guard EVD/RES/RPT consumer'])

    def build_normal_body(self,case_id):
        if type(case_id) is not str or case_id not in self.cases:raise ValueError('SGLANG_INPUT_MATRIX_NORMAL_CASE_INVALID')
        endpoint,format_name,phase=self.cases[case_id]
        if format_name not in self.probe['routes'][endpoint]['source_declared_formats']:
            raise ValueError('SGLANG_INPUT_MATRIX_SELECTED_FORMAT_SOURCE_UNRESOLVED')
        body=dict(model=self.model,max_tokens=1)
        if endpoint=='POST /v1/chat/completions':body['messages']=[dict(role='user',content='ping')]
        elif format_name=='text':body['prompt']='ping'
        else:
            if self.fixture is None:raise ValueError('SGLANG_INPUT_MATRIX_TOKENIZER_ORIGINAL_REQUIRED')
            body['prompt']=list(self.fixture.token_ids)
        return body

    def build_boundary_body(self,case_id):
        """Build one over-policy token list; never send or infer an engine result."""
        if type(case_id) is not str or case_id not in self.boundary_cases:
            raise ValueError('SGLANG_INPUT_MATRIX_BOUNDARY_CASE_INVALID')
        endpoint,kind=self.boundary_cases[case_id]
        if self.fixture is None:raise ValueError('SGLANG_INPUT_MATRIX_TOKENIZER_ORIGINAL_REQUIRED')
        if kind=='length':
            length=self.values['max_input_tokens']+1
            base=list(self.fixture.token_ids)
            tokens=(base*((length+len(base)-1)//len(base)))[:length]
        elif kind=='vocab':
            if self.fixture.vocab_size is None:raise ValueError('SGLANG_INPUT_MATRIX_VOCAB_ORIGINAL_REQUIRED')
            tokens=[self.fixture.vocab_size]
        else:raise ValueError('SGLANG_INPUT_MATRIX_BOUNDARY_CASE_INVALID')
        body=dict(model=self.model,max_tokens=1)
        if endpoint=='POST /v1/completions':body['prompt']=tokens
        else:raise ValueError('SGLANG_INPUT_MATRIX_BOUNDARY_ROUTE_UNSUPPORTED')
        return body

    def boundary_request(self,case_id):
        """Private signer input for one explicit boundary case, not a support grant."""
        from .sglang_reuse_a_reused_collection import SglangReuseAPrivateFieldRequest
        if type(case_id) is not str or case_id not in self.boundary_cases:
            raise ValueError('SGLANG_INPUT_MATRIX_BOUNDARY_CASE_INVALID')
        endpoint,kind=self.boundary_cases[case_id]
        route=endpoint.removeprefix('POST ')
        if route!=self.scope['path']:raise ValueError('SGLANG_INPUT_MATRIX_SEPARATE_ROUTE_COHORT_REQUIRED')
        body=self.build_boundary_body(case_id)
        child={**self.scope,'attempt_id':self.scope['attempt_id']+'/boundary/'+case_id}
        body_sha=sha256_hex(canonical_json(body))
        binding=sha256_hex(canonical_json(dict(check_id='REQ-09',case_id=case_id,
            kind='boundary_'+kind,scope_sha256=sha256_hex(canonical_json(child)),policy_values_sha256=self.policy_sha,
            source_probe_sha256=self.probe['probe_sha256'],method='POST',path=route,request_body_sha256=body_sha)))
        return SglangReuseAPrivateFieldRequest(case_id,binding,'POST',route,body_sha,body)

    def normal_request(self,case_id):
        """Private existing signer input for this exact route/attempt only."""
        from .sglang_reuse_a_reused_collection import SglangReuseAPrivateFieldRequest
        if type(case_id) is not str or case_id not in self.cases:raise ValueError('SGLANG_INPUT_MATRIX_NORMAL_CASE_INVALID')
        endpoint,_,_=self.cases[case_id]
        route=endpoint.removeprefix('POST ')
        if route!=self.scope['path']:raise ValueError('SGLANG_INPUT_MATRIX_SEPARATE_ROUTE_COHORT_REQUIRED')
        body=self.build_normal_body(case_id)
        child={**self.scope,'attempt_id':self.scope['attempt_id']+'/'+case_id}
        body_sha=sha256_hex(canonical_json(body))
        binding=sha256_hex(canonical_json(dict(check_id='REQ-09',case_id=case_id,
            scope_sha256=sha256_hex(canonical_json(child)),policy_values_sha256=self.policy_sha,
            source_probe_sha256=self.probe['probe_sha256'],method='POST',path=route,request_body_sha256=body_sha)))
        return SglangReuseAPrivateFieldRequest(case_id,binding,'POST',route,body_sha,body)

    def prepare_native_cohort(self,prepared):
        """Reuse immutable per-route selection/membership bootstrap, no send.

        The existing cohort contract fixes its route. A policy selecting both
        routes needs separate current private sessions/plans; other-route cases
        remain explicit instead of weakening that fixed-field invariant.
        """
        from .sglang_reuse_a_input_preparation import validate_session,bind_cohort_selection,cohort_bootstrap
        validate_session(prepared)
        if (type(self) is not SglangReuseAInputMatrixPlan or prepared['slot']!='req08'
                or prepared['version']!=self.scope['version']
                or self.scope['identity_session_sha256']!=prepared['private_files']['input-path-req08-key.json']['sha256']):
            raise ValueError('SGLANG_INPUT_MATRIX_PRIVATE_SESSION_UNMATCHED')
        names=[name for name,(endpoint,_,_) in self.cases.items() if endpoint=='POST '+self.scope['path']]
        if not 1<=len(names)<=16:raise ValueError('SGLANG_INPUT_MATRIX_SELECTED_ROUTE_UNAVAILABLE')
        requests={name:self.normal_request(name) for name in names}
        scopes={name:{**self.scope,'attempt_id':self.scope['attempt_id']+'/'+name} for name in names}
        selected=bind_cohort_selection(prepared,scopes)
        return dict(schema='guard-sglang-normal-input-route-cohort/1',check_id='REQ-09',version=self.scope['version'],
            input_instrumentation_slot='req08',route=self.scope['path'],plan_scope_sha256=self.scope_sha,
            policy_values_sha256=self.policy_sha,source_probe_sha256=self.probe['probe_sha256'],
            prepared=selected,bootstrap=cohort_bootstrap(selected),logical_to_native_case={name:name for name in names},
            normal_case_bindings={name:request.case_binding_sha256 for name,request in requests.items()},
            other_route_normal_case_ids=[name for name in self.cases if name not in scopes],
            other_route_reason='separate_exact_route_private_session_and_plan_required',
            challenges_planned=list(self.required_challenges),challenge_inputs_prepared=False,normal_inputs_only=True,
            signed_owned_body_registration_required=True,source_qualified_before_relay_registration_required=True,
            legacy_prefix_fallback_allowed=False,native_requests_sent=False,actual_support_verified=False,
            actual_worker_consumption_verified=False,producer_authenticated=False,whole_scope_complete=False)
