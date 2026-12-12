"""Finite LIF04 controls; client pacing is not a serving buffer measurement."""
from copy import deepcopy
from dataclasses import dataclass,field
from guard.models import canonical_json,sha256_hex
from guard.core.select import check_policy_value
from guard.runtime.bounded import strict_json
from guard.runtime.kubernetes_stream_buffer import normalize_read_profiles
from .sglang_reuse_a_options_preparation import _scope
from .sglang_reuse_a_field_inputs import _alias
from .sglang_reuse_a_field_review import gateway_source_preflight
from .sglang_reuse_a_input_preparation import validate_session,bind_cohort_selection,cohort_bootstrap
from .sglang_reuse_a_reused_collection import SglangReuseAPrivateFieldRequest

LIMITS=('buffer_max_write_bytes','buffer_max_process_rss_bytes','buffer_max_send_wait_ms','buffer_release_deadline_ms')
READS=('buffer_read_chunk_bytes','buffer_read_interval_ms','buffer_read_max_reads',
    'buffer_close_chunk_bytes','buffer_close_interval_ms','buffer_close_max_reads')
POLICY_TYPES={**{k:'int' for k in LIMITS+READS},'buffer_debug_mode':'str'}
ROLES={'normal-before':'0-before','slow-reader':'1-before','parallel-normal':'1-after',
    'close-reader':'2-before','normal-after':'2-after'}
GROUPS=(('normal-before',),('slow-reader','parallel-normal'),('close-reader',),('normal-after',))


@dataclass(frozen=True)
class SglangReuseABufferReadControl:
    role:str
    request:SglangReuseAPrivateFieldRequest=field(repr=False)
    read_profile:dict|None=field(repr=False)


def validate_buffer_policy(check,values):
    """Same exact policy and original read-profile helper for both own paths."""
    if (check.id!='LIF-04' or check.executor!='stream_buffer'
            or check.collection_profile!='kubernetes-stream-buffer-observation-v1'
            or {p.key:p.type for p in check.policy_params if p.required}!=POLICY_TYPES
            or type(values) is not dict or set(values)!=set(POLICY_TYPES)):
        raise ValueError('SGLANG_BUFFER_INPUT_POLICY_SCOPE_INVALID')
    for key,kind in POLICY_TYPES.items():check_policy_value(check.id,key,kind,values[key])
    if values['buffer_debug_mode']!='unverified' or any(not 0<=values[k]<2**63 for k in LIMITS):
        raise ValueError('SGLANG_BUFFER_INPUT_POLICY_VALUE_INVALID')
    profiles=normalize_read_profiles(dict(normal=None,
        slow=dict(profile='slow-reader-v1',chunk_bytes=values['buffer_read_chunk_bytes'],
            interval_ms=values['buffer_read_interval_ms'],close_after_reads=values['buffer_read_max_reads']),
        **{'slow-close':dict(profile='slow-reader-v1',chunk_bytes=values['buffer_close_chunk_bytes'],
            interval_ms=values['buffer_close_interval_ms'],close_after_reads=values['buffer_close_max_reads'])}))
    return deepcopy(values),profiles


class SglangReuseABufferInputPlan:
    def __init__(self,check,values,scope,prepared,*,model_alias,policy_original,installed_gateway_files,
            requested_output_tokens,gateway_image=None):
        values,self.profiles=validate_buffer_policy(check,values)
        self.scope,self.scope_sha=_scope(scope);validate_session(prepared)
        if (self.scope['path']!='/v1/chat/completions' or prepared['slot']!='req08'
                or prepared['version']!=self.scope['version'] or prepared.get('exact_selection_scope') is not None
                or prepared.get('cohort_selection_scopes') is not None
                or prepared['private_files']['input-path-req08-key.json']['sha256']!=self.scope['identity_session_sha256']):
            raise ValueError('SGLANG_BUFFER_INPUT_CURRENT_SESSION_UNMATCHED')
        source=gateway_source_preflight(installed_gateway_files,gateway_image=gateway_image,
            version=self.scope['version'] if gateway_image is not None else None)
        if type(policy_original) is not bytes or not 0<len(policy_original)<=1024**2:
            raise ValueError('SGLANG_BUFFER_INPUT_RUNTIME_POLICY_INVALID')
        policy=strict_json(policy_original,limit=1024**2);self.model=_alias(model_alias)
        if (type(policy) is not dict or policy.get('schema_version')!='runtime-mvp/1.2' or policy.get('profile')!='default'
                or type(policy.get('allowed_models')) is not list or self.model not in policy['allowed_models']
                or type(policy.get('output_max_tokens')) is not int or type(requested_output_tokens) is not int
                or not 1<=requested_output_tokens<=min(128,policy['output_max_tokens'])):
            raise ValueError('SGLANG_BUFFER_INPUT_RUNTIME_LIMIT_OR_MODEL_UNMATCHED')
        self.values=deepcopy(values);self.policy_sha=sha256_hex(canonical_json(values));self.output_tokens=requested_output_tokens
        self.runtime_policy_sha256=sha256_hex(policy_original);self.source=source
        scopes={name:{**self.scope,'attempt_id':self.scope['attempt_id']+'/'+name} for name in ROLES.values()}
        self.prepared=bind_cohort_selection(prepared,scopes)
        # LIF04 scope is SSE, including its normal/parallel contrasts. JSON
        # inference success cannot be the normal SSE backpressure baseline.
        self.stream_modes={name:True for name in ROLES.values()}
        self._configuration_sha256=self._configuration()

    def _configuration(self):
        return sha256_hex(canonical_json(dict(scope=self.scope,prepared=self.prepared,values=self.values,
            policy_sha256=self.policy_sha,model=self.model,output_tokens=self.output_tokens,
            runtime_policy_sha256=self.runtime_policy_sha256,source=self.source,profiles=self.profiles,
            roles=ROLES,stream_modes=self.stream_modes)))

    def _assert_current(self):
        if self._configuration()!=self._configuration_sha256:
            raise ValueError('SGLANG_BUFFER_INPUT_CONFIGURATION_CHANGED')

    def request(self,role):
        self._assert_current()
        if type(role) is not str or role not in ROLES:raise ValueError('SGLANG_BUFFER_INPUT_ROLE_INVALID')
        name=ROLES[role];child=self.prepared['cohort_selection_scopes'][name]
        body=dict(model=self.model,messages=[dict(role='user',content='hello')],max_tokens=self.output_tokens,
            stream=self.stream_modes[name])
        body_sha=sha256_hex(canonical_json(body));binding=sha256_hex(canonical_json(dict(check_id='LIF-04',
            logical_role=role,case_id=name,scope_sha256=sha256_hex(canonical_json(child)),policy_values_sha256=self.policy_sha,
            runtime_policy_sha256=self.runtime_policy_sha256,method='POST',path=child['path'],request_body_sha256=body_sha)))
        return SglangReuseAPrivateFieldRequest(name,binding,'POST',child['path'],body_sha,body)

    def execution_group(self,index):
        """Fresh private controls only; caller does not gain sender authority.

        Passing a pair to one callback is a schedule request, never evidence
        that their actual network lifetimes overlapped or reads were delayed.
        """
        self._assert_current()
        if type(index) is not int or not 0<=index<len(GROUPS):raise ValueError('SGLANG_BUFFER_INPUT_GROUP_INVALID')
        return tuple(SglangReuseABufferReadControl(role,self.request(role),
            deepcopy(self.profiles['slow' if role=='slow-reader' else 'slow-close'])
                if role in {'slow-reader','close-reader'} else None) for role in GROUPS[index])

    def manifest(self):
        self._assert_current()
        return dict(schema='guard-sglang-owned-buffer-input-plan/1',version=self.scope['version'],
            scope_sha256=self.scope_sha,policy_values_sha256=self.policy_sha,runtime_policy_sha256=self.runtime_policy_sha256,
            gateway_catalog_sha256=self.source['catalog_sha256'],logical_to_native_case=dict(ROLES),
            case_bindings={role:self.request(role).case_binding_sha256 for role in ROLES},
            read_profiles=deepcopy(self.profiles),limits={k:self.values[k] for k in LIMITS},
            stream_modes=deepcopy(self.stream_modes),requested_output_tokens=self.output_tokens,
            sequence=[list(group) for group in GROUPS],normal_control_protocol='SSE',normal_read_profile=None,
            debug_activation='unverified',debug_case_prepared=False,debug_inactive_or_not_applicable_verified=False,
            read_profile_is_actual_delay=False,parallel_schedule_is_overlap_evidence=False,
            actual_buffer_cost_or_release_verified=False,all_device_completion_required_for_this_buffer_check=False,
            input_cohort_instrumentation_slot='req08',requests_sent=False,producer_authenticated=False,whole_scope_complete=False)

    def scenarios(self):
        """Normal/slow/close/parallel control preparation; no request is sent."""
        from .sglang_reuse_a_buffer_scenarios import prepare_buffer_scenarios
        return prepare_buffer_scenarios(self)

    def bootstrap(self):
        return dict(prepared=deepcopy(self.prepared),observer=cohort_bootstrap(self.prepared),
            manifest=self.manifest(),scenarios=self.scenarios(),installed=False,
            independent_reader_installed=False,whole_scope_complete=False)
