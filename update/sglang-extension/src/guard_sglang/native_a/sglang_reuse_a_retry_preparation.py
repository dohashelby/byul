"""FORBID normal/manual controls, never an automatic-retry producer.

Only prepare protected inputs. The selected sender, four effective retry
layers and actual attempt/termination/cost originals need independent capture.
"""
from copy import deepcopy
from guard.models import canonical_json,sha256_hex
from guard.core.select import check_policy_value
from guard.runtime.bounded import strict_json
from .sglang_reuse_a_options_preparation import _scope
from .sglang_reuse_a_field_inputs import _alias
from .sglang_reuse_a_field_review import gateway_source_preflight
from .sglang_reuse_a_identity_preparation import validate_session,bind_exact_selection
from .sglang_reuse_a_identity_cohort import bind_identity_cohort,identity_cohort_bootstrap
from .sglang_reuse_a_identity_sensor import session_paths
from .sglang_reuse_a_reused_collection import SglangReuseAPrivateFieldRequest

POLICY_TYPES={'retry_limits':'dict','retry_policy_mode':'str','retry_max_record_delay_ms':'int'}
ROLES={'normal-before':'0-before','manual-recall':'1-before','normal-after':'2-before'}


def validate_retry_input_policy(check,values):
    # Existing upstream declaration validator only; no vLLM/core executor.
    from guard.executors.retry_record_contract import validate_limits,uint
    if (check.id!='LIF-12' or check.executor!='request_termination'
            or check.collection_profile!='kubernetes-automatic-retry-record-observation-v1'
            or {p.key:p.type for p in check.policy_params if p.required}!=POLICY_TYPES
            or type(values) is not dict or set(values)!=set(POLICY_TYPES)):
        raise ValueError('SGLANG_RETRY_INPUT_POLICY_SCOPE_INVALID')
    for key,kind in POLICY_TYPES.items():check_policy_value(check.id,key,kind,values[key])
    validate_limits(values['retry_limits'])
    if not uint(values['retry_max_record_delay_ms'],600000):
        raise ValueError('SGLANG_RETRY_INPUT_DELAY_INVALID')
    if values['retry_policy_mode']!='FORBID':
        raise ValueError('SGLANG_RETRY_INPUT_FORBID_PROFILE_REQUIRED')
    return deepcopy(values)


class SglangReuseARetryInputPlan:
    def __init__(self,check,values,scope,prepared,*,model_alias,policy_original,
                 installed_gateway_files,gateway_image=None):
        self.values=validate_retry_input_policy(check,values)
        self.scope,self.scope_sha=_scope(scope);validate_session(prepared)
        if (self.scope['path']!='/v1/chat/completions' or prepared['slot']!='lif12'
                or prepared['version']!=self.scope['version']
                or prepared.get('schema')!='guard-sglang-owned-a-identity-session/1'
                or prepared.get('exact_selection_scope') is not None
                or prepared.get('asgi_send_wait_enabled') is not False
                or prepared.get('request_options_enabled') is not False
                or prepared.get('native_flow_enabled') is not True
                or prepared.get('native_scheduler_flow_enabled') is not True
                or prepared['private_files'][session_paths('lif12')[1]]['sha256']!=self.scope['identity_session_sha256']):
            raise ValueError('SGLANG_RETRY_INPUT_CURRENT_SESSION_UNMATCHED')
        self.source=gateway_source_preflight(installed_gateway_files,gateway_image=gateway_image,
            version=self.scope['version'] if gateway_image is not None else None)
        if type(policy_original) is not bytes or not 0<len(policy_original)<=1024**2:
            raise ValueError('SGLANG_RETRY_INPUT_RUNTIME_POLICY_INVALID')
        policy=strict_json(policy_original,limit=1024**2);self.model=_alias(model_alias)
        if (type(policy) is not dict or policy.get('schema_version')!='runtime-mvp/1.2'
                or policy.get('profile')!='default' or type(policy.get('allowed_models')) is not list
                or self.model not in policy['allowed_models'] or type(policy.get('output_max_tokens')) is not int
                or policy['output_max_tokens']<1):
            raise ValueError('SGLANG_RETRY_INPUT_RUNTIME_MODEL_OR_LIMIT_INVALID')
        self.runtime_policy_sha256=sha256_hex(policy_original)
        self.policy_sha256=sha256_hex(canonical_json(self.values))
        scopes={name:{**deepcopy(self.scope),'attempt_id':self.scope['attempt_id']+'/'+role}
            for role,name in ROLES.items()}
        self.prepared=bind_identity_cohort(bind_exact_selection(prepared,scopes['0-before']),scopes)
        self._configuration_sha256=self._configuration()

    def _configuration(self):
        return sha256_hex(canonical_json(dict(values=self.values,scope=self.scope,scope_sha256=self.scope_sha,
            prepared=self.prepared,model=self.model,policy_sha256=self.policy_sha256,
            runtime_policy_sha256=self.runtime_policy_sha256,source=self.source,roles=ROLES)))

    def _current(self):
        try:current=self._configuration()==self._configuration_sha256
        except Exception:current=False
        if not current:raise ValueError('SGLANG_RETRY_INPUT_CONFIGURATION_CHANGED')

    def request(self,role):
        self._current()
        if type(role) is not str or role not in ROLES:raise ValueError('SGLANG_RETRY_INPUT_ROLE_INVALID')
        name=ROLES[role];scope=self.prepared['cohort_selection_scopes'][name]
        body=dict(model=self.model,messages=[dict(role='user',content='hello')],max_tokens=1)
        body_sha=sha256_hex(canonical_json(body))
        binding=sha256_hex(canonical_json(dict(check_id='LIF-12',logical_role=role,case_id=name,
            selection_scope_sha256=sha256_hex(canonical_json(scope)),policy_values_sha256=self.policy_sha256,
            runtime_policy_sha256=self.runtime_policy_sha256,method='POST',path=scope['path'],request_body_sha256=body_sha)))
        return SglangReuseAPrivateFieldRequest(name,binding,'POST',scope['path'],body_sha,body)

    def manifest(self):
        self._current()
        return dict(schema='guard-sglang-owned-retry-input-plan/1',check_id='LIF-12',version=self.scope['version'],
            scope_sha256=self.scope_sha,policy_values_sha256=self.policy_sha256,
            runtime_policy_sha256=self.runtime_policy_sha256,gateway_catalog_sha256=self.source['catalog_sha256'],
            policy_mode=self.values['retry_policy_mode'],limits=deepcopy(self.values['retry_limits']),
            max_record_delay_ms=self.values['retry_max_record_delay_ms'],logical_to_native_case=dict(ROLES),
            sequence=list(ROLES),case_bindings={role:self.request(role).case_binding_sha256 for role in ROLES},
            planned_initiators={role:'MANUAL' if role=='manual-recall' else 'INITIAL' for role in ROLES},
            planned_initiator_is_actual=False,automatic_retry_generated=False,requests_sent=False,
            four_layer_effective_retry_verified=False,automatic_retry_nonoccurrence_verified=False,
            previous_work_or_cost_verified=False,whole_scope_complete=False)

    def bootstrap(self):
        self._current()
        return dict(prepared=deepcopy(self.prepared),observer=identity_cohort_bootstrap(self.prepared),
            manifest=self.manifest(),installed=False,automatic_retry_enabled=False,whole_scope_complete=False)
