"""Owned REQ05 input preparation; expected grants are never actual identity.

No credential, policy change, transport, retirement action or model file read.
Reuse the unchanged UPDATE normalizer with ENV/target/time supplied separately
from the four original CheckDef policy values. Real issuers remain explicit.
"""
from copy import deepcopy
from dataclasses import dataclass,field
from guard.models import canonical_json,sha256_hex
from guard.core.select import check_policy_value
from .sglang_reuse_a_options_preparation import _scope
from .sglang_reuse_a_field_inputs import _alias
from .sglang_reuse_a_model_preparation import candidate_session,bind_exact_selection
from .sglang_reuse_a_model_selection_sensor import KEY_FILE
from .sglang_reuse_a_model_grant_originals import receiving_path_pins

POLICY_TYPES={'allowed_principal_sha256':'str','denied_principal_sha256':'str',
    'selected_model_grants':'list[str]','retired_model_revisions':'list[str]'}
ROLES=('allowed-before','denied','allowed-after')


@dataclass(frozen=True)
class SglangReuseAModelInputRequest:
    case_id:str
    expected_principal_sha256:str
    case_binding_sha256:str
    method:str
    path:str
    body_sha256:str
    body:dict=field(repr=False)


class SglangReuseAModelInputPlan:
    def __init__(self,check,values,scope,*,model_alias,expected_model_id,expected_revision,
                 model_validity_start,model_validity_end):
        # Lazy, unchanged upstream helper: no executor instance or transport.
        from guard.executors.kubernetes_model_authorization import normalize_policy
        if (check.id!='REQ-05' or check.executor!='model_authorization'
                or check.collection_profile!='kubernetes-model-authorization-observation-v1'
                or {p.key:p.type for p in check.policy_params if p.required}!=POLICY_TYPES
                or type(values) is not dict or set(values)!=set(POLICY_TYPES)):
            raise ValueError('SGLANG_MODEL_INPUT_POLICY_SCOPE_INVALID')
        for key,kind in POLICY_TYPES.items():check_policy_value(check.id,key,kind,values[key])
        self.scope,self.scope_sha=_scope(scope)
        if (self.scope['path']!='/v1/chat/completions'
                or type(expected_model_id) is not str or not 0<len(expected_model_id)<=256
                or type(expected_revision) is not str or not 0<len(expected_revision)<=256):
            raise ValueError('SGLANG_MODEL_INPUT_SCOPE_OR_EXPECTATION_INVALID')
        self.model=_alias(model_alias);self.values=deepcopy(values)
        # These four context fields are not invented new checklist policy keys.
        normalized={**deepcopy(values),'model_environment_sha256':self.scope['environment_ref']['sha256'],
            'model_target_sha256':self.scope['target_sha256'],
            'model_validity_start':model_validity_start,'model_validity_end':model_validity_end}
        start,end,grants,retired=normalize_policy(normalized)
        pair=(sha256_hex(expected_model_id.encode()),sha256_hex(expected_revision.encode()))
        if ((values['allowed_principal_sha256'],*pair) not in grants
                or (values['denied_principal_sha256'],*pair) in grants):
            raise ValueError('SGLANG_MODEL_INPUT_ACTIVE_GRANT_UNMATCHED')
        if any((model,revision)==pair and when<=end for model,revision,when in retired):
            raise ValueError('SGLANG_MODEL_INPUT_ACTIVE_EXPECTATION_RETIRED')
        self.policy_sha=sha256_hex(canonical_json(values));self.expected_pair=pair
        self.validity={'start':start.isoformat(),'end':end.isoformat()}
        self.retired=tuple((model,revision,when.isoformat()) for model,revision,when in retired)
        self._cases={};self._sessions={};self._case_scopes={}
        assets,private,base_prepared=candidate_session(self.scope['version'])
        for role in ROLES:
            principal=values['denied_principal_sha256'] if role=='denied' else values['allowed_principal_sha256']
            child={**deepcopy(self.scope),'attempt_id':self.scope['attempt_id']+'/'+role,'max_selections':1}
            child['identity_session_sha256']=base_prepared['private_files'][KEY_FILE]['sha256']
            self._case_scopes[role]=child;session_metadata=None
            # The existing model sensor install is process-singleton. Do not
            # prepare two installations or imply a supported live rearm. The
            # following normal has an input but still needs the explicit
            # multi-case context/bootstrap contract, not another engine start.
            if role=='allowed-before':
                prepared=bind_exact_selection(base_prepared,child)
                self._sessions[role]=(assets,private,prepared)
                session_metadata=sha256_hex(canonical_json(prepared))
            body=dict(model=self.model,messages=[dict(role='user',content='hello')],max_tokens=1)
            binding=sha256_hex(canonical_json(dict(check_id='REQ-05',case_id=role,
                scope_sha256=sha256_hex(canonical_json(child)),policy_values_sha256=self.policy_sha,
                expected_principal_sha256=principal,expected_model_sha256=pair[0],expected_revision_sha256=pair[1],
                validity=self.validity,method='POST',path=child['path'],body_sha256=sha256_hex(canonical_json(body)),
                private_observer_receipt_sha256=session_metadata)))
            self._cases[role]=SglangReuseAModelInputRequest(role,principal,binding,'POST',child['path'],
                sha256_hex(canonical_json(body)),body)
        self._configuration_sha256=self._configuration()

    def _configuration(self):
        return sha256_hex(canonical_json(dict(scope=self.scope,values=self.values,model=self.model,
            expected_pair=self.expected_pair,validity=self.validity,retired=self.retired,
            case_scopes=self._case_scopes,
            requests={k:vars(v) for k,v in self._cases.items()},
            observer_receipts={k:v[2] for k,v in self._sessions.items()},
            observer_asset_digests={name:{kind:{p:sha256_hex(raw) for p,raw in group.items()}
                for kind,group in zip(('assets','private'),parts[:2])} for name,parts in self._sessions.items()})))

    def _current(self):
        try:current=self._configuration()==self._configuration_sha256
        except Exception:current=False
        if not current:raise ValueError('SGLANG_MODEL_INPUT_CONFIGURATION_CHANGED')

    def request(self,role):
        self._current()
        if type(role) is not str or role not in self._cases:raise ValueError('SGLANG_MODEL_INPUT_ROLE_INVALID')
        return deepcopy(self._cases[role])

    def bootstrap(self,role):
        self._current()
        if type(role) is not str or role not in self._sessions:
            raise ValueError('SGLANG_MODEL_INPUT_NORMAL_SESSION_REQUIRED')
        # Private observer keys remain in the protected caller, not manifests.
        return deepcopy(self._sessions[role])

    def case_scope(self,role):
        self._current()
        if type(role) is not str or role not in self._case_scopes:raise ValueError('SGLANG_MODEL_INPUT_ROLE_INVALID')
        return deepcopy(self._case_scopes[role])

    def manifest(self):
        self._current()
        return dict(schema='guard-sglang-owned-model-input-plan/1',check_id='REQ-05',version=self.scope['version'],
            scope_sha256=self.scope_sha,policy_values_sha256=self.policy_sha,
            expected_model_sha256=self.expected_pair[0],expected_revision_sha256=self.expected_pair[1],
            expected_values_are_actual_identity=False,validity=deepcopy(self.validity),
            cases={name:dict(expected_principal_sha256=r.expected_principal_sha256,
                case_binding_sha256=r.case_binding_sha256,body_sha256=r.body_sha256,
                selection_scope_sha256=sha256_hex(canonical_json(self._case_scopes[name])),
                expected_outcome='owned_policy_denial' if name=='denied' else 'owned_normal',
                observer_prepared=name in self._sessions) for name,r in self._cases.items()},
            observer_receipt_sha256={name:sha256_hex(canonical_json(v[2])) for name,v in self._sessions.items()},
            process_singleton_install_preserved=True,followup_normal_observer_bootstrap_prepared=False,
            configured_retired_revision_count=len(self.retired),retirement_inputs_prepared=False,
            active_other_model_or_alias_remap_prepared=False,source_qualified_registration_before_relay_required=True,
            receiving_path_source_hashes=receiving_path_pins(self.scope['version']),
            grant_original_inputs=['environment_original','target_original','gateway_model_inventory_row',
                'gateway_auth_review_original','receiving_path_source_originals'],
            grant_original_binding_prepared=False,receiving_path_originals_verified=False,
            actual_principal_verified=False,actual_final_model_verified=False,actual_revision_verified=False,
            requests_sent=False,whole_scope_complete=False,
            gaps=['actual_owned_role_credentials_and_current_issuer_required',
                'actual_alias_final_worker_model_revision_and_grant_originals_required',
                'receiving_path_source_originals_and_gateway_auth_review_original_required',
                'same_process_multicase_model_context_bootstrap_required_for_followup_normal',
                'retirement_fixture_alias_mapping_and_owned_active_contrast_required'])
