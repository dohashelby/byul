"""Finite REQ09 normal and optional boundary-refusal collection.

This is explicitly a partial diagnostic execution. Boundary cause, model/value
and worker-consumer scope stay incomplete; no HTTP/RETURN -> PASS shortcut.
Only Main can inject the approved sender and protected original capture.
"""
from copy import deepcopy
from pathlib import Path
import threading
from dataclasses import replace
from guard.models import canonical_json,sha256_hex,ExecStatus,utcnow
from guard.executors.base import EvidenceDraft,DraftArtifact,record_origin_ceiling
from guard.input_matrix_policy import pairs,planned
from .sglang_reuse_a_field_review import _expected
from .sglang_reuse_a_live_target import checked_target_identity
from .sglang_reuse_a_identity_sensor import decode_key
from .sglang_reuse_a_input_matrix_preparation import SglangReuseAInputMatrixPlan
from .sglang_reuse_a_input_matrix_native import review_normal_input_original
from .sglang_reuse_a_input_matrix_rejection import review_refusal_original
from .sglang_reuse_a_reused_collection import SglangReuseAFieldCaseOriginal,SglangReuseACohortNativeOriginal


def _policy_matches(plan,digest):
    try:return plan.policy_sha==digest and sha256_hex(canonical_json(plan.values))==digest
    except Exception:return False


class SglangReuseAInputMatrixNormalCollector:
    def __init__(self,plan,prepared,private_session_original,*,expected,send_case,capture_native,target_identity=None,
            sampling_receipt=None,validation_source_receipt_sha256=None,
            validation_source_original=None,validation_source_filename=None,
            boundary_send_case=None,boundary_refusal_capture=None):
        if type(plan) is not SglangReuseAInputMatrixPlan or not callable(send_case) or not callable(capture_native):
            raise ValueError('SGLANG_INPUT_MATRIX_COLLECTOR_DEPENDENCY_INVALID')
        if (boundary_send_case is None)!=(boundary_refusal_capture is None) or (
                boundary_send_case is not None and (not callable(boundary_send_case) or not callable(boundary_refusal_capture))):
            raise ValueError('SGLANG_INPUT_MATRIX_BOUNDARY_DEPENDENCY_INVALID')
        if not _policy_matches(plan,plan.policy_sha):
            raise ValueError('SGLANG_INPUT_MATRIX_COLLECTOR_POLICY_CHANGED')
        cohort=plan.prepare_native_cohort(prepared);session,_,digest=decode_key(private_session_original)
        if (sampling_receipt is None)!=(validation_source_receipt_sha256 is None):
            raise ValueError('SGLANG_INPUT_MATRIX_VALIDATION_SOURCE_RECEIPT_REQUIRED')
        if sampling_receipt is not None:
            from .sglang_reuse_a_sampling_preparation import validate_sampling_session
            from .sglang_reuse_a_send_wait import _hash
            validate_sampling_session(sampling_receipt,cohort['prepared'])
            if not _hash(validation_source_receipt_sha256):
                raise ValueError('SGLANG_INPUT_MATRIX_VALIDATION_SOURCE_RECEIPT_REQUIRED')
        if validation_source_original is not None or validation_source_filename is not None:
            if sampling_receipt is None:raise ValueError('SGLANG_INPUT_MATRIX_VALIDATION_SOURCE_RECEIPT_REQUIRED')
            from .sglang_reuse_a_input_length_rules import input_length_rule_sites
            self.validation_rule_sites=input_length_rule_sites(plan.scope['version'],validation_source_original,
                source_filename=validation_source_filename)
        else:self.validation_rule_sites=None
        self.validation_source_original=validation_source_original;self.validation_source_filename=validation_source_filename
        if session!=prepared['session'] or digest!=plan.scope['identity_session_sha256']:
            raise ValueError('SGLANG_INPUT_MATRIX_COLLECTOR_PRIVATE_SESSION_UNMATCHED')
        self.plan=plan;self.cohort=cohort;self.expected=_expected(expected);self.policy_sha=plan.policy_sha
        self.target_identity=checked_target_identity(target_identity,self.expected['target_sha256'])
        self.private=private_session_original;self.send_case=send_case;self.capture_native=capture_native
        self.manifest_sha256=sha256_hex(canonical_json(plan.manifest()))
        self.lock=threading.Lock();self.attempted=False;self.originals={};self.reviews={};self.events=[]
        self.native_original=None
        self.sampling_receipt=deepcopy(sampling_receipt)
        self.validation_source_receipt_sha256=validation_source_receipt_sha256
        self.boundary_send_case=boundary_send_case;self.boundary_refusal_capture=boundary_refusal_capture
        self.boundary_cases=tuple(name for name in plan.boundary_cases if self._boundary_ready(name))
        self.boundary_originals={};self.boundary_reviews={}

    def _boundary_ready(self,name):
        try:
            endpoint,_=self.plan.boundary_cases[name]
            if endpoint!='POST '+self.plan.scope['path']:return False
            self.plan.build_boundary_body(name)
        except (ValueError,TypeError,KeyError):return False
        return True

    def __call__(self,plan):
        if not _policy_matches(self.plan,self.policy_sha):
            raise ValueError('SGLANG_INPUT_MATRIX_COLLECTOR_POLICY_CHANGED')
        if (plan is not self.plan or self.cohort!=plan.prepare_native_cohort(self.cohort['prepared'])
                or sha256_hex(canonical_json(plan.manifest()))!=self.manifest_sha256):
            raise ValueError('SGLANG_INPUT_MATRIX_COLLECTOR_PLAN_CHANGED')
        with self.lock:
            if self.attempted:raise ValueError('SGLANG_INPUT_MATRIX_COLLECTOR_ALREADY_ATTEMPTED')
            self.attempted=True
        names=tuple(self.cohort['logical_to_native_case'])
        for name in names:
            if not _policy_matches(plan,self.policy_sha):
                self.events.append(dict(code='selected_policy_changed_before_normal_send'));break
            try:
                original=self.send_case(plan.normal_request(name))
                if type(original) is not SglangReuseAFieldCaseOriginal or type(original.journal) is not bytes:
                    raise ValueError()
                if not 0<len(original.journal)<=65536:raise ValueError()
                self.originals[name]=original
                self.events.append(dict(case_id=name,code='normal_original_retained',journal_sha256=sha256_hex(original.journal)))
            except Exception:self.events.append(dict(case_id=name,code='normal_original_unavailable'))
        if self.boundary_send_case is not None:
            for name in self.boundary_cases:
                if not _policy_matches(plan,self.policy_sha):
                    self.events.append(dict(code='selected_policy_changed_before_boundary_send'));break
                try:
                    original=self.boundary_send_case(plan.boundary_request(name))
                    if (type(original) is not SglangReuseAFieldCaseOriginal or type(original.journal) is not bytes
                            or not 0<len(original.journal)<=65536):raise ValueError()
                    self.boundary_originals[name]=original
                    self.events.append(dict(case_id=name,code='boundary_original_retained',
                        journal_sha256=sha256_hex(original.journal)))
                except Exception:self.events.append(dict(case_id=name,code='boundary_original_unavailable'))
        try:
            original=self.capture_native(plan,names)
            validation_mode=self.sampling_receipt is not None
            if validation_mode:
                from .sglang_reuse_a_sampling_trial_native import SglangReuseASamplingNativeOriginal
                if type(original) is not SglangReuseASamplingNativeOriginal:raise ValueError()
                packet=original.input_packet
                if type(original.sampling_packet) is not bytes or not 0<len(original.sampling_packet)<=12*1024**2:raise ValueError()
            else:
                if type(original) is not SglangReuseACohortNativeOriginal:raise ValueError()
                packet=original.packet
            if (type(packet) is not bytes or not 0<len(packet)<=12*1024**2 or type(original.membership_wires) is not dict
                    or any(type(k) is not str for k in original.membership_wires)
                    or not set(original.membership_wires)<=set(names)
                    or any(type(w) is not bytes or not 0<len(w)<=16384 for w in original.membership_wires.values())):
                raise ValueError()
            original=replace(original,membership_wires=dict(original.membership_wires))
            self.native_original=original
            self.events.append(dict(code='native_seal_original_retained_once',input_packet_sha256=sha256_hex(packet)))
            for name in names:
                if not _policy_matches(plan,self.policy_sha):
                    self.events.append(dict(code='selected_policy_changed_before_normal_review'));break
                if name not in self.originals or name not in original.membership_wires:continue
                try:
                    if validation_mode:
                        from .sglang_reuse_a_input_matrix_validation import review_normal_validation_original
                        self.reviews[name]=review_normal_validation_original(plan,self.cohort,name,self.originals[name],
                            original,self.sampling_receipt,self.private,expected=self.expected,
                            source_receipt_sha256=self.validation_source_receipt_sha256,target_identity=self.target_identity,
                            validation_source_original=self.validation_source_original,validation_source_filename=self.validation_source_filename)
                    else:
                        self.reviews[name]=review_normal_input_original(plan,self.cohort,name,self.originals[name],
                            packet,original.membership_wires[name],self.private,
                            expected=self.expected,target_identity=self.target_identity)
                except Exception:self.events.append(dict(case_id=name,code='normal_source_or_identity_unqualified'))
        except Exception:self.events.append(dict(code='native_seal_original_unavailable'))
        if self.boundary_refusal_capture is not None:
            for name,original in self.boundary_originals.items():
                if not _policy_matches(plan,self.policy_sha):
                    self.events.append(dict(code='selected_policy_changed_before_boundary_review'));break
                try:
                    capture,response=self.boundary_refusal_capture(plan.boundary_request(name),original)
                    self.boundary_reviews[name]=review_refusal_original(plan,name,capture,response)
                except Exception:self.events.append(dict(case_id=name,code='boundary_refusal_unqualified'))
        return deepcopy(self.reviews)

    def snapshot(self):
        return dict(schema='guard-sglang-normal-input-trial-collection/1',attempted=self.attempted,
            policy_values_sha256=self.policy_sha,selected_policy_unchanged=_policy_matches(self.plan,self.policy_sha),
            route=self.plan.scope['path'],selected_case_ids=list(self.cohort['logical_to_native_case']),
            other_route_case_ids=list(self.cohort['other_route_normal_case_ids']),
            original_case_ids=sorted(self.originals),reviewed_case_ids=sorted(self.reviews),events=deepcopy(self.events),
            native_original_retained=self.native_original is not None,
            input_packet_sha256=sha256_hex(self.native_original.input_packet if self.sampling_receipt is not None else self.native_original.packet) if self.native_original is not None else None,
            validation_settings_capture_enabled=self.sampling_receipt is not None,
            validation_source_receipt_sha256=self.validation_source_receipt_sha256,
            validation_rule_sites_sha256=sha256_hex(canonical_json(self.validation_rule_sites)) if self.validation_rule_sites is not None else None,
            sampling_packet_sha256=sha256_hex(self.native_original.sampling_packet) if self.sampling_receipt is not None and self.native_original is not None else None,
            boundary_cases=list(self.boundary_cases),boundary_original_case_ids=sorted(self.boundary_originals),
            boundary_reviewed_case_ids=sorted(self.boundary_reviews),
            boundary_reviews=deepcopy(self.boundary_reviews),
            boundary_trials_attempted=bool(self.boundary_originals),
            requests_retried=False,actual_worker_consumption_verified=False,
            producer_authenticated=False,whole_scope_complete=False)


class SglangReuseAInputMatrixNormalExecutor:
    name='input_validation'
    version='0.1.0+sglang-owned-input-matrix-normal'
    def __init__(self,collector,*,local_example=False):
        if type(collector) is not SglangReuseAInputMatrixNormalCollector or type(local_example) is not bool:
            raise ValueError('SGLANG_INPUT_MATRIX_EXECUTOR_DEPENDENCY_INVALID')
        self.collector=collector;self.plan=collector.plan;self.local_example=local_example

    def prepare(self,check,env,values):
        if not _policy_matches(self.plan,self.collector.policy_sha):
            raise ValueError('SGLANG_INPUT_MATRIX_COLLECTOR_POLICY_CHANGED')
        if (check.id!='REQ-09' or check.executor!=self.name or env.engine.name!='sglang'
                or env.engine.version!=self.plan.scope['version']
                or env.ref().model_dump(mode='json')!=self.plan.scope['environment_ref']
                or sha256_hex(canonical_json(values))!=self.plan.policy_sha
                or tuple(pairs(check,values))!=self.plan.selected or tuple(planned(check,values))!=self.plan.required_challenges):
            raise ValueError('SGLANG_INPUT_MATRIX_EXECUTOR_SCOPE_UNMATCHED')
        return self.plan.manifest()

    def run(self,check,env,values,adapter,workdir):
        started=utcnow();manifest=self.prepare(check,env,values)
        validation_config=dict(validation_settings_capture_enabled=self.collector.sampling_receipt is not None,
            validation_source_receipt_sha256=self.collector.validation_source_receipt_sha256,
            sampling_receipt_sha256=sha256_hex(canonical_json(self.collector.sampling_receipt)) if self.collector.sampling_receipt is not None else None)
        validation_config['validation_rule_sites_sha256']=sha256_hex(canonical_json(self.collector.validation_rule_sites)) if self.collector.validation_rule_sites is not None else None
        reviews=self.collector(self.plan)
        collection=self.collector.snapshot()
        observations={o.key:dict(value=None,collected=False) for o in check.required_observations}
        # Complete original policy plan retained, never relabel a route subset.
        boundary_rows=[dict(case_id=name,boundary_kind=row['boundary_kind'],endpoint=row['endpoint'],
            response_status=row['response_status'],policy_code_matched=row['policy_code_matched'],
            downstream_nonarrival_observed=row['downstream_nonarrival_observed'],
            refusal_cause_verified=False,actual_limit_enforcement_verified=False,
            review_sha256=row['review_sha256']) for name,row in sorted(self.collector.boundary_reviews.items())]
        observations.update(input_matrix_planned=dict(value=list(self.plan.required_challenges),collected=True),
            input_matrix_complete=dict(value=False,collected=True),
            input_matrix_boundary_cases=(dict(value=boundary_rows,collected=True) if boundary_rows
                else dict(value=None,collected=False)),
            challenges_planned=dict(value=['token_id','length'],collected=True))
        review=dict(schema='guard-sglang-normal-input-trial-execution/1',plan=manifest,
            normal_reviews=reviews,boundary_reviews=deepcopy(self.collector.boundary_reviews),collection=collection,
            whole_scope_complete=False,
            gaps=['normal_only_original_input_matrix_scope_incomplete','boundary_refusal_trials_not_executed',
                'actual_value_range_shape_and_worker_consumption_unverified','normal_response_qualification_unverified'])
        if boundary_rows:
            review['gaps'].remove('boundary_refusal_trials_not_executed')
            review['gaps'].extend(['boundary_refusal_cause_and_limit_enforcement_unverified',
                'boundary_downstream_worker_nonarrival_unverified'])
        path=Path(workdir);path.mkdir(parents=True,exist_ok=True);artifact=path/'input-matrix-normal-review.json'
        artifact.write_bytes(canonical_json(review))
        return EvidenceDraft(status=ExecStatus.ABORTED,
            data_origin=record_origin_ceiling(env.data_origin,local_example=self.local_example),
            normal_control=dict(attempted=collection['attempted'],succeeded=None,
                detail='Normal route originals only; response/body and full supported consumer qualification incomplete.'),
            challenges=[dict(step=step,attempted=False) for step in check.challenge_steps],observations=observations,
            artifacts=[DraftArtifact(name=artifact.name,path=artifact,collector=self.version)],
            config=dict(implementation=self.version,scope_sha256=manifest['scope_sha256'],policy_values_sha256=manifest['policy_values_sha256'],
                source_probe_sha256=manifest['source_probe']['probe_sha256'],whole_matrix_qualification=False,**validation_config),
            started_at=started,finished_at=utcnow(),abort_reason='SGLANG_INPUT_MATRIX_NORMAL_ONLY_SCOPE_INCOMPLETE')


def factory(executor,config,*,version=None):
    """Explicit live dependency injection only; JSON cannot invent a collector."""
    key='sglang_owned_input_matrix_normal_live'
    if (executor!='input_validation' or type(config) is not dict or set(config)!={key}
            or type(config[key]) is not dict or set(config[key])!={'collector','local_example'}):
        raise ValueError('SGLANG_INPUT_MATRIX_LIVE_CONFIGURATION_INVALID')
    result=SglangReuseAInputMatrixNormalExecutor(**config[key])
    if version is not None and (type(version) is not str or version not in {'0.5.22','0.5.23'}
            or result.plan.scope['version']!=version):
        raise ValueError('SGLANG_INPUT_MATRIX_FACTORY_VERSION_UNMATCHED')
    return result
