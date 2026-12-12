"""Finite protected SSE controls over existing approved callbacks, no sender.

Only Main supplies actual transport and source capture. Callback invocation or
bounded original metadata is not independent read/close/overlap/return proof.
"""
from copy import deepcopy
import threading
from guard.models import canonical_json,sha256_hex
from guard.runtime.bounded import strict_json
from .sglang_reuse_a_buffer_preparation import SglangReuseABufferInputPlan,ROLES,LIMITS
from .sglang_reuse_a_buffer_capture import validate_buffer_session,project_buffer_capture
from .sglang_reuse_a_reused_collection import SglangReuseAFieldCaseOriginal
from .sglang_reuse_a_field_review import SglangReuseAFieldCapture,_parse
from .sglang_reuse_a_send_wait import _hash


def _controls(controls):
    return sha256_hex(canonical_json([dict(role=c.role,case_id=c.request.case_id,case_binding_sha256=c.request.case_binding_sha256,
        method=c.request.method,path=c.request.path,body_sha256=c.request.body_sha256,body=c.request.body,
        read_profile=c.read_profile) for c in controls]))


class SglangReuseABufferTrialCollector:
    def __init__(self,plan,receipt,*,send_group,capture_source):
        if type(plan) is not SglangReuseABufferInputPlan or not callable(send_group) or not callable(capture_source):
            raise ValueError('SGLANG_BUFFER_TRIAL_DEPENDENCY_INVALID')
        plan._assert_current();validate_buffer_session(receipt,plan.prepared)
        self.plan=plan;self.manifest=deepcopy(plan.manifest());self.prepared=deepcopy(plan.prepared);self.receipt=deepcopy(receipt)
        self.send_group=send_group;self.capture_source=capture_source;self.lock=threading.Lock();self.attempted=False
        self.groups=[];self.events=[];self.original_metadata={};self.source_capture_attempted=False
        self.source_capture_accepted=False;self.source_capture_sha256=None
        self.gateway_context=None;self.target_identity=None
        self.membership_capture=None;self.membership_originals={};self.membership_review=None
        self._private_key_original=None;self._gateway_originals={}
        self.lease_return_receipts=None;self.scenario_receipts=None
        self.lease_return_receipts_sha256=None;self.scenario_receipts_sha256=None
        self.configuration_sha256=self._configuration()

    def _configuration(self):
        return sha256_hex(canonical_json(dict(manifest=self.plan.manifest(),frozen_manifest=self.manifest,
            prepared=self.prepared,actual_prepared=self.plan.prepared,receipt=self.receipt,gateway_context=self.gateway_context,
            target_identity=None if self.target_identity is None else self.target_identity.descriptor(),
            membership_capture_bound=self.membership_capture is not None,
            lease_return_receipts_sha256=self.lease_return_receipts_sha256,
            scenario_receipts_sha256=self.scenario_receipts_sha256,
            private_key_original_sha256=None if self._private_key_original is None else sha256_hex(self._private_key_original))))

    def bind_request_membership(self,capture,*,private_session_original=None):
        from .sglang_reuse_a_identity_sensor import decode_key
        with self.lock:
            if self.attempted or self.membership_capture is not None or not callable(capture) or not self._current():
                raise ValueError('SGLANG_BUFFER_TRIAL_MEMBERSHIP_BIND_INVALID')
            if private_session_original is not None:
                session,_,digest=decode_key(private_session_original)
                if session!=self.prepared['session'] or digest!=self.prepared['private_files']['input-path-req08-key.json']['sha256']:
                    raise ValueError('SGLANG_BUFFER_TRIAL_MEMBERSHIP_PRIVATE_SESSION_UNMATCHED')
            if self.gateway_context is not None and private_session_original is None:
                raise ValueError('SGLANG_BUFFER_TRIAL_MEMBERSHIP_PRIVATE_SESSION_REQUIRED')
            self.membership_capture=capture;self._private_key_original=private_session_original
            self.configuration_sha256=self._configuration()

    def bind_return_receipts(self,*,lease_return=None,scenarios=None):
        """Bind Main-owned lease/return and scenario receipts before execution."""
        from .sglang_reuse_a_buffer_scenarios import LEASE_RETURN_SCHEMA, SCENARIO_RECEIPT_SCHEMA
        with self.lock:
            if (self.attempted or lease_return is None and scenarios is None
                    or self.lease_return_receipts is not None or self.scenario_receipts is not None
                    or not self._current()):
                raise ValueError('SGLANG_BUFFER_TRIAL_RETURN_BIND_INVALID')
            try:
                if lease_return is not None:
                    if type(lease_return) is not dict or lease_return.get('schema') != LEASE_RETURN_SCHEMA:
                        raise ValueError
                    self.lease_return_receipts=deepcopy(lease_return)
                    self.lease_return_receipts_sha256=sha256_hex(canonical_json(lease_return))
                if scenarios is not None:
                    if type(scenarios) is not dict or scenarios.get('schema') != SCENARIO_RECEIPT_SCHEMA:
                        raise ValueError
                    self.scenario_receipts=deepcopy(scenarios)
                    self.scenario_receipts_sha256=sha256_hex(canonical_json(scenarios))
            except (TypeError, ValueError):
                raise ValueError('SGLANG_BUFFER_TRIAL_RETURN_BIND_INVALID') from None
            self.configuration_sha256=self._configuration()

    def bind_gateway_context(self,expected,*,target_identity=None):
        from .sglang_reuse_a_field_review import _expected
        from .sglang_reuse_a_live_target import checked_target_identity
        value=_expected(expected);identity=checked_target_identity(target_identity,value['target_sha256'])
        with self.lock:
            if self.attempted or self.gateway_context is not None or not self._current():
                raise ValueError('SGLANG_BUFFER_TRIAL_GATEWAY_CONTEXT_BIND_INVALID')
            if (value['environment']!='S' or value['target_sha256']!=self.plan.scope['target_sha256']
                    or value['runtime_policy_sha256']!=self.plan.runtime_policy_sha256):
                raise ValueError('SGLANG_BUFFER_TRIAL_GATEWAY_CONTEXT_UNMATCHED')
            self.gateway_context=value;self.target_identity=identity;self.configuration_sha256=self._configuration()

    def _current(self):
        try:return self._configuration()==self.configuration_sha256
        except Exception:return False

    def selected(self):
        if not self._current():raise ValueError('SGLANG_BUFFER_TRIAL_CONFIGURATION_CHANGED')
        return dict(scope_sha256=self.plan.scope_sha,policy_values_sha256=self.plan.policy_sha,
            receipt_sha256=sha256_hex(canonical_json(self.receipt)),limits={k:self.plan.values[k] for k in LIMITS})

    def _metadata(self,control,original):
        if (type(original) is not SglangReuseAFieldCaseOriginal or type(original.journal) is not bytes
                or not 0<len(original.journal)<=65536):raise ValueError('SGLANG_BUFFER_TRIAL_ORIGINAL_INVALID')
        # Structural parsing only; original fields/IDs/auth labels stay private.
        # No inferred Gateway/actor/SSE/recipient qualification from this call.
        _parse(original.journal);capture=original.capture;request=control.request
        result=dict(role=control.role,case_id=request.case_id,case_binding_sha256=request.case_binding_sha256,
            request_body_sha256=request.body_sha256,requested_read_profile_sha256=sha256_hex(canonical_json(control.read_profile)),
            journal_sha256=sha256_hex(original.journal),typed_transport_metadata_consistent=False,
            actual_Gateway_source_actor_qualified=False,actual_SSE_response_verified=False,
            actual_read_close_or_overlap_verified=False)
        if capture is not None:
            if (type(capture) is not SglangReuseAFieldCapture or capture.case_binding_sha256!=request.case_binding_sha256
                    or capture.journal_sha256!=result['journal_sha256']
                    or capture.gateway_source_sha256!=self.plan.scope['gateway_source_sha256']
                    or any(not _hash(getattr(capture,k)) for k in ('request_id_sha256','verification_receipt_sha256',
                        'case_attempt_sha256','response_receipt_sha256'))
                    or type(capture.response_status) is not int or not 100<=capture.response_status<=599
                    or type(capture.response_complete) is not bool):
                raise ValueError('SGLANG_BUFFER_TRIAL_TRANSPORT_METADATA_UNMATCHED')
            result.update(typed_transport_metadata_consistent=True,response_status=capture.response_status,
                response_complete=capture.response_complete,response_receipt_sha256=capture.response_receipt_sha256)
        if self.gateway_context is not None:
            from .sglang_reuse_a_buffer_gateway_review import review_buffer_gateway_original
            result['Gateway_original_review']=review_buffer_gateway_original(self.plan,control.role,original,
                expected=self.gateway_context,target_identity=self.target_identity)
        return result

    def __call__(self,selected):
        if selected!=self.selected():raise ValueError('SGLANG_BUFFER_TRIAL_SELECTION_UNMATCHED')
        with self.lock:
            if self.attempted:raise ValueError('SGLANG_BUFFER_TRIAL_ALREADY_ATTEMPTED')
            self.attempted=True
        for index in range(4):
            if not self._current():self.events.append(dict(code='configuration_changed_before_group'));break
            controls=self.plan.execution_group(index);before=_controls(controls);names={c.request.case_id for c in controls}
            self.groups.append(index)
            try:
                originals=self.send_group(controls)
                if (type(originals) is not dict or not set(originals)<=names or before!=_controls(controls)):
                    raise ValueError()
                metadata={c.request.case_id:self._metadata(c,originals[c.request.case_id])
                    for c in controls if c.request.case_id in originals}
                self.original_metadata.update(metadata)
                self._gateway_originals.update(originals)
                self.events.append(dict(group_index=index,code='group_original_metadata_retained',case_ids=sorted(metadata)))
            except Exception:self.events.append(dict(group_index=index,code='group_original_unavailable_or_control_changed'))
        # A persisted upstream ID reused by different selected cases cannot
        # establish unambiguous case correspondence, even with valid phases.
        identifiers={}
        for name,meta in self.original_metadata.items():
            review=meta.get('Gateway_original_review')
            if review is not None and review['gateway_identity_metadata_consistent']:
                identifiers.setdefault(review['request_id_sha256'],[]).append(name)
        for names in identifiers.values():
            if len(names)>1:
                for name in names:
                    review=self.original_metadata[name]['Gateway_original_review']
                    review['gateway_identity_metadata_consistent']=False
                    review['original_completed_delivery_metadata_consistent']=False
                    review['gaps'].append('buffer_Gateway_request_id_reused_across_cases')
        # One source seal after all possible callbacks, including partial input.
        # Never retry an indeterminate callback or create a replacement request.
        self.source_capture_attempted=True
        try:raw=self.capture_source(deepcopy(self.receipt),deepcopy(self.prepared))
        except Exception:raise ValueError('SGLANG_BUFFER_TRIAL_SOURCE_UNAVAILABLE') from None
        if type(raw) is not bytes or not 0<len(raw)<=16*1024**2:raise ValueError('SGLANG_BUFFER_TRIAL_SOURCE_INVALID')
        project_buffer_capture(strict_json(raw,limit=16*1024**2),receipt=self.receipt,prepared=self.prepared,action='seal')
        if not self._current():raise ValueError('SGLANG_BUFFER_TRIAL_CONFIGURATION_CHANGED')
        self.source_capture_accepted=True;self.source_capture_sha256=sha256_hex(raw)
        if self.membership_capture is not None:
            try:
                from .sglang_reuse_a_membership_collection import project_membership_capture
                from .sglang_reuse_a_buffer_membership_join import review_buffer_request_correspondence
                wires=self.membership_capture(deepcopy(self.prepared))
                review=review_buffer_request_correspondence(strict_json(raw,limit=16*1024**2),receipt=self.receipt,
                    prepared=self.prepared,membership_originals=wires,
                    plan=self.plan if self.gateway_context is not None and self._private_key_original is not None else None,
                    gateway_originals=self._gateway_originals if self.gateway_context is not None and self._private_key_original is not None else None,
                    gateway_context=self.gateway_context,target_identity=self.target_identity,private_session_original=self._private_key_original)
                valid={}
                for name,wire in wires.items():
                    try:project_membership_capture(wire,prepared=self.prepared,case_id=name)
                    except (ValueError,TypeError,KeyError):continue
                    valid[name]=wire
                if not self._current():raise ValueError()
                self.membership_originals=valid;self.membership_review=review
            except Exception:self.events.append(dict(code='buffer_membership_original_or_correspondence_unavailable'))
        return raw

    def snapshot(self):
        return dict(schema='guard-sglang-buffer-trial-control/1',configuration_sha256=self.configuration_sha256,
            attempted=self.attempted,group_callbacks_attempted=list(self.groups),original_metadata=deepcopy(self.original_metadata),
            missing_original_case_ids=sorted(set(ROLES.values())-set(self.original_metadata)),events=deepcopy(self.events),
            source_capture_attempted=self.source_capture_attempted,source_capture_accepted=self.source_capture_accepted,
            source_capture_sha256=self.source_capture_sha256,automatic_retries=False,requests_confirmed_sent=False,
            group_callback_is_actual_overlap_evidence=False,requested_profile_is_actual_read_close_evidence=False,
            actual_Gateway_source_actor_qualified=False,actual_normal_SSE_response_verified=False,
            actual_buffer_cost_inventory_or_release_verified=False,debug_applicability_verified=False,
            Gateway_context_bound=self.gateway_context is not None,membership_capture_bound=self.membership_capture is not None,
            membership_original_sha256={n:sha256_hex(w) for n,w in self.membership_originals.items()},
            membership_original_review=deepcopy(self.membership_review),
            lease_return_receipts_bound=self.lease_return_receipts is not None,
            scenario_receipts_bound=self.scenario_receipts is not None,
            lease_return_receipts_sha256=self.lease_return_receipts_sha256,
            scenario_receipts_sha256=self.scenario_receipts_sha256,
            whole_scope_complete=False)
