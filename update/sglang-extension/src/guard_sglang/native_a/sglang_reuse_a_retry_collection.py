"""Finite FORBID controls over approved callbacks, with one final seal.

This is collection orchestration, not a new HTTP sender or a source qualifier.
Main retains private originals and supplies actual pre-relay identity authority.
"""
from copy import deepcopy
import threading
from guard.models import canonical_json,sha256_hex
from guard.runtime.bounded import strict_json
from .sglang_reuse_a_retry_preparation import SglangReuseARetryInputPlan,ROLES
from .sglang_reuse_a_identity_collection import identity_capture_contract
from .sglang_reuse_a_reused_collection import SglangReuseAFieldCaseOriginal


class SglangReuseARetryTrialCollector:
    def __init__(self,plan,*,send_case,capture_identity,current_policy_original,reader_template):
        if (type(plan) is not SglangReuseARetryInputPlan or not callable(send_case)
                or not callable(capture_identity) or not callable(current_policy_original)):
            raise ValueError('SGLANG_RETRY_COLLECTION_DEPENDENCY_INVALID')
        boot=plan.bootstrap();self.plan=plan;self.manifest_sha256=sha256_hex(canonical_json(plan.manifest()))
        self.prepared=boot['prepared'];self.contract=identity_capture_contract(self.prepared,reader_template=reader_template,action='seal')
        self.send_case=send_case;self.capture_identity=capture_identity;self.current_policy_original=current_policy_original
        self.lock=threading.Lock();self.attempted=False;self.seal_attempted=False
        self.case_attempts=[];self.originals={};self.events=[];self.packet=None;self.projection=None

    def _current(self):
        if sha256_hex(canonical_json(self.plan.manifest()))!=self.manifest_sha256:
            raise ValueError('SGLANG_RETRY_COLLECTION_PLAN_CHANGED')
        raw=self.current_policy_original()
        if type(raw) is not bytes or sha256_hex(raw)!=self.plan.runtime_policy_sha256:
            raise ValueError('SGLANG_RETRY_COLLECTION_POLICY_CHANGED')

    def __call__(self):
        with self.lock:
            if self.attempted:raise ValueError('SGLANG_RETRY_COLLECTION_ALREADY_ATTEMPTED')
            self.attempted=True
        try:
            for role,name in ROLES.items():
                self._current();request=self.plan.request(role)
                # Commit an attempt before the callback: an exception cannot
                # rearm a potentially successful request or trigger a retry.
                self.case_attempts.append(name)
                original=self.send_case(request,deepcopy(self.prepared['cohort_selection_scopes'][name]))
                if (type(original) is not SglangReuseAFieldCaseOriginal or type(original.journal) is not bytes
                        or not 0<len(original.journal)<=1024**2):
                    raise ValueError('SGLANG_RETRY_COLLECTION_ORIGINAL_INVALID')
                self.originals[name]=original
        except Exception:
            self.events.append(dict(code='retry_control_sequence_incomplete'))
        finally:
            self.seal_attempted=True
            try:
                raw=self.capture_identity(deepcopy(self.prepared))
                if type(raw) is not bytes or not 0<len(raw)<=12*1024**2:
                    raise ValueError('SGLANG_RETRY_COLLECTION_CAPTURE_INVALID')
                # Preserve a returned original even when framing/source checks
                # fail. Never store raw errors or export packet/body contents.
                self.packet=raw
                self.projection=self.contract['project'](strict_json(raw,limit=12*1024**2))
            except Exception:
                self.events.append(dict(code='retry_identity_seal_or_projection_unavailable'))
        return self.snapshot()

    def snapshot(self):
        return dict(schema='guard-sglang-owned-retry-collection/1',prepared_sha256=self.contract['receipt_sha256'],
            input_manifest_sha256=self.manifest_sha256,attempted=self.attempted,seal_attempted=self.seal_attempted,
            case_attempts=list(self.case_attempts),originals={name:dict(sha256=sha256_hex(value.journal),bytes=len(value.journal))
                for name,value in self.originals.items()},events=deepcopy(self.events),
            native_packet_sha256=sha256_hex(self.packet) if self.packet is not None else None,
            native_projection_available=self.projection is not None,
            planned_controls_returned=len(self.originals)==len(ROLES),
            response_or_gateway_qualified=False,independent_recipient_verified=False,
            automatic_retry_generated=False,automatic_retry_nonoccurrence_verified=False,whole_scope_complete=False)
