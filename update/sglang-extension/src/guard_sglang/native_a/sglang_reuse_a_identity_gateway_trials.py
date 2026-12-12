"""Finite owned identity-pair callbacks and original Guard diagnostic path.

Pair callback invocation is not a concurrency or independent-arrival claim.
Main supplies the actual approved transports/qualifiers; raw originals stay
private. Whole REQ11 remains incomplete without native output/recipient proof.
"""
from copy import deepcopy
from dataclasses import replace
from pathlib import Path
import hmac,threading,os
from guard.models import canonical_json,sha256_hex,ExecStatus,utcnow
from guard.executors.base import EvidenceDraft,DraftArtifact,record_origin_ceiling
from guard.core.select import check_policy_value
from guard.runtime.bounded import strict_json
from .sglang_reuse_a_identity_trials import SglangReuseAIdentityPlan,SglangReuseAIdentityRequest,VARIANTS
from .sglang_reuse_a_identity_gateway_collection import review_identity_gateway_trials
from .sglang_reuse_a_reused_collection import SglangReuseAFieldCaseOriginal,SglangReuseACohortNativeOriginal
from .sglang_reuse_a_input_preparation import validate_session,bind_cohort_selection,cohort_bootstrap
from .sglang_reuse_a_input_collection import project_input_capture
from .sglang_reuse_a_membership_collection import project_membership_capture
from .sglang_reuse_a_identity_sensor import decode_key,fingerprint
from .sglang_reuse_a_field_review import _expected,_parse
from .sglang_reuse_a_live_target import checked_target_identity
from .sglang_reuse_a_cohort_budget import _source_reference


class SglangReuseAIdentityGatewayCollector:
    def __init__(self,plan,prepared,private_session_original,*,policy_values,expected,send_pair,capture_native,target_identity=None):
        if (type(plan) is not SglangReuseAIdentityPlan or type(policy_values) is not dict
                or set(policy_values)!={'result_binding','client_request_id_trust'}
                or any(type(v) is not str or not v for v in policy_values.values())
                or not callable(send_pair) or not callable(capture_native)):
            raise ValueError('SGLANG_IDENTITY_TRIAL_DEPENDENCY_INVALID')
        validate_session(prepared)
        if prepared.get('cohort_selection_scopes') is not None or prepared.get('exact_selection_scope') is not None:
            raise ValueError('SGLANG_IDENTITY_TRIAL_FRESH_SESSION_REQUIRED')
        session,_,digest=decode_key(private_session_original)
        if (prepared['slot']!='req08' or prepared['version']!=plan.scope['version'] or session!=prepared['session']
                or digest!=plan.scope['identity_session_sha256']
                or digest!=prepared['private_files']['input-path-req08-key.json']['sha256']):
            raise ValueError('SGLANG_IDENTITY_TRIAL_PRIVATE_SESSION_UNMATCHED')
        self.plan=plan;self.manifest=deepcopy(plan.public_manifest());self.manifest_sha256=sha256_hex(canonical_json(self.manifest))
        self.prepared=bind_cohort_selection(prepared,plan.scopes);self.private=private_session_original
        self.expected=_expected(expected);self.target_identity=checked_target_identity(target_identity,self.expected['target_sha256'])
        if self.expected['runtime_policy_sha256']!=plan.probe['runtime_policy_sha256']:
            raise ValueError('SGLANG_IDENTITY_TRIAL_RUNTIME_POLICY_UNMATCHED')
        self.policy_values=deepcopy(policy_values);self.policy_sha256=sha256_hex(canonical_json(policy_values))
        self.send_pair=send_pair;self.capture_native=capture_native;self.attempted=False;self.lock=threading.Lock()
        self.originals={};self.events=[];self.pairs_attempted=[];self.review=None;self.native_original=None;self.native_review=None
        self.entity_receipt=None;self.capture_entity=None;self.entity_original=None;self.entity_projection=None;self.entity_review=None
        self.discard_receipt=None;self.capture_discard=None;self.discard_original=None;self.discard_projection=None;self.discard_review=None
        self.capture_arrivals=None;self.qualify_arrivals=None;self.arrival_originals={};self.arrival_review={}
        self.capture_response_notes=None;self.qualify_response_notes=None;self.response_notes_original=None;self.response_notes_review={}
        self.capture_worker_output=None;self.capture_consumer_receive=None;self.qualify_output=None;self.output_attribution=None
        self.configuration_sha256=self._configuration()

    def _configuration(self):
        config=dict(manifest=self.manifest,prepared=self.prepared,expected=self.expected,
            target_identity=self.target_identity,policy_values=self.policy_values,private_sha256=sha256_hex(self.private))
        if self.capture_response_notes is not None:config['response_notes_selected']=True
        if self.capture_arrivals is not None:config['independent_arrival_selected']=True
        if self.capture_worker_output is not None:config['output_attribution_selected']=True
        if self.entity_receipt is not None:config['entity_receipt']=self.entity_receipt
        if self.discard_receipt is not None:config['discard_receipt']=self.discard_receipt
        return sha256_hex(canonical_json(config))

    def bind_response_notes(self,capture,verify_capture):
        """Protected final original Relay snapshot; source qualifier is Main-owned."""
        with self.lock:
            if (self.attempted or self.capture_response_notes is not None or not callable(capture)
                    or not callable(verify_capture) or not self._current(self.policy_values)):
                raise ValueError('SGLANG_IDENTITY_RESPONSE_NOTE_CAPTURE_BIND_INVALID')
            self.capture_response_notes=capture;self.qualify_response_notes=verify_capture
            self.configuration_sha256=self._configuration()

    def bind_independent_arrivals(self,capture,verify_capture):
        """Main binds actual protected Gateway/independent reader originals."""
        with self.lock:
            if (self.attempted or self.capture_arrivals is not None or not callable(capture)
                    or not callable(verify_capture) or not self._current(self.policy_values)):
                raise ValueError('SGLANG_IDENTITY_ARRIVAL_CAPTURE_BIND_INVALID')
            self.capture_arrivals=capture;self.qualify_arrivals=verify_capture
            self.configuration_sha256=self._configuration()

    def bind_output_attribution(self,capture_worker,capture_consumer,verify_capture):
        """Main binds actual protected worker output and independent consumer receive originals."""
        with self.lock:
            if (self.attempted or self.capture_worker_output is not None or not callable(capture_worker)
                    or not callable(capture_consumer) or not callable(verify_capture)
                    or not self._current(self.policy_values)):
                raise ValueError('SGLANG_IDENTITY_OUTPUT_ATTRIBUTION_BIND_INVALID')
            self.capture_worker_output=capture_worker;self.capture_consumer_receive=capture_consumer
            self.qualify_output=verify_capture;self.configuration_sha256=self._configuration()

    def bind_discard_capture(self,receipt,capture):
        """Optional exact native-edge component; never an independent recipient."""
        from .sglang_reuse_a_discard_capture import validate_discard_session
        with self.lock:
            if self.attempted or self.discard_receipt is not None or not callable(capture) or not self._current(self.policy_values):
                raise ValueError('SGLANG_IDENTITY_DISCARD_CAPTURE_BIND_INVALID')
            validate_discard_session(receipt,self.prepared)
            self.discard_receipt=deepcopy(receipt);self.capture_discard=capture;self.configuration_sha256=self._configuration()

    def bind_entity_capture(self,receipt,capture):
        """Trusted Main may bind once before sending; this does not install it."""
        from .sglang_reuse_a_entity_capture import validate_entity_session
        with self.lock:
            if self.attempted or self.entity_receipt is not None or not callable(capture) or not self._current(self.policy_values):
                raise ValueError('SGLANG_IDENTITY_ENTITY_BINDING_UNAVAILABLE')
            validate_entity_session(receipt,self.prepared)
            self.entity_receipt=deepcopy(receipt);self.capture_entity=capture;self.configuration_sha256=self._configuration()

    def _current(self,values):
        try:return (type(values) is dict and sha256_hex(canonical_json(values))==self.policy_sha256
            and sha256_hex(canonical_json(self.plan.public_manifest()))==self.manifest_sha256
            and self._configuration()==self.configuration_sha256)
        except Exception:return False

    def bootstrap(self):
        if not self._current(self.policy_values):raise ValueError('SGLANG_IDENTITY_TRIAL_POLICY_OR_PLAN_CHANGED')
        return dict(schema='guard-sglang-identity-Gateway-trial-bootstrap/1',prepared=deepcopy(self.prepared),
            observer=cohort_bootstrap(self.prepared),case_stream_modes=dict(self.plan.stream_modes),
            manifest_sha256=self.manifest_sha256,installed=False,independent_receiver_ready=False,whole_scope_complete=False)

    def _native_review(self):
        raw=self.native_original.packet
        projection=project_input_capture(strict_json(raw,limit=12*1024**2),prepared=self.prepared,action='seal')
        _,key,_=decode_key(self.private);cases={}
        for name,review in self.review['cases'].items():
            if not review['gateway_original_consistent']:continue
            rid=_parse(self.originals[name].journal)[0]['request_id']
            header=fingerprint(key,'asgi-header',rid.encode());scope=self.plan.scopes[name];digest=sha256_hex(canonical_json(scope))
            entries=[]
            for record in projection['recordings']:
                summary=record['summary']
                if not summary['physical_process_binding_verified'] or sha256_hex(canonical_json(summary['context']))!=scope['context_sha256']:continue
                for entry in summary['asgi']:
                    if entry['phase']=='APP_ENTER' and entry.get('selection_scope_sha256')==digest and entry.get('asgi_request_hmac_sha256')==header:
                        ref=_source_reference(record,seq=entry['seq'])
                        if ref is not None:entries.append((entry,ref))
            case=dict(exact_asgi_entry_count=len(entries),source_references=[ref for _,ref in entries],
                dispatch_membership_observed=False,gateway_to_asgi_member_consistent=False,
                raw_absence_is_nonarrival=False,native_output_binding_verified=False,independent_arrival_verified=False)
            wire=self.native_original.membership_wires.get(name)
            if wire is not None:
                member=project_membership_capture(wire,prepared=self.prepared,case_id=name)['capture'];value=member['value']
                case.update(dispatch_membership_observed=True,membership_original_sha256=sha256_hex(wire),
                    membership_record_sha256=member['record_sha256'],native_request_hmac_sha256=value['native_request_hmac_sha256'],
                    gateway_to_asgi_member_consistent=len(entries)==1 and hmac.compare_digest(header,value['asgi_request_hmac_sha256'])
                        and entries[0][0]['asgi_invocation_hmac_sha256']==value['asgi_invocation_hmac_sha256'])
            case['strict_refusal_with_native_entry_candidate']=review['decision_class']=='strict_unexposed_body_id_rejected' and bool(entries)
            cases[name]=case
        return dict(schema='guard-sglang-identity-input-seal-review/1',input_packet_sha256=sha256_hex(raw),
            projection_sha256=sha256_hex(canonical_json(projection)),recording_count=len(projection['recordings']),cases=cases,
            current_target_source_actor_qualified=False,native_worker_output_verified=False,independent_recipient_verified=False,
            connection_overlap_verified=False,whole_scope_complete=False)

    def _entity_review(self):
        _,key,_=decode_key(self.private);cases={}
        for name,review in self.review['cases'].items():
            if not review['gateway_original_consistent']:continue
            scope=self.prepared['cohort_selection_scopes'][name];digest=sha256_hex(canonical_json(scope))
            rid=_parse(self.originals[name].journal)[0]['request_id'];header=fingerprint(key,'asgi-header',rid.encode())
            found=[]
            for record in self.entity_projection['recordings']:
                summary=record['summary']
                if (not summary['physical_process_binding_verified'] or summary['gaps']
                        and any(g!='selected_entity_cases_uncollected' for g in summary['gaps'])
                        or sha256_hex(canonical_json(summary['context']))!=scope['context_sha256']):continue
                for group in summary['groups']:
                    value=group['review']
                    if group['case_id']==name and group['scope_sha256']==digest and value['external_request_hmac_sha256']==header:
                        found.append((value,dict(recording_name=record['name'],recording_sha256=record['sha256'],
                            recording_bytes=record['bytes'],entity_group_sha256=sha256_hex(canonical_json(group)))))
            consistent=len(found)==1
            case=dict(eligible_entity_group_count=len(found),gateway_entity_metadata_consistent=consistent,
                entity_metadata_complete=consistent and found[0][0]['entity_stream_metadata_complete'],
                dispatch_member_entity_invocation_consistent=False,source_references=[ref for _,ref in found],
                native_output_origin_verified=False,independent_recipient_verified=False,raw_absence_is_nonarrival=False)
            wire=self.native_original.membership_wires.get(name) if self.native_original is not None else None
            if consistent and wire is not None:
                member=project_membership_capture(wire,prepared=self.prepared,case_id=name)['capture'];value=member['value']
                case['dispatch_member_entity_invocation_consistent']=(value['asgi_request_hmac_sha256']==header
                    and value['asgi_invocation_hmac_sha256']==found[0][0]['asgi_invocation_hmac_sha256'])
            cases[name]=case
        return dict(schema='guard-sglang-identity-entity-seal-review/1',entity_packet_sha256=sha256_hex(self.entity_original),
            projection_sha256=sha256_hex(canonical_json(self.entity_projection)),cases=cases,
            current_target_source_actor_qualified=False,native_output_origin_verified=False,
            independent_recipient_verified=False,whole_scope_complete=False)

    def __call__(self,values):
        if not self._current(values):raise ValueError('SGLANG_IDENTITY_TRIAL_POLICY_OR_PLAN_CHANGED')
        with self.lock:
            if self.attempted:raise ValueError('SGLANG_IDENTITY_TRIAL_ALREADY_ATTEMPTED')
            self.attempted=True
        for index in range(8):
            if not self._current(values):self.events.append(dict(code='selected_configuration_changed_before_pair'));break
            names=(str(index)+'-before',str(index)+'-after');requests=tuple(self.plan.request(n) for n in names)
            if any(type(r) is not SglangReuseAIdentityRequest or r.case_id!=name
                    or r.case_binding_sha256!=self.manifest['cases'][name]['case_binding_sha256']
                    or r.body_sha256!=sha256_hex(canonical_json(r.body))
                    or r.body_sha256!=self.manifest['cases'][name]['body_sha256']
                    or sha256_hex(canonical_json(r.headers))!=self.manifest['cases'][name]['headers_sha256']
                    for name,r in zip(names,requests)):
                self.events.append(dict(code='private_case_request_changed_before_pair'));break
            self.pairs_attempted.append(index)
            try:
                originals=self.send_pair(requests)
                if type(originals) is not dict or not set(originals)<=set(names):raise ValueError()
                for name,original in originals.items():
                    if (type(original) is not SglangReuseAFieldCaseOriginal or type(original.journal) is not bytes
                            or not 0<len(original.journal)<=65536):raise ValueError()
                    self.originals[name]=original
                self.events.append(dict(case_index=index,code='pair_originals_retained',original_case_ids=list(originals)))
            except Exception:self.events.append(dict(case_index=index,code='pair_originals_unavailable_or_partial'))
        try:
            original=self.capture_native(self.plan,self.prepared,tuple(self.plan.cases))
            if (type(original) is not SglangReuseACohortNativeOriginal or type(original.packet) is not bytes
                    or not 0<len(original.packet)<=12*1024**2 or type(original.membership_wires) is not dict
                    or not set(original.membership_wires)<=set(self.plan.cases)
                    or any(type(b) is not bytes or not 0<len(b)<=16384 for b in original.membership_wires.values())):
                raise ValueError()
            self.native_original=replace(original,membership_wires=dict(original.membership_wires))
            self.events.append(dict(code='single_final_native_seal_retained',input_packet_sha256=sha256_hex(original.packet)))
        except Exception:self.events.append(dict(code='native_original_unavailable'))
        if self.entity_receipt is not None:
            try:
                from .sglang_reuse_a_entity_capture import project_entity_capture
                raw=self.capture_entity(deepcopy(self.entity_receipt),deepcopy(self.prepared))
                if type(raw) is not bytes or not 0<len(raw)<=12*1024**2:raise ValueError()
                self.entity_original=raw
                self.entity_projection=project_entity_capture(strict_json(raw,limit=12*1024**2),
                    receipt=self.entity_receipt,prepared=self.prepared,action='seal')
                self.events.append(dict(code='single_final_entity_seal_retained',entity_packet_sha256=sha256_hex(raw)))
            except Exception:self.events.append(dict(code='entity_original_unavailable_or_unqualified'))
        if self.discard_receipt is not None:
            try:
                from .sglang_reuse_a_discard_capture import project_discard_capture
                from .sglang_reuse_a_discard_membership_join import review_discard_request_correspondence
                raw=self.capture_discard(deepcopy(self.discard_receipt),deepcopy(self.prepared))
                if type(raw) is not bytes or not 0<len(raw)<=12*1024**2:raise ValueError()
                packet=strict_json(raw,limit=12*1024**2)
                projection=project_discard_capture(packet,receipt=self.discard_receipt,prepared=self.prepared,action='seal')
                memberships={} if self.native_original is None else self.native_original.membership_wires
                review=review_discard_request_correspondence(packet,receipt=self.discard_receipt,
                    prepared=self.prepared,membership_originals=memberships)
                # Preserve only successfully parsed metadata-only originals.
                self.discard_original=raw;self.discard_projection=projection;self.discard_review=review
                self.events.append(dict(code='single_final_discard_seal_retained',discard_packet_sha256=sha256_hex(raw)))
            except Exception:self.events.append(dict(code='discard_original_unavailable_or_unqualified'))
        if not self._current(values):self.events.append(dict(code='selected_configuration_changed_before_review'));return None
        try:self.review=review_identity_gateway_trials(self.plan,self.originals,expected=self.expected,target_identity=self.target_identity)
        except Exception:self.events.append(dict(code='Gateway_original_set_unqualified'))
        if self.review is not None and self.native_original is not None:
            try:self.native_review=self._native_review()
            except Exception:self.events.append(dict(code='native_original_source_or_identity_unqualified'))
        if self.review is not None and self.entity_projection is not None:
            try:self.entity_review=self._entity_review()
            except Exception:self.events.append(dict(code='entity_original_case_binding_unqualified'))
        if self.capture_response_notes is not None:
            try:
                from .sglang_reuse_a_response_identity import bind_identity_trial_response_note
                raw=self.capture_response_notes(self.plan,self.prepared,tuple(self.plan.cases))
                if type(raw) is not bytes or not 0<len(raw)<=262144:raise ValueError()
                self.response_notes_original=raw
                for name,field in self.originals.items():
                    member=self.native_original.membership_wires.get(name) if self.native_original is not None else None
                    if member is None:
                        self.response_notes_review[name]=dict(response_note_dispatch_consistent=False,
                            Gateway_response_note_source_qualified=False,gaps=['dispatch_membership_original_missing']);continue
                    try:self.response_notes_review[name]=bind_identity_trial_response_note(self.plan,self.prepared,name,field,
                        member,self.private,raw,expected=self.expected,target_identity=self.target_identity,
                        verify_capture=self.qualify_response_notes)
                    except Exception:self.response_notes_review[name]=dict(response_note_dispatch_consistent=False,
                        Gateway_response_note_source_qualified=False,gaps=['response_note_case_original_unqualified'])
                self.events.append(dict(code='response_note_original_retained_and_reviewed'))
            except Exception:self.events.append(dict(code='response_note_original_unavailable'))
        if self.capture_worker_output is not None:
            try:
                from .sglang_reuse_a_output_attribution import review_output_attribution
                if self.review is None or self.native_review is None:raise ValueError()
                workers=self.capture_worker_output(self.plan,self.prepared,tuple(self.plan.cases))
                consumers=self.capture_consumer_receive(self.plan,self.prepared,tuple(self.plan.cases))
                if type(workers) is not dict or type(consumers) is not dict:raise ValueError()
                self.output_attribution=review_output_attribution(self.plan,self.review,self.native_review,
                    workers,consumers,verify_capture=self.qualify_output)
                self.events.append(dict(code='worker_consumer_output_attribution_reviewed',
                    cases=len(self.output_attribution['cases']),
                    response_verified=len(self.output_attribution['response_binding_cases_verified']),
                    violations=len(self.output_attribution['confirmed_violations'])))
            except Exception:self.events.append(dict(code='worker_output_or_consumer_receive_original_unavailable'))
        if self.capture_arrivals is not None:
            try:
                from .sglang_reuse_a_identity_arrival_binding import SglangReuseAEntityArrivalOriginal,review_identity_entity_arrival
                originals=self.capture_arrivals(self.plan,self.prepared,tuple(self.plan.cases))
                if type(originals) is not dict or not set(originals)<=set(self.plan.cases):raise ValueError()
                for name,original in originals.items():
                    try:
                        if type(original) is not SglangReuseAEntityArrivalOriginal or name not in self.originals:raise ValueError()
                        reviewed=review_identity_entity_arrival(self.plan,name,self.originals[name],original,
                            expected=self.expected,target_identity=self.target_identity,verify_capture=self.qualify_arrivals)
                        self.arrival_originals[name]=original;self.arrival_review[name]=reviewed
                    except Exception:
                        self.arrival_review[name]=dict(independent_gateway_entity_arrival_qualified=False,
                            gaps=['independent_arrival_case_original_unqualified'])
                self.events.append(dict(code='independent_arrival_originals_reviewed',cases=len(self.arrival_review)))
            except Exception:self.events.append(dict(code='independent_arrival_originals_unavailable'))
        return deepcopy(self.review)

    def snapshot(self):
        result=dict(schema='guard-sglang-identity-Gateway-trial-collection/1',attempted=self.attempted,
            manifest_sha256=self.manifest_sha256,policy_values_sha256=self.policy_sha256,pair_callbacks_attempted=list(self.pairs_attempted),
            retained_original_case_ids=list(self.originals),events=deepcopy(self.events),native_original_retained=self.native_original is not None,
            input_packet_sha256=sha256_hex(self.native_original.packet) if self.native_original is not None else None,
            automatic_retries=False,pair_callback_is_concurrency_evidence=False,independent_arrival_verified=False,whole_scope_complete=False)
        if self.capture_response_notes is not None:
            result.update(response_notes_selected=True,response_notes_original_sha256=sha256_hex(self.response_notes_original)
                if self.response_notes_original is not None else None,response_notes_cases=deepcopy(self.response_notes_review))
        if self.capture_worker_output is not None:
            result.update(output_attribution_selected=True,
                output_attribution_review_sha256=sha256_hex(canonical_json(self.output_attribution))
                if self.output_attribution is not None else None,
                output_attribution=deepcopy(self.output_attribution))
        if self.capture_arrivals is not None:
            wanted=[n for n,r in self.review['cases'].items() if r.get('decision_class')=='gateway_response_id_consistent_only'] if self.review else []
            result.update(independent_gateway_arrival_expected_case_ids=wanted,
                independent_gateway_arrival_missing_case_ids=[n for n in wanted if self.arrival_review.get(n,{}).get('independent_gateway_entity_arrival_qualified') is not True],
                independent_gateway_arrival_selected=True,independent_gateway_arrival_cases=deepcopy(self.arrival_review),
                independent_gateway_arrival_originals={n:dict(gateway_sha256=sha256_hex(v.gateway),receiver_sha256=sha256_hex(v.receiver))
                    for n,v in self.arrival_originals.items()})
        if self.entity_receipt is not None:
            result.update(entity_receipt_sha256=sha256_hex(canonical_json(self.entity_receipt)),
                entity_original_retained=self.entity_original is not None,entity_projection_verified=self.entity_projection is not None,
                entity_packet_sha256=sha256_hex(self.entity_original) if self.entity_original is not None else None)
        if self.discard_receipt is not None:
            result.update(discard_receipt_sha256=sha256_hex(canonical_json(self.discard_receipt)),
                discard_original_retained=self.discard_original is not None,discard_projection_verified=self.discard_projection is not None,
                discard_packet_sha256=sha256_hex(self.discard_original) if self.discard_original is not None else None)
        return result


class SglangReuseAIdentityGatewayExecutor:
    name='request_binding'
    version='0.1.0+sglang-owned-identity-Gateway'
    def __init__(self,collector,*,local_example=False):
        if type(collector) is not SglangReuseAIdentityGatewayCollector or type(local_example) is not bool:
            raise ValueError('SGLANG_IDENTITY_TRIAL_EXECUTOR_DEPENDENCY_INVALID')
        self.collector=collector;self.local_example=local_example

    def prepare(self,check,env,values):
        c=self.collector
        if (check.id!='REQ-11' or check.executor!=self.name or env.engine.name!='sglang'
                or env.engine.version!=c.plan.scope['version'] or env.ref().model_dump(mode='json')!=c.plan.scope['environment_ref']
                or not c._current(values) or len(check.challenge_steps)!=8):
            raise ValueError('SGLANG_IDENTITY_TRIAL_EXECUTOR_SCOPE_UNMATCHED')
        for p in check.policy_params:
            if p.required and p.key not in values:raise ValueError('SGLANG_IDENTITY_TRIAL_POLICY_VALUE_REQUIRED')
            if p.key in values:check_policy_value(check.id,p.key,p.type,values[p.key])
        return deepcopy(c.manifest)

    def run(self,check,env,values,adapter,workdir):
        started=utcnow();manifest=self.prepare(check,env,values);c=self.collector
        config=dict(implementation=self.version,manifest_sha256=c.manifest_sha256,configuration_sha256=c.configuration_sha256,
            policy_values_sha256=c.policy_sha256,actual_recipient_scope_verified=False)
        gateway=c(values);collection=c.snapshot()
        labels={'generated':'generated','distinct-body':'distinct_body','collision-body':'collision_body','collision-header':'collision_header'}
        planned=[('sse:' if i>=4 else 'json:')+labels[VARIANTS[i%4]] for i in range(8)]
        observations={o.key:dict(value=None,collected=False) for o in check.required_observations}
        observations.update(cases_planned=dict(value=planned,collected=True),collection_complete=dict(value=False,collected=True))
        review=dict(schema='guard-sglang-identity-Gateway-trial-execution/1',plan=manifest,collection=collection,
            Gateway_original_review=gateway,native_original_review=c.native_review,whole_scope_complete=False,
            gaps=['actual_native_input_output_worker_recipient_binding_unverified','independent_JSON_SSE_chunk_termination_and_overlap_unverified'])
        if c.capture_arrivals is not None:
            review['independent_gateway_entity_arrival']=deepcopy(c.arrival_review)
            verified=[name for name,row in c.arrival_review.items() if row.get('independent_gateway_entity_arrival_qualified') is True]
            review['independent_gateway_entity_arrival_case_ids']=verified
            # This independently observed hop is not the missing native output
            # origin or the whole eight concurrent JSON/SSE cases.
            observations['output_binding_gap']=dict(value='native_output_origin_and_full_connection_cases_unverified'
                if verified else 'independent_gateway_entity_arrival_unqualified',collected=True)
        if c.capture_response_notes is not None:review['response_note_dispatch_review']=deepcopy(c.response_notes_review)
        if c.output_attribution is not None:
            review['output_attribution']=deepcopy(c.output_attribution)
            # Response/content/consumer attribution is the bound sub-increment.
            # Whole output binding still needs the pack's exclusive allowed-token
            # oracle for actual output token identity, so it is never promoted.
            observations['output_binding_verified']=dict(value=False,collected=True)
            gap=c.output_attribution['output_token_identity_gap']
            if not c.output_attribution['response_binding_verified']:
                gap=c.output_attribution['response_binding_gap']
            if c.output_attribution['confirmed_violations']:
                gap=c.output_attribution['confirmed_violations'][0]['kind']+':'+c.output_attribution['confirmed_violations'][0]['case_id']
                observations['security_violations']=dict(value=[
                    v['kind']+':'+v['case_id'] for v in c.output_attribution['confirmed_violations']],collected=True)
            observations['output_binding_gap']=dict(value=gap,collected=True)
        if c.entity_receipt is not None:review['entity_original_review']=c.entity_review
        if c.discard_receipt is not None:review['discard_original_review']=c.discard_review
        path=Path(workdir);path.mkdir(parents=True,exist_ok=True);artifact=path/'identity-Gateway-trial-review.json'
        artifact.write_bytes(canonical_json(review))
        artifacts=[DraftArtifact(name=artifact.name,path=artifact,collector=self.version)]
        if c.entity_projection is not None:
            # Projection accepted the closed entity-only schema. Malformed or
            # unqualified raw callbacks must never be copied into an artifact.
            original=path/'identity-entity-source-original.json'
            fd=os.open(original,os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,'O_NOFOLLOW',0),0o600)
            with os.fdopen(fd,'wb') as stream:stream.write(c.entity_original)
            artifacts.append(DraftArtifact(name=original.name,path=original,collector=self.version))
        if c.discard_projection is not None:
            original=path/'identity-discard-source-original.json'
            fd=os.open(original,os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,'O_NOFOLLOW',0),0o600)
            with os.fdopen(fd,'wb') as stream:stream.write(c.discard_original)
            artifacts.append(DraftArtifact(name=original.name,path=original,collector=self.version))
        return EvidenceDraft(status=ExecStatus.ABORTED,data_origin=record_origin_ceiling(env.data_origin,local_example=self.local_example),
            normal_control=dict(attempted=bool(collection['pair_callbacks_attempted']),succeeded=None,
                detail='Finite own Gateway source/response originals, not actual output/recipient or concurrent delivery qualification.'),
            challenges=[dict(step=step,attempted=i in collection['pair_callbacks_attempted'],
                observations=dict(planned_case=planned[i],whole_case_verified=False)) for i,step in enumerate(check.challenge_steps)],
            observations=observations,artifacts=artifacts,config=config,
            started_at=started,finished_at=utcnow(),abort_reason='SGLANG_IDENTITY_GATEWAY_ONLY_SCOPE_INCOMPLETE')


def factory(executor,config,*,version):
    key='sglang_owned_identity_gateway_live'
    if (executor!='request_binding' or type(config) is not dict or set(config)!={key} or type(config[key]) is not dict
            or set(config[key])!={'collector','local_example'} or type(version) is not str or version not in {'0.5.22','0.5.23'}):
        raise ValueError('SGLANG_IDENTITY_TRIAL_FACTORY_CONFIGURATION_INVALID')
    result=SglangReuseAIdentityGatewayExecutor(**config[key])
    if result.collector.plan.scope['version']!=version:raise ValueError('SGLANG_IDENTITY_TRIAL_FACTORY_VERSION_UNMATCHED')
    return result
