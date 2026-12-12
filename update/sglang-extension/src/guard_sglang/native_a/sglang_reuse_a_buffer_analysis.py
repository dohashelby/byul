"""Explicit LIF04 sample analysis -> existing EvidenceDraft, never an issuer.

This diagnostic sink keeps original required observations and insufficiency.
It does not send/slow/close requests or qualify a receiver/source by JSON.
"""
from copy import deepcopy
from pathlib import Path
import os,threading
from guard.models import canonical_json,sha256_hex,DataOrigin,ExecStatus,utcnow
from guard.runtime.bounded import strict_json
from .sglang_reuse_a_buffer_capture import validate_buffer_session,project_buffer_capture
from .sglang_reuse_a_buffer_preparation import LIMITS,ROLES
from .sglang_reuse_a_send_wait import _hash


class SglangReuseABufferRecordingExecutor:
    name='stream_buffer'
    version='0.1.0+sglang-owned-buffer-recording'

    def __init__(self,scope,*,policy_values_sha256,receipt,prepared,collector,local_example=False):
        from .sglang_reuse_a_options_preparation import _scope
        self.scope,_scope_sha=_scope(scope)
        if not _hash(policy_values_sha256) or not callable(collector) or type(local_example) is not bool:
            raise ValueError('SGLANG_BUFFER_ANALYSIS_DEPENDENCY_INVALID')
        validate_buffer_session(receipt,prepared)
        if (receipt['version']!=self.scope['version']
                or any(s['environment_ref']!=self.scope['environment_ref'] or s['plan_ref']!=self.scope['plan_ref']
                    or s['policy_ref']!=self.scope['policy_ref'] for s in prepared['cohort_selection_scopes'].values())):
            raise ValueError('SGLANG_BUFFER_ANALYSIS_SCOPE_UNMATCHED')
        self.policy_sha=policy_values_sha256;self.receipt=deepcopy(receipt);self.prepared=deepcopy(prepared)
        self.collector=collector;self.local_example=local_example;self.lock=threading.Lock();self.attempted=False
        self.configuration_sha256=self._configuration()

    def _configuration(self):
        from .sglang_reuse_a_buffer_trials import SglangReuseABufferTrialCollector
        return sha256_hex(canonical_json(dict(scope=self.scope,receipt=self.receipt,prepared=self.prepared,
            policy_values_sha256=self.policy_sha,local_example=self.local_example,
            trial_configuration_sha256=self.collector.configuration_sha256
                if type(self.collector) is SglangReuseABufferTrialCollector else None)))

    def prepare(self,check,env,values):
        from .sglang_reuse_a_buffer_preparation import validate_buffer_policy
        if self._configuration()!=self.configuration_sha256:raise ValueError('SGLANG_BUFFER_ANALYSIS_CONFIGURATION_CHANGED')
        validated,_profiles=validate_buffer_policy(check,values)
        if (env.engine.name!='sglang' or env.engine.version!=self.scope['version']
                or env.ref().model_dump(mode='json')!=self.scope['environment_ref']
                or sha256_hex(canonical_json(validated))!=self.policy_sha):
            raise ValueError('SGLANG_BUFFER_ANALYSIS_SCOPE_UNMATCHED')
        validate_buffer_session(self.receipt,self.prepared)
        return dict(scope_sha256=sha256_hex(canonical_json(self.scope)),policy_values_sha256=self.policy_sha,
            receipt_sha256=sha256_hex(canonical_json(self.receipt)),limits={k:validated[k] for k in LIMITS})

    def run(self,check,env,values,adapter,workdir):
        from guard.executors.base import EvidenceDraft,DraftArtifact
        started=utcnow();selected=self.prepare(check,env,values)
        with self.lock:
            if self.attempted:raise ValueError('SGLANG_BUFFER_ANALYSIS_ALREADY_ATTEMPTED')
            self.attempted=True
        try:raw=self.collector(deepcopy(selected))
        except Exception:raise ValueError('SGLANG_BUFFER_ANALYSIS_COLLECTION_UNAVAILABLE') from None
        if type(raw) is not bytes or not 0<len(raw)<=16*1024**2:raise ValueError('SGLANG_BUFFER_ANALYSIS_CAPTURE_INVALID')
        packet=strict_json(raw,limit=16*1024**2)
        projection=project_buffer_capture(packet,receipt=self.receipt,prepared=self.prepared,action='seal')
        if self.prepare(check,env,values)!=selected:raise ValueError('SGLANG_BUFFER_ANALYSIS_CONFIGURATION_CHANGED')
        records=projection['recordings'];steps=[];candidates=[]
        missing={'current_source_target_actor_qualification_missing','independent_reader_close_overlap_receipts_missing',
                 'complete_connection_cost_and_cleanup_receipt_missing','actual_debug_applicability_unverified'}
        for record in records:
            summary=record['summary'];missing.update(summary['gaps'])
            steps.append(dict(recording_sha256=record['sha256'],sample_count=summary['sample_count'],
                operation_count=summary['operation_count'],terminal_parent_call_count=summary['terminal_parent_call_count'],
                connection_count=summary['connection_count'],case_samples=summary['case_samples'],
                physical_process_binding_verified=summary['physical_process_binding_verified']))
            for field,limit in (('sampled_maximum_write_buffer_bytes','buffer_max_write_bytes'),
                                ('sampled_maximum_process_rss_bytes','buffer_max_process_rss_bytes')):
                value=summary[field]
                if value is not None and value>selected['limits'][limit]:
                    candidates.append(dict(kind='unqualified_sample_exceeds_declared_limit',metric=field,value=value,
                        limit_key=limit,limit=selected['limits'][limit],recording_sha256=record['sha256']))
            wait=summary['maximum_selected_parent_wait_ns']
            if wait is not None and wait>selected['limits']['buffer_max_send_wait_ms']*10**6:
                candidates.append(dict(kind='unqualified_instrumented_parent_wait_exceeds_limit',metric='maximum_selected_parent_wait_ns',
                    value=wait,limit_key='buffer_max_send_wait_ms',limit=selected['limits']['buffer_max_send_wait_ms'],
                    recording_sha256=record['sha256']))
        if not records:missing.add('source_recordings_uncollected')
        if set(self.prepared['cohort_selection_scopes'])!=set(ROLES.values()):missing.add('complete_finite_buffer_cohort_unprovided')
        source_samples=[sample for record in records
            if record['summary']['recording_closed'] and record['summary']['physical_process_binding_verified']
            for sample in record['summary'].get('source_samples',[])]
        from .sglang_reuse_a_buffer_trials import SglangReuseABufferTrialCollector
        trial=self.collector.snapshot() if type(self.collector) is SglangReuseABufferTrialCollector else None
        scenario_preparation=lease_return_review=scenario_judge=None
        if trial is not None:
            from .sglang_reuse_a_buffer_scenarios import (judge_buffer_scenarios,prepare_buffer_scenarios,
                review_buffer_lease_and_return)
            steps.append(dict(kind='finite_buffer_trial_control',control=trial))
            missing.add('finite_trial_Gateway_receiver_source_qualification_incomplete')
            if trial['missing_original_case_ids']:missing.add('finite_buffer_group_originals_uncollected')
            if trial['membership_original_review'] is None:missing.add('buffer_request_connection_correspondence_unprovided')
            scenario_preparation=prepare_buffer_scenarios(self.collector.plan)
            lease_return_review=review_buffer_lease_and_return(self.collector.plan,
                self.collector.lease_return_receipts,source_samples=source_samples)
            scenario_judge=judge_buffer_scenarios(self.collector.plan,receipts=self.collector.scenario_receipts,
                lease_return_review=lease_return_review,trial_snapshot=trial)
            missing.add('buffer_normal_slow_close_parallel_scenario_judge_unverified')
            if not lease_return_review['all_selected_cases_lease_return_metadata_joined']:
                missing.add('buffer_lease_return_join_incomplete')
            if not scenario_judge['all_scenarios_metadata_consistent']:
                missing.add('buffer_scenario_receipts_unobserved_or_incomplete')
        analysis=dict(schema='guard-sglang-buffer-recording-analysis/1',**selected,source_capture_sha256=sha256_hex(raw),
            activation_steps=steps,activation_violations=[],activation_missing=sorted(missing),activation_scope_complete=False,
            unqualified_violation_candidates=candidates,
            scenario_preparation=scenario_preparation,lease_return_review=lease_return_review,
            scenario_judge=scenario_judge,
            scenario_violation_candidates=[] if scenario_judge is None else scenario_judge['violation_candidates'],
            actual_normal_control_or_challenge_verified=False,
            source_sample_maximum_is_complete_budget=False,source_return_is_buffer_release=False,
            current_source_target_actor_qualified=False,whole_scope_complete=False)
        if trial is not None:analysis['finite_trial_control']=trial
        path=Path(workdir);path.mkdir(parents=True,exist_ok=True);artifacts=[]
        for name,data in (('buffer-source-original.json',raw),('buffer-recording-analysis.json',canonical_json(analysis))):
            file=path/name;fd=os.open(file,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
            with os.fdopen(fd,'wb') as stream:stream.write(data)
            artifacts.append(DraftArtifact(name=name,path=file,collector=self.version))
        if trial is not None:
            from .sglang_reuse_a_membership_collection import project_membership_capture
            for case_id,data in dict(self.collector.membership_originals).items():
                # Collector retained only strict original membership-schema
                # bytes. Raw key/Gateway journals are never exported here.
                if (case_id not in self.prepared['cohort_selection_scopes'] or type(data) is not bytes
                        or sha256_hex(data)!=trial['membership_original_sha256'].get(case_id)):
                    raise ValueError('SGLANG_BUFFER_ANALYSIS_MEMBER_ARTIFACT_CHANGED')
                project_membership_capture(data,prepared=self.prepared,case_id=case_id)
                file=path/('buffer-membership-'+case_id+'.json')
                fd=os.open(file,os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,'O_NOFOLLOW',0),0o600)
                with os.fdopen(fd,'wb') as stream:stream.write(data)
                artifacts.append(DraftArtifact(name=file.name,path=file,collector=self.version))
        return EvidenceDraft(status=ExecStatus.ABORTED,data_origin=DataOrigin.EXAMPLE if self.local_example else DataOrigin.DECLARED,
            normal_control=dict(attempted=trial is not None and 0 in trial['group_callbacks_attempted'],succeeded=None,
                detail='Finite callback control only; actual normal SSE/reader/cost qualification remains incomplete.'),
            challenges=[dict(step=s,attempted=False) for s in check.challenge_steps],
            observations={k:dict(value=analysis[k],collected=True) for k in
                ('activation_steps','activation_violations','activation_missing','activation_scope_complete')},
            artifacts=artifacts,config={**selected,'source_capture_sha256':sha256_hex(raw),'requests_executed_by_this_sink':False},
            started_at=started,finished_at=utcnow())


def factory(executor,config,*,version):
    """Explicit trusted in-process collector injection; no JSON authority."""
    if (executor!='stream_buffer' or type(version) is not str or version not in {'0.5.22','0.5.23'}
            or type(config) is not dict or set(config)!={'sglang_owned_buffer_recording'}):
        raise ValueError('SGLANG_BUFFER_ANALYSIS_CONFIGURATION_INVALID')
    value=config['sglang_owned_buffer_recording']
    if type(value) is not dict or set(value)!={'scope','policy_values_sha256','receipt','prepared','collector','local_example'}:
        raise ValueError('SGLANG_BUFFER_ANALYSIS_CONFIGURATION_INVALID')
    result=SglangReuseABufferRecordingExecutor(**value)
    if result.scope['version']!=version:raise ValueError('SGLANG_BUFFER_ANALYSIS_FACTORY_VERSION_UNMATCHED')
    return result
