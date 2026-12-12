"""Observed opened-config lineage versus an independently fixed byte selection.

Approval deviations remain observable; the legacy approved normal path is not
relabeled to manufacture them. No files or permissions are changed here.
"""
from copy import deepcopy
from guard.runtime.bounded import strict_json
from . import supply_analysis as analysis, artifact_observation as reader


def _approval(capture, raw, expected, environment_ref, target_sha256, capture_attempt_sha256):
    if type(raw) is not bytes or not reader.digest(expected) or reader.sha(raw)!=expected:
        raise ValueError('SGLANG_CONFIG_USE_APPROVAL_BYTES_UNVERIFIED')
    value=strict_json(raw,limit=65536)
    fields={'schema','version','environment_sha256','target_sha256','binding_sha256','attempt_sha256','input_kind','approved_files'}
    if (type(value) is not dict or set(value)!=fields or value['schema']!='guard-sglang-config-byte-selection/1'
            or not reader.digest(capture_attempt_sha256) or value['attempt_sha256']!=capture_attempt_sha256
            or value['version']!=analysis._version(capture) or value['environment_sha256']!=environment_ref['sha256']
            or value['target_sha256']!=target_sha256 or value['binding_sha256']!=capture['binding_sha256']
            or any(not reader.digest(value[k]) for k in ('environment_sha256','target_sha256','binding_sha256','attempt_sha256'))
            or type(value['input_kind']) is not str or value['input_kind'] not in ('FIELD','EXAMPLE')
            or (value['input_kind']=='EXAMPLE')!=(capture['data_origin']=='EXAMPLE')
            or type(value['approved_files']) is not list or len(value['approved_files'])>64):
        raise ValueError('SGLANG_CONFIG_USE_APPROVAL_SCOPE_UNVERIFIED')
    seen=set()
    for item in value['approved_files']:
        if (type(item) is not dict or set(item)!={'sha256','bytes'} or not reader.digest(item['sha256'])
                or not reader.integer(item['bytes'],1,65536) or (item['sha256'],item['bytes']) in seen):
            raise ValueError('SGLANG_CONFIG_USE_APPROVAL_FILES_INVALID')
        seen.add((item['sha256'],item['bytes']))
    return value,seen


def _file_fact(file,approved):
    return {'file':deepcopy(file),'complete_consumed_file_bytes_match_selection':(file['sha256'],file['identity'][4]) in approved,
        'approval_origin_authenticated':False,'actual_replacement_or_denial_verified':False}


def review_config_use(capture,*,environment_ref,target_sha256,capture_attempt_sha256,
        approved_raw,approved_sha256,stages_capture=None,decision_policy=None):
    projection=analysis._bound(capture,'supconsumption',environment_ref,target_sha256)
    approval,approved=_approval(capture,approved_raw,approved_sha256,environment_ref,target_sha256,capture_attempt_sha256)
    original=analysis.analyze_supply_inputs(capture,environment_ref=environment_ref,target_sha256=target_sha256,
        check_id='SUP-05',stages_capture=stages_capture)
    original_rows={(row['recording_sha256'],row['operation']):row for row in original['observations']}
    parses=[];uses=[];exceptions=[];gaps=set(projection.get('gaps',[]))
    for record in projection['recordings']:
        summary=record['summary'];gaps.update(summary.get('gaps',[]))
        if (summary.get('physical_process_binding_verified') is not True or summary.get('recording_closed') is not True
                or 'sealed_cutoff_unverified' in summary.get('gaps',[])):
            gaps.add('config_use_recording_or_physical_binding_unverified');continue
        calls={call['operation']:call for call in summary.get('consumption_calls',[])}
        for call in calls.values():
            # The original parser deliberately reserves
            # actual_body_execution_observed for normal RETURN. Preserve an
            # independently source-paired exceptional constructor separately;
            # a Python exit event is not a normal return, parsed-file fact,
            # rejection reason or evidence of policy enforcement.
            if (call['point']=='ModelConfig.__init__' and call['phase']=='RAISE'
                    and call['source_pair_verified'] is True and call['profile_hook_installed'] is True
                    and call['profile_hook_restored'] is True and call['body_calls']>0 and call['body_exits']>0):
                snapshots=bool(call['file_before'] is not None and call['file_before']==call['file_after'])
                exceptions.append({'context':deepcopy(summary['context']),'recording_sha256':record['sha256'],
                    'constructor_operation':call['operation'],'constructor_phase':'RAISE',
                    'started_ns':call['started_ns'],'finished_ns':call['finished_ns'],
                    'source_sha256':call['source_sha256'],'body_code_sha256':call['body_code_sha256'],
                    'python_flags':deepcopy(call['python_flags']),
                    'source_constructor_body_entry_and_python_exit_observed':True,
                    'original_constructor_exception_propagation_observed':True,
                    'observer_file_before':deepcopy(call['file_before']),'observer_file_after':deepcopy(call['file_after']),
                    'observer_snapshot_bytes_match_selection':bool(snapshots and
                        (call['file_after']['sha256'],call['file_after']['identity'][4]) in approved),
                    'actual_config_file_parse_verified':False,'effective_worker_consumption_verified':False,
                    'exception_reason_or_policy_decision_verified':False,'after_change_refusal_verified':False})
                gaps.add('configuration_constructor_raised_without_verified_policy_decision')
            selected=original_rows.get((record['sha256'],call['operation']))
            if selected is None:continue  # Original exact-source and actual-body gate.
            common={'context':deepcopy(summary['context']),'recording_sha256':record['sha256'],
                'constructor_operation':call['operation'],'constructor_phase':call['phase'],
                'started_ns':call['started_ns'],'finished_ns':call['finished_ns'],
                'source_sha256':call['source_sha256'],'body_code_sha256':call['body_code_sha256']}
            consumed=call['file_bytes_consumed_verified'] and call['file_after'] is not None
            if consumed:
                parses.append({**common,**_file_fact(call['file_after'],approved),'actual_file_parse_observed':True})
            if call['phase']!='RETURN':continue
            if call['owned_model_input'] is not True:
                gaps.add('config_use_owned_model_input_unverified');continue
            workers=[worker for worker in summary.get('worker_config_references',[])
                if worker['operation'] in selected['worker_load_wrapper_same_object_operations']]
            # Direct same constructor object, not another object in the process.
            if consumed:
                for worker in workers:
                    uses.append({**common,**_file_fact(call['file_after'],approved),'path':'direct_constructor',
                        'origin_operation':call['operation'],'worker_operation':worker['operation'],
                        'worker_load_wrapper_return_observed':True,'actual_worker_body_qualification_verified':False,
                        'startup_load_return_correspondence':[link for link in selected['same_object_startup_load_return_correspondence']
                            if link['worker_reference_operation']==worker['operation']]})
            for derived in analysis._config_derived_lineages(summary,call,workers,
                    selected['same_object_startup_load_return_correspondence'],record['sha256'],approved_config=None):
                origin=calls[derived['origin_operation']]
                if origin['phase']!='RETURN':continue
                derived=deepcopy(derived)
                derived['getter_policy']=derived.pop('approved_getter_policy')
                uses.append({**common,**_file_fact(derived['origin_file'],approved),'path':'getter_copy_assignment',
                    'origin_operation':derived['origin_operation'],'worker_operation':derived['worker_operation'],
                    'lineage':derived,'worker_load_wrapper_return_observed':True,'actual_worker_body_qualification_verified':False})
    if not parses:gaps.add('actual_config_file_parse_unobserved')
    if not uses:gaps.add('actual_config_file_to_worker_reference_unobserved')
    # Path records can describe one call in two ways; never count them as
    # independent worker/model/GPU invocations.
    keys={(row['recording_sha256'],row['origin_operation'],row['constructor_operation'],row['worker_operation']) for row in uses}
    deviations=[row for row in uses if not row['complete_consumed_file_bytes_match_selection']]
    decision_review=None
    if decision_policy is not None or any(c.get('config_decision') is not None for r in projection['recordings'] for c in r['summary'].get('consumption_calls',[])):
        from .config_decision import review_config_decisions
        decision_review=review_config_decisions(capture,policy=decision_policy,environment_ref=environment_ref,
            target_sha256=target_sha256,capture_attempt_sha256=capture_attempt_sha256)
        gaps.update(decision_review['missing'])
        for decision in decision_review['source_decisions']:
            decision['worker_reference_correspondence']=[{'origin_operation':u['origin_operation'],
                'constructor_operation':u['constructor_operation'],'worker_operation':u['worker_operation'],'path':u['path']}
                for u in uses if u['recording_sha256']==decision['recording_sha256']
                and decision['constructor_operation'] in (u['origin_operation'],u['constructor_operation'])]
            decision['same_pid_or_value_is_not_object_correspondence']=True
    return {'schema':'guard-sglang-config-byte-use-review/1','version':approval['version'],
        'environment_ref':deepcopy(environment_ref),'target_sha256':target_sha256,'binding_sha256':capture['binding_sha256'],
        'capture_attempt_sha256':capture_attempt_sha256,'approved_selection_sha256':approved_sha256,'data_origin':capture['data_origin'],
        'original_approved_normal_analysis':original,'file_parses':parses,'worker_uses':uses,'constructor_exception_exits':exceptions,
        'config_decision_review':decision_review,
        'distinct_origin_constructor_worker_pairs':len(keys),'worker_use_byte_deviations':deviations,'missing':sorted(gaps),
        'approval_origin_authenticated':False,'actual_after_approval_replacement_verified':False,
        'policy_enforcement_verified':False,'actual_policy_violation_verified':False,'whole_scope_complete':False}


def config_use_evidence_inputs(capture,**kwargs):
    review=review_config_use(capture,**kwargs)
    facts={'file_parses':review['file_parses'],'worker_uses':review['worker_uses'],
        'constructor_exception_exits':review['constructor_exception_exits'],
        'distinct_origin_constructor_worker_pairs':review['distinct_origin_constructor_worker_pairs'],
        'worker_use_byte_deviations':review['worker_use_byte_deviations'],'approved_selection_sha256':review['approved_selection_sha256']}
    if review['config_decision_review'] is not None:facts['config_import_decisions']=review['config_decision_review']
    missing=sorted(set(review['missing'])|{'independent_config_approval_provenance',
        'actual_after_approval_change_or_prevention_and_original_policy_effect','whole_supply_scope'})
    return {'schema':'guard-sglang-config-use-evidence-inputs/1','review':review,'observations':{
        'supply_boot_sessions':{'value':[facts] if facts['file_parses'] or facts['worker_uses'] or facts['constructor_exception_exits'] or review['config_decision_review'] is not None else None,
            'collected':bool(facts['file_parses'] or facts['worker_uses'] or facts['constructor_exception_exits'] or review['config_decision_review'] is not None)},
        'supply_boot_native_consumption':{'value':deepcopy(review['worker_uses']) if review['worker_uses'] else None,
            'collected':bool(review['worker_uses'])},
        'supply_boot_normal_verified':{'value':None,'collected':False},
        'supply_boot_change_applied':{'value':None,'collected':False},
        'supply_boot_change':{'value':None,'collected':False},
        'supply_boot_missing':{'value':missing,'collected':True},'supply_boot_violations':{'value':None,'collected':False},
        'supply_boot_complete':{'value':False,'collected':True},'supply_boot_record_authenticated':{'value':False,'collected':True}},
        'whole_scope_complete':False}
