"""Replay an existing Guard predicate projection, never original log values.

The original strict grammar, marker/field protection and analyzer are reused.
Projection agreement is not raw-log replay, actual source authorization or a
new engine verdict. The sealed EVD/RES/RPT and policy remain unchanged.
"""
from guard.models import Kind,sha256_hex
from guard.runtime.bounded import strict_json
from guard.executors.log_projection import MAX_ARTIFACT_BYTES,PROFILE,PUBLIC_MARKERS,validate_projection
from guard.executors.log_analysis_contract import STRICT_JSON_PROFILE,analyze_log_captures
from .trial_scope import _scope
from .field_originals import _original,_report_graph,_reader_for_report,_result_for_report,original_functional_verdict
from .log_source_projection import SGLANG_PROFILE,validate_source_projection


def review_saved_log_projection(store,evidence_ref,*,original_name='log_samples.json'):
    if evidence_ref.kind!=Kind.EVD:raise ValueError('C_SAVED_LOG_READER_EVD_REQUIRED')
    evidence=store.resolve(evidence_ref);store.validate_object(evidence)
    plan=store.resolve(evidence.plan);env=store.resolve(evidence.environment);policy=store.resolve(plan.inputs.policy);_scope(env)
    if (evidence.check_id!='OBS-03' or not plan.item('OBS-03').selected or evidence.environment not in plan.inputs.environments
            or evidence.execution.attempt_id is None):raise ValueError('C_SAVED_LOG_READER_SCOPE_CHANGED')
    raw,artifact=_original(store,evidence,original_name,MAX_ARTIFACT_BYTES)
    document=strict_json(raw,limit=MAX_ARTIFACT_BYTES)
    if (type(document) is not dict or set(document)!={'capture','encoding','redaction'}
            or document['redaction'] not in {PROFILE,SGLANG_PROFILE} or document['encoding']!='UTF-8 predicate projection; original values omitted'
            or type(document['capture']) is not dict or document['capture'].get('schema')!='guard-log-analysis-capture/4'):
        raise ValueError('C_SAVED_LOG_PROJECTION_PROFILE_UNSUPPORTED')
    sample=document['capture'];values=policy.values.get('OBS-03')
    if not isinstance(values,dict) or sample.get('policy_values')!=values:raise ValueError('C_SAVED_LOG_POLICY_CHANGED')
    if sample.get('projection_profile')!=document['redaction']:raise ValueError('C_SAVED_LOG_PROJECTION_PROFILE_UNSUPPORTED')
    validate_source_projection(sample,values)
    replayed=analyze_log_captures(sample['captures'],values,PUBLIC_MARKERS,sample['correlation'],
        initial_gaps=sample['initial_gaps'],profile=STRICT_JSON_PROFILE)
    if sample['analysis']!=replayed or sample['coverage_gaps']!=replayed['log_coverage_gaps']:
        raise ValueError('C_SAVED_LOG_ANALYSIS_CHANGED')
    expected={**replayed,'functional_probe_results':sample['controls']}
    missing=[]
    for key,value in expected.items():
        observation=evidence.observations.get(key)
        if observation is None or not observation.collected:missing.append(key)
        elif observation.value!=value:raise ValueError('C_SAVED_LOG_OBSERVATION_CHANGED')
    return {'schema':'guard-sglang-saved-log-projection-review/1','version':env.engine.version,
        'reader_evidence_ref':evidence.ref().model_dump(mode='json'),'plan_ref':plan.ref().model_dump(mode='json'),
        'environment_ref':env.ref().model_dump(mode='json'),'policy_ref':policy.ref().model_dump(mode='json'),
        'evidence_data_origin':evidence.data_origin.value,'policy_reported_status':policy.status.value,
        'policy_reported_data_origin':policy.data_origin.value,'analysis_scope':'saved protected projection only',
        'side':evidence.side.value,'attempt_id':evidence.execution.attempt_id,
        'original':{'name':artifact.name,'sha256':sha256_hex(raw),'bytes':len(raw)},
        'projection_profile':document['redaction'],'analysis_profile':STRICT_JSON_PROFILE,'analysis':replayed,
        'projection_grammar_verified':True,'projection_analysis_recomputed':True,
        'original_collected_observations_agree':not missing,'original_uncollected_observations':sorted(missing),
        'raw_log_values_returned':False,'raw_source_replayed':False,'actual_source_authority_verified':False,
        'independent_clock_verified':False,'runtime_policy_binding_verified':False,
        'current_engine_violation_confirmed':False,'whole_check_verified':False}


def review_saved_log_report(store,report_ref,reader_evd_ref,*,original_name='log_samples.json'):
    report,plan,result_rows=_report_graph(store,report_ref)
    evidence=_reader_for_report(store,report,plan,reader_evd_ref)
    result=_result_for_report(report,result_rows,evidence)
    review=review_saved_log_projection(store,reader_evd_ref,original_name=original_name)
    return {'schema':'guard-sglang-saved-log-report-supplement/1','source_report_ref':report.ref().model_dump(mode='json'),
        'original_result_ref':result.ref().model_dump(mode='json'),'original_security_verdict':result.verdicts.security.value,
        'original_functional_verdict':original_functional_verdict(result),
        'original_security_failure_tags':[t.value for t in result.security_failure_tags],
        'projection_review':review,'original_objects_and_verdicts_unchanged':True,
        'official_report':False,'current_engine_violation_confirmed':False,'whole_check_verified':False}


def recipe_files():
    from pathlib import Path
    from guard.executors import log_projection,log_analysis_contract
    from . import field_originals,log_source_projection
    return field_originals.recipe_files()|{Path(__file__),Path(log_source_projection.__file__),Path(log_projection.__file__),Path(log_analysis_contract.__file__)}
