"""Resolve structured field originals on the unchanged Guard object graph.

Attachment integrity and exact graph membership are technical facts, not
producer/reader authority, an independent clock or current policy enforcement.
No object, field policy, result or report is modified by this module.
"""
from guard.models import Kind,Ref,canonical_json,sha256_hex
from guard.store.integrity import verify_attachment
from .field_scope import review_field_original


FUNCTIONAL_NOT_OBSERVED = 'NOT_OBSERVED'


def original_functional_verdict(result):
    """Project the stored functional axis without inventing a verdict.

    binary-v2 results judge only the security axis and store ``functional=None``.
    Keep that absence explicit; never turn it into PASS or UNKNOWN.
    """
    verdict = result.verdicts.functional
    return FUNCTIONAL_NOT_OBSERVED if verdict is None else verdict.value


def _original(store,evidence,name,limit):
    if type(name) is not str or not 0<len(name)<=192:raise ValueError('C_BOUND_FIELD_ORIGINAL_NAME_REQUIRED')
    selected=[a for a in evidence.artifacts if a.name==name]
    if len(selected)!=1:raise ValueError('C_BOUND_FIELD_ORIGINAL_NOT_UNIQUE')
    artifact=selected[0]
    if type(artifact.bytes) is not int or not 0<artifact.bytes<=limit:raise ValueError('C_BOUND_FIELD_ORIGINAL_CHANGED_OR_BOUND')
    verify_attachment(store.root,artifact)
    with (store.root/artifact.path).open('rb') as stream:raw=stream.read(limit+1)
    if not 0<len(raw)<=limit or len(raw)!=artifact.bytes or sha256_hex(raw)!=artifact.sha256:
        raise ValueError('C_BOUND_FIELD_ORIGINAL_CHANGED_OR_BOUND')
    return raw,artifact


def review_bound_field_original(store,evidence_ref,*,original_name,source_original_name,check_id,branch,context):
    if evidence_ref.kind!=Kind.EVD:raise ValueError('C_BOUND_FIELD_READER_EVD_REQUIRED')
    evidence=store.resolve(evidence_ref);store.validate_object(evidence)
    plan=store.resolve(evidence.plan);policy=store.resolve(plan.inputs.policy);env=store.resolve(evidence.environment)
    if (check_id not in {'OBS-03','REQ-13'} or evidence.check_id!=check_id or not plan.item(check_id).selected
            or evidence.environment not in plan.inputs.environments or type(context) is not dict
            or context.get('reader_evd_ref')!=evidence.ref().model_dump(mode='json')
            or context.get('environment_ref')!=env.ref().model_dump(mode='json')
            or context.get('plan_sha256')!=plan.content_sha256 or evidence.execution.attempt_id is None
            or context.get('attempt')!=evidence.execution.attempt_id):
        raise ValueError('C_BOUND_FIELD_READER_SCOPE_CHANGED')
    raw,original=_original(store,evidence,original_name,128*1024)
    _,source=_original(store,evidence,source_original_name,2*1024**2)
    if original_name==source_original_name or context.get('source_code_sha256')!=source.sha256:
        raise ValueError('C_BOUND_FIELD_SOURCE_ORIGINAL_CHANGED')
    reviewed=review_field_original(raw,env=env,policy=policy,check_id=check_id,branch=branch,context=context)
    return {'schema':'guard-sglang-bound-field-original-review/1','reader_evidence_ref':evidence.ref().model_dump(mode='json'),
        'plan_ref':plan.ref().model_dump(mode='json'),'policy_ref':policy.ref().model_dump(mode='json'),
        'environment_ref':env.ref().model_dump(mode='json'),'side':evidence.side.value,'attempt_id':evidence.execution.attempt_id,
        'original':{'name':original.name,'sha256':original.sha256,'bytes':original.bytes},
        'captured_source_original':{'name':source.name,'sha256':source.sha256,'bytes':source.bytes},
        'attachment_integrity_verified':True,'same_reader_plan_environment_attempt_verified':True,
        'context_sha256':sha256_hex(canonical_json(context)),'field_review':reviewed,
        'target_and_event_source_binding_verified':False,'captured_code_execution_verified':False,
        'independent_reader_authority_verified':False,'independent_clock_verified':False,
        'actual_current_runtime_policy_verified':False,'current_engine_violation_confirmed':False,'whole_check_verified':False}


def _report_graph(store,report_ref):
    if report_ref.kind!=Kind.RPT:raise ValueError('C_BOUND_FIELD_REPORT_INPUT_REQUIRED')
    report=store.resolve(report_ref);store.validate_object(report)
    plans=[r for r in report.inputs_manifest if r.kind==Kind.PLAN]
    if len(plans)!=1:raise ValueError('C_BOUND_FIELD_REPORT_PLAN_NOT_UNIQUE')
    plan=store.resolve(plans[0])
    result_rows=[store.resolve(r) for r in report.inputs_manifest if r.kind==Kind.RES]
    return report,plan,result_rows


def _reader_for_report(store,report,plan,reference):
    if reference.kind!=Kind.EVD or reference not in report.inputs_manifest:raise ValueError('C_BOUND_FIELD_READER_OUTSIDE_REPORT')
    evidence=store.resolve(reference)
    if evidence.plan!=plan.ref() or evidence.execution.attempt_id!=report.execution_attempt_id:
        raise ValueError('C_BOUND_FIELD_REPORT_ATTEMPT_CHANGED')
    return evidence


def report_side_projection(report, result, evidence):
    from guard.core.report import _side

    # A stored report declares its own projection version. In the older
    # report model, the security version is the only mode indicator.
    mode = getattr(report, "verdict_version", None)
    if mode is not None:
        return _side(result, evidence, verdict_mode=mode)
    return _side(result, evidence, binary_security=report.security_verdict_version is not None)


def _result_for_report(report,result_rows,evidence):
    results=[result for result in result_rows if result.evidence==evidence.ref()]
    if len(results)!=1:raise ValueError('C_BOUND_FIELD_REPORT_RESULT_NOT_UNIQUE')
    result=results[0]
    row=next((r for r in report.by_check if r.check_id==evidence.check_id),None)
    shown=getattr(row,evidence.side.value,None) if row is not None else None
    if result.as_of!=report.as_of or shown!=report_side_projection(report,result,evidence):
        raise ValueError('C_BOUND_FIELD_REPORT_PROJECTION_CHANGED')
    return result


def review_field_report(store,report_ref,inputs):
    """Re-read only originals in this exact RPT/RES/EVD attempt, no republish."""
    if report_ref.kind!=Kind.RPT or type(inputs) is not list or len(inputs)>256:
        raise ValueError('C_BOUND_FIELD_REPORT_INPUT_REQUIRED')
    report,plan,result_rows=_report_graph(store,report_ref)
    # Use exact Ref equality instead of labels or inferred source filenames.
    rows=[];seen=set()
    for item in inputs:
        fields={'reader_evd_ref','original_name','source_original_name','check_id','branch','context'}
        if type(item) is not dict or set(item)!=fields:raise ValueError('C_BOUND_FIELD_REPORT_INPUT_REQUIRED')
        reference=Ref.model_validate(item['reader_evd_ref'])
        evidence=_reader_for_report(store,report,plan,reference)
        identity=(reference.id,reference.revision,reference.sha256,item['original_name'])
        if identity in seen:raise ValueError('C_BOUND_FIELD_REPORT_ORIGINAL_DUPLICATED')
        seen.add(identity)
        result=_result_for_report(report,result_rows,evidence)
        review=review_bound_field_original(store,reference,**{k:v for k,v in item.items() if k!='reader_evd_ref'})
        rows.append({**review,'original_result_ref':result.ref().model_dump(mode='json'),
            'original_security_verdict':result.verdicts.security.value,'original_functional_verdict':original_functional_verdict(result)})
    return {'schema':'guard-sglang-field-report-supplement/1','source_report_ref':report.ref().model_dump(mode='json'),
        'source_plan_ref':plan.ref().model_dump(mode='json'),'attempt_id':report.execution_attempt_id,'rows':rows,
        'state':'BOUND_ORIGINALS_REVIEWED_LIMITED' if rows else 'NO_FIELD_INPUTS',
        'all_required_sources_and_branches_verified':False,'marker_contexts_collected':False,
        'original_objects_and_verdicts_unchanged':True,'official_report':False,'whole_check_verified':False}


def recipe_files():
    from pathlib import Path
    from guard import models
    from guard.core import report
    from guard.store import integrity
    from guard.executors import content_common
    from guard.runtime import bounded
    from . import field_scope,trial_scope
    return {Path(__file__),*[Path(m.__file__) for m in (field_scope,trial_scope,report,integrity,content_common,bounded)],
        *Path(models.__file__).parent.rglob('*.py')}
