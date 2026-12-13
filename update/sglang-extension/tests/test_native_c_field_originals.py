"""Original typed Guard graph, source attachment binding and no promotion."""
from copy import deepcopy
from pathlib import Path
import pytest
from guard.models import Evidence,canonical_json,sha256_hex
from guard.core.select import select
from guard.core.judge import judge_plan
from guard.core.report import build_report
from guard.store import Store
from tests.builders import baseline_pack,policy,T0
from test_native_c_field_scope import example
from guard_sglang.native_c.field_originals import original_functional_verdict,review_bound_field_original,review_field_report


def graph(tmp_path,version,check,raw_override=None):
    raw,kw=example(version,check)
    if raw_override is not None:raw=raw_override;kw['context']['original_sha256']=sha256_hex(raw)
    env=kw['env'];pack=baseline_pack()
    pol=policy(pack.ref(),scope={'include':[check]},values={check:kw['policy'].values[check]})
    plan=select(pack,[env],pol);store=Store(tmp_path/'store')
    for o in (env,pol,plan):store.put(o)
    source=b'# EXAMPLE captured source bytes; not an executed producer\n'
    artifacts=[]
    for name,body in [('structured-original.json',raw),('captured-source.py',source)]:
        b=store.put_artifact(body);artifacts.append({'name':name,'path':b.path,'sha256':b.sha256,'bytes':b.bytes,'collected_at':T0,'collector':'EXAMPLE-declared-reader'})
    evd=Evidence(id='EVD-EXAMPLE-bound-fields',created_at=T0,data_origin='EXAMPLE',plan=plan.ref(),check_id=check,
        side='single',environment=env.ref(),execution={'status':'ABORTED','attempt_id':'EXAMPLE-field-original','abort_reason':'SOURCE_AUTHORITY_AND_COVERAGE_UNVERIFIED'},
        normal_control={'attempted':False,'succeeded':False},observations={},artifacts=artifacts).seal();store.put(evd)
    result,=judge_plan(store,pack,plan,as_of=T0,attempt_id='EXAMPLE-field-original')
    report=build_report(store,pack,plan,as_of=T0,attempt_id='EXAMPLE-field-original');store.put(report)
    context={**kw['context'],'plan_sha256':plan.content_sha256,'attempt':evd.execution.attempt_id,
        'reader_evd_ref':evd.ref().model_dump(mode='json'),'source_code_sha256':sha256_hex(source)}
    item={'reader_evd_ref':evd.ref().model_dump(mode='json'),'original_name':'structured-original.json',
        'source_original_name':'captured-source.py','check_id':check,'branch':'error','context':context}
    return store,evd,report,result,item


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('check',['OBS-03','REQ-13'])
def test_exact_originals_and_RPT_RES_EVD_membership_are_reused_without_qualifying_source(version,check,tmp_path):
    store,evd,report,result,item=graph(tmp_path,version,check)
    before={r.id:store.resolve(r).content_sha256 for r in (evd.ref(),result.ref(),report.ref())}
    reviewed=review_bound_field_original(store,evd.ref(),**{k:v for k,v in item.items() if k!='reader_evd_ref'})
    assert reviewed['attachment_integrity_verified'] and reviewed['same_reader_plan_environment_attempt_verified']
    assert reviewed['field_review']['leaf_fields_seen']==['error.code','error.private']
    assert not reviewed['actual_current_runtime_policy_verified'] and not reviewed['captured_code_execution_verified']
    r=review_field_report(store,report.ref(),[item]);row=r['rows'][0]
    assert row['original_result_ref']==result.ref().model_dump(mode='json')
    assert row['original_security_verdict']==result.verdicts.security.value and row['original_security_verdict']!='PASS'
    assert result.verdicts.functional is None and row['original_functional_verdict']=='NOT_OBSERVED'
    assert not r['whole_check_verified'] and not r['all_required_sources_and_branches_verified'] and not r['marker_contexts_collected']
    assert 'EXAMPLE-PRIVATE-NEVER-RETURN' not in str(r) and not r['official_report']
    assert before=={ref.id:store.resolve(ref).content_sha256 for ref in (evd.ref(),result.ref(),report.ref())}
    empty=review_field_report(store,report.ref(),[])
    assert empty['state']=='NO_FIELD_INPUTS' and not empty['all_required_sources_and_branches_verified']


def test_missing_functional_axis_is_explicit_and_older_value_is_kept():
    from types import SimpleNamespace
    from guard.models import Verdict

    assert original_functional_verdict(SimpleNamespace(verdicts=SimpleNamespace(functional=None)))=='NOT_OBSERVED'
    assert original_functional_verdict(SimpleNamespace(verdicts=SimpleNamespace(functional=Verdict.PASS)))=='PASS'
    assert original_functional_verdict(SimpleNamespace(verdicts=SimpleNamespace(functional=Verdict.UNKNOWN)))=='UNKNOWN'


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_foreign_context_source_missing_original_and_duplicate_report_input_do_not_qualify(version,tmp_path):
    store,evd,report,result,item=graph(tmp_path,version,'OBS-03')
    for field in ('plan_sha256','original_sha256','source_code_sha256','attempt'):
        wrong=deepcopy(item);wrong['context'][field]='foreign' if field=='attempt' else 'f'*64
        with pytest.raises(ValueError):review_field_report(store,report.ref(),[wrong])
    wrong=deepcopy(item);wrong['original_name']='not-collected.json'
    with pytest.raises(ValueError,match='ORIGINAL_NOT_UNIQUE'):review_field_report(store,report.ref(),[wrong])
    wrong=deepcopy(item);wrong['reader_evd_ref']['sha256']='f'*64
    with pytest.raises(ValueError,match='READER_OUTSIDE_REPORT'):review_field_report(store,report.ref(),[wrong])
    with pytest.raises(ValueError,match='ORIGINAL_DUPLICATED'):review_field_report(store,report.ref(),[item,item])


def test_bound_original_size_limit_is_applied_before_structured_projection(tmp_path):
    store,evd,report,result,item=graph(tmp_path,'0.5.23','REQ-13',raw_override=b' '*(128*1024+1))
    with pytest.raises(ValueError,match='ORIGINAL_CHANGED_OR_BOUND'):review_field_report(store,report.ref(),[item])
