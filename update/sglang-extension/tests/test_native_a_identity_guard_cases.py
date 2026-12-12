"""Guard original canonical scenario labels, not a whole-output qualifier."""
import json
from pathlib import Path
import pytest
from guard.models import canonical_json,sha256_hex,Evidence,utcnow
from guard.models.objects import Artifact
from guard.core.judge import judge_evidence
from guard.core.report import build_report
from guard.store import Store
from guard_sglang.native_a.sglang_reuse_a_identity_gateway_trials import SglangReuseAIdentityGatewayExecutor
from test_native_a_identity_gateway_trials import setup


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('drift',[False,True])
def test_declared_cases_use_original_Guard_names_with_missing_output_still_insufficient(tmp_path,version,drift):
    check,pack,env,policy,plan,col,sent,cuts,selected=setup(tmp_path,version,drift=drift)
    ex=SglangReuseAIdentityGatewayExecutor(col,local_example=True);draft=ex.run(check,env,selected,None,tmp_path/'draft')
    rules=check.judge.params['pass_when_all']
    original=next(r['value'] for r in rules if r['obs']=='cases_planned')
    assert original==['json:generated','json:distinct_body','json:collision_body','json:collision_header',
        'sse:generated','sse:distinct_body','sse:collision_body','sse:collision_header']
    assert draft.observations['cases_planned'].collected and draft.observations['cases_planned'].value==original
    assert [c.observations['planned_case'] for c in draft.challenges]==original
    assert sum(c.attempted for c in draft.challenges)==(1 if drift else 8)
    assert draft.status=='ABORTED' and not draft.observations['collection_complete'].value
    assert not draft.observations['output_binding_verified'].collected
    store=Store(tmp_path/'store')
    for obj in (env,policy,plan):store.put(obj)
    artifacts=[]
    for item in draft.artifacts:
        saved=store.put_artifact(item.path.read_bytes());artifacts.append(Artifact(name=item.name,path=saved.path,sha256=saved.sha256,
            bytes=saved.bytes,collected_at=utcnow(),collector=item.collector))
    evd=Evidence(id='EVD-CASE-NAMES-EXAMPLE',data_origin=draft.data_origin,plan=plan.ref(),check_id='REQ-11',side='single',environment=env.ref(),
        execution=dict(status=draft.status,attempt_id='OWN-case-names',executor=dict(name=ex.name,version=ex.version,config_sha256=sha256_hex(canonical_json(draft.config)))),
        normal_control=draft.normal_control,challenges=draft.challenges,observations=draft.observations,artifacts=artifacts).seal()
    store.put(evd);result=judge_evidence(check,evd,policy,utcnow(),plan=plan);store.put(result)
    report=build_report(store,pack,plan,as_of=result.as_of,attempt_id='OWN-case-names',evidence=[evd],judged=[result]);store.put(report)
    assert result.verdicts.security=='FAIL' and 'INSUFFICIENT_EVIDENCE' in result.security_failure_tags
    assert 'CONFIRMED_VIOLATION' not in result.security_failure_tags
    assert evd.ref() in report.inputs_manifest and result.ref() in report.inputs_manifest and store.verify()==[]
