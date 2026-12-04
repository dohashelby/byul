"""Private selection and normal-control semantics; no platform/engine action."""
from pathlib import Path
import guard
from copy import deepcopy
import pytest

from guard_sglang.native_c.sglang_audit_auth_platform_rules import selected_rules,normal_projection,PROFILE
from guard.models import load_pack
from tests.builders import environment


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('cid',['PLT-02','PLT-07','PLT-08'])
def test_explicit_SGLang_contribution_leaves_original_check_and_FAIL_rules_unchanged(version,cid):
    check=load_pack(Path(guard.__file__).resolve().parents[2]/'packs/PACK-BASELINE').checks[cid]
    before=deepcopy(check.model_dump());env=environment(engine={'name':'sglang','version':version})
    contribution=selected_rules(check,env,selected_profile=PROFILE)
    assert len(contribution['params']['pass_when_all'])==3
    assert contribution['params']['fail_when_any']==check.judge.params['fail_when_any']
    assert check.model_dump()==before
    with pytest.raises(ValueError):selected_rules(check,env,selected_profile=None)
    with pytest.raises(ValueError):selected_rules(check,environment(engine={'name':'vllm','version':'0.31.0'}),selected_profile=PROFILE)


@pytest.mark.parametrize('normal,collected,value',[
    ({'attempted':False,'succeeded':True},False,None),
    ({'attempted':True,'succeeded':None},False,None),
    ({'attempted':True,'succeeded':True},True,'pass'),
    ({'attempted':True,'succeeded':False},True,'fail')])
def test_normal_result_requires_actual_attempt_not_an_empty_list_or_assumed_success(normal,collected,value):
    result=normal_projection(normal)['functional_probe_results']
    assert result['collected']==collected
    assert result['value']==({'normal_function':value} if collected else None)


@pytest.mark.parametrize('cid',['PLT-02','PLT-07','PLT-08'])
def test_private_rules_cannot_PASS_metadata_only_coverage_or_missing_normal_control(cid):
    from guard_sglang.native_c.sglang_audit_auth_platform_rules import FIELDS
    from guard.judges.rule_table import RuleTableJudge
    from tests.builders import evidence
    check=load_pack(Path(guard.__file__).resolve().parents[2]/'packs/PACK-BASELINE').checks[cid]
    env=environment(engine={'name':'sglang','version':'0.5.23'})
    params=selected_rules(check,env,selected_profile=PROFILE)['params']
    private=check.model_copy(update={'judge':check.judge.model_copy(update={'params':params})})
    trial,coverage,violations=FIELDS[cid]
    obs={trial:{'value':[{'scope':'EXAMPLE-metadata-only'}],'collected':True},
        coverage:{'value':False,'collected':True},violations:{'value':[],'collected':True},
        **normal_projection({'attempted':False,'succeeded':None})}
    out=RuleTableJudge().judge(private,evidence(check_id=cid,observations=obs,attempted=False,
        normal={'attempted':False,'succeeded':None}),params,{})
    assert out.verdicts['security'].value!='PASS' and out.verdicts['functional'].value!='PASS'
