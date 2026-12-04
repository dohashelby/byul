"""Condition-only reassessment; EXAMPLE inputs never qualify a full check."""
import json
import pytest

from guard.models import canonical_json,sha256_hex
from tools.sglang_reuse_c_gateway_condition import assess
from tests.test_sglang_reuse_c_gateway_product_input import saved_attempt


def inputs(tmp_path,version):
    _,_,_,_,bundle=saved_attempt(tmp_path,version)
    from pathlib import Path
    b=json.loads(Path(bundle['path']).read_bytes());refs={k:b[k] for k in ('wire','receipt','journal','ready','runtime_policy')}
    journal=json.loads(Path(refs['journal']['path']).read_bytes().splitlines()[0])
    p=tmp_path/'capture';data=canonical_json({'records':2,'sha256':refs['journal']['sha256'],'run_id':journal['run_id']});p.write_bytes(data)
    refs['capture']={'path':str(p),'sha256':sha256_hex(data)}
    return {'schema':'guard-saved-gateway-normal-condition-input/1','version':version,'source_cycle':'R29','originals':refs}


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_normal_condition_PASS_preserves_missing_full_scope_and_hides_original_values(tmp_path,version):
    result=assess(inputs(tmp_path,version))
    assert result['condition_verdict']=='PASS' and result['full_check_verdict'] is None
    assert not result['whole_scope_complete'] and not result['independent_identity_verified']
    assert not result['native_handler_execution_verified'] and not result['new_live_observation']
    assert 'EXAMPLE-PRIVATE-BODY' not in json.dumps(result)


@pytest.mark.parametrize('change',['body-pin','receipt-body','journal-count','other-generation','policy-bytes','ambiguous-request'])
def test_missing_or_inconsistent_originals_are_collection_errors_not_violation_FAIL(tmp_path,change):
    from pathlib import Path
    i=inputs(tmp_path,'0.5.23');r=i['originals']
    if change=='body-pin':r['wire']['sha256']='0'*64
    else:
        name={'receipt-body':'receipt','journal-count':'capture','other-generation':'ready',
              'policy-bytes':'runtime_policy','ambiguous-request':'journal'}[change]
        p=Path(r[name]['path']);raw=p.read_bytes()
        if name=='journal':raw+=raw.splitlines()[0]+b'\n'
        else:
            value=json.loads(raw)
            if change=='receipt-body':value['response_body_sha256']='0'*64
            elif change=='journal-count':value['records']=1
            elif change=='other-generation':value['body']['target']['instance']['current']['pod_uid']='other'
            else:value['target_id']='other'
            raw=canonical_json(value)
        p.write_bytes(raw);r[name]['sha256']=sha256_hex(raw)
    with pytest.raises(ValueError):assess(i)
