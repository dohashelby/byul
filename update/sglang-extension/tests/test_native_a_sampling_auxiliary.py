"""Seed/native stop metadata, unit branch and source closure; EXAMPLE only."""
import ast,json,os
from copy import deepcopy
from pathlib import Path
import pytest
from guard.models import canonical_json
from guard_sglang.native_a.sglang_reuse_a_sampling_auxiliary import auxiliary_snapshot,valid_auxiliary
from guard_sglang.native_a.sglang_reuse_a_sampling_normalized import review_sampling_frontend
from test_native_a_sampling_normalized import fixture


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('tokenizer_present',[True,False])
def test_original_normalize_argument_presence_selects_stop_unit_without_tokenizer_calls_and_binds_verify_dto_state(version,tokenizer_present,tmp_path):
    frontend,events,Params,DTO,scopes,context,member,request=fixture(tmp_path,version)
    class Secret:
        def __bool__(self):pytest.fail('coerced tokenizer')
        def __str__(self):pytest.fail('rendered metadata content')
        def __repr__(self):pytest.fail('rendered metadata content')
        def encode(self,*args):pytest.fail('observer invoked tokenizer')
    tokenizer=Secret() if tokenizer_present else None
    params=Params();params.sampling_seed=0;params.stop_str_max_len=5;params.stop_regex_max_len=9
    def normalize(self,tokenizer):return self
    result=frontend.wrap_params('SamplingParams.normalize',normalize)(params,tokenizer)
    assert result is params
    assert frontend.wrap_params('SamplingParams.verify',Params.verify)(params) is None
    dto=DTO();dto.rid='owned-native';dto.sampling_params=params;dto.input_ids=[]
    def create():return dto
    frontend.dto_return(dto,create)
    returned=events[1][1]['state']['auxiliary_sampling']
    assert valid_auxiliary(returned) and returned['normalization_tokenizer_present'] is tokenizer_present
    assert returned['units']['stop_str_max_len']==('token_count' if tokenizer_present else 'unicode_character_count')
    assert returned['units']['stop_regex_max_len']=='regex_character_upper_bound'
    assert returned['scalars']['sampling_seed']==dict(present=True,kind='int',value=0)
    review=review_sampling_frontend([p for e,p in events if e in {'PARAMS','DTO'}],version=version,scopes=scopes)
    assert review['native_dto_candidates'][0]['normalized_object_to_native_dto']
    assert not returned['producer_authenticated'] and not returned['device_values_verified']
    # Both fixed original sources declare these three fields. Parse only; no
    # engine class/module, tokenizer or normalization source is executed here.
    source=Path(os.environ['BYUL_A_ERROR_SOURCE_ROOT'])/version/'python/sglang/srt/sampling/sampling_params.py'
    tree=ast.parse(source.read_bytes());owner=next(n for n in tree.body if type(n) is ast.ClassDef and n.name=='SamplingParams')
    names={n.target.id for n in owner.body if type(n) is ast.AnnAssign and type(n.target) is ast.Name}
    assert {'sampling_seed','stop_str_max_len','stop_regex_max_len'}<=names


def test_metadata_absent_none_bool_nonfinite_and_opaque_are_not_default_values_or_raw_contents(tmp_path):
    class Secret:
        def __repr__(self):pytest.fail('formatted private object')
        def __str__(self):pytest.fail('formatted private object')
    class Params:
        @property
        def stop_str_max_len(self):pytest.fail('evaluated property')
    obj=Params();obj.sampling_seed=None;obj.stop_regex_max_len=Secret()
    result=auxiliary_snapshot(obj,vars)
    assert result['scalars']['sampling_seed']==dict(present=True,kind='none',value=None)
    assert result['scalars']['stop_str_max_len']==dict(present=False,kind='absent',value=None)
    assert result['scalars']['stop_regex_max_len']==dict(present=True,kind='unsupported',value=None)
    assert result['units']['stop_str_max_len'] is None and valid_auxiliary(result)
    obj.sampling_seed=True;obj.stop_regex_max_len=float('inf')
    result=auxiliary_snapshot(obj,vars)
    assert result['scalars']['sampling_seed']==dict(present=True,kind='bool',value=True)
    assert result['scalars']['stop_regex_max_len']==dict(present=True,kind='positive_infinity',value=None)
    assert valid_auxiliary(result) and b'Infinity' not in canonical_json(result)


@pytest.mark.parametrize('damage',['authority','raw','unit','tokenizer','category','bool-int'])
def test_closed_auxiliary_metadata_rejects_forged_units_claims_or_hidden_raw_fields(damage):
    obj=type('Params',(),{})();obj.sampling_seed=0
    value=auxiliary_snapshot(obj,vars,normalization_tokenizer_present=True)
    if damage=='authority':value['device_values_verified']=True
    elif damage=='raw':value['raw_stop_strings']=['forbidden']
    elif damage=='unit':value['units']['stop_str_max_len']='bytes'
    elif damage=='tokenizer':value['normalization_tokenizer_present']=1
    elif damage=='category':value['scalars']['sampling_seed']['kind']='secret'
    else:value['scalars']['sampling_seed']['value']=False
    assert not valid_auxiliary(value)


def test_normalize_error_does_not_publish_a_successful_unit_transition_or_change_exception_identity(tmp_path):
    frontend,events,Params,DTO,scopes,context,member,request=fixture(tmp_path,'0.5.23')
    params=Params();params.sampling_seed=0;params.stop_str_max_len=5;params.stop_regex_max_len=0
    error=ValueError('PRIVATE-DO-NOT-EXPORT')
    def normalize(self,tokenizer):raise error
    with pytest.raises(ValueError) as caught:frontend.wrap_params('SamplingParams.normalize',normalize)(params,object())
    assert caught.value is error
    assert all(p['state']['auxiliary_sampling']['normalization_tokenizer_present'] is None for e,p in events if e=='PARAMS')
    assert b'PRIVATE-DO-NOT-EXPORT' not in canonical_json(events)
    assert frontend.normalization_tokenizers=={}
