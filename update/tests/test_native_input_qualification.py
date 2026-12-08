"""Qualification lookup uses verified actual source receipts, never fake runs."""
from copy import deepcopy
from hashlib import sha256
import json

import pytest

from guard.collectors import native_input_qualification as qualification

# native_input_link.py changed under the 2026-12-04 decision (REQ-08·09 native_input
# re-registration). The 5c9e... sdk_v4 row is kept as history; these tests exercise the
# lookup and evidence checks against that real recorded GPU evidence with its producer.
HISTORICAL_SOURCE_SHA256='5c9e6a5c956b8f2ec0873e71941776eb7027b16b4fd185c4606dd2125938b5d6'


def actual_row():
    data=json.loads(qualification.QUALIFICATIONS.read_bytes())
    row,=[row for row in data['qualifications']if row['producer']['source_sha256']==HISTORICAL_SOURCE_SHA256]
    return row


def historical(monkeypatch):
    row=actual_row()
    monkeypatch.setattr(qualification.native_input,'producer',lambda:deepcopy(row['producer']))
    return row


CURRENT_SOURCE_SHA256='6e606ecf927ed7fa26f1ae4f499f5d08cae6ff525f569566da6edfb170915759'
# 2026-12-08 first registration (924f9289): GPU qualification rows for the current producer, one per image.
CURRENT_EVIDENCE={'0.30.0':('docker.io/vllm/vllm-openai@sha256:5f5e535216848d0c52159c8c13a0af04be5f6fe1a84e79914300610796f76d40',
        'native-input-qualification-0_30_0-19c5baac187f.json','19c5baac187fffc38425b40420d1edfb2e04378f8f9c0e98cdf7c5eff33eb2cd'),
    '0.31.0':('docker.io/vllm/vllm-openai@sha256:a4a4c0437bf7240089da5f08aa370c4aee17ae5290f7a3b468825ee26c4c3a6b',
        'native-input-qualification-0_31_0-331e14a1d42c.json','331e14a1d42cfabda64e07de8982b5614d130aba31902d05c2b7774f932a2766')}


def test_current_changed_producer_fails_closed_until_a_new_gpu_qualification_row(tmp_path):
    row=actual_row();data=json.loads(qualification.QUALIFICATIONS.read_bytes())
    assert qualification.native_input.producer()['source_sha256']==CURRENT_SOURCE_SHA256!=HISTORICAL_SOURCE_SHA256
    # Without a row for the current producer (only the old 5d63.../5c9e... history rows) it fails closed.
    old=[r for r in data['qualifications']if r['producer']['source_sha256']!=CURRENT_SOURCE_SHA256]
    assert{r['producer']['source_sha256']for r in old}=={HISTORICAL_SOURCE_SHA256,
        '5d63dbe37b54fe7b7a4eba5e310095118ac37ab3b8618f6a69522c8ecb9bca8f'}
    table=tmp_path/'qualifications.json'
    table.write_text(json.dumps({'schema':'guard-native-input-qualifications/1','qualifications':old}))
    result=qualification.status(row['engine'],row['version'],row['image'],path=table)
    assert result['producer']['source_sha256']!=HISTORICAL_SOURCE_SHA256
    assert result['registered']is False and result['reason']=='EXACT_SOURCE_QUALIFICATION_UNAVAILABLE'
    assert result['full_check_scope_qualified']is result['whole69_complete']is False
    # 2026-12-08 first registration (924f9289): the live table now admits the current producer only
    # through its new per-image row and evidence, still for the selected scope only.
    new=[r for r in data['qualifications']if r['producer']['source_sha256']==CURRENT_SOURCE_SHA256]
    assert{(r['version'],r['image'],r['evidence_file'],r['evidence_sha256'])for r in new}=={
        (v,*e)for v,e in CURRENT_EVIDENCE.items()}
    for version,(image,evidence_file,evidence_sha256)in CURRENT_EVIDENCE.items():
        result=qualification.status('vllm',version,image)
        assert result['registered']is True and result['producer']['source_sha256']==CURRENT_SOURCE_SHA256
        assert result['evidence_sha256']==evidence_sha256
        assert result['reason']=='SELECTED_SOURCE_AND_CURRENT_REQUEST_LINK_GPU_QUALIFIED'
        assert result['qualified_scope']=='selected-original-http-input-validation-source-calls'
        assert all(result[k]is False for k in('producer_authenticated','full_check_scope_qualified',
            'fresh_runtime_bindings_verified','whole69_complete'))


def test_exact_gpu_source_qualification_is_registered_only_for_its_selected_scope(monkeypatch):
    row=historical(monkeypatch);result=qualification.status(row['engine'],row['version'],row['image'])
    assert result['registered']is True and result['producer']==row['producer']
    assert result['qualified_scope']=='selected-original-http-input-validation-source-calls'
    assert all(result[k]is False for k in('producer_authenticated','full_check_scope_qualified',
        'fresh_runtime_bindings_verified','whole69_complete'))


@pytest.mark.parametrize('field',['engine','version','image','source'])
def test_qualification_is_not_inherited_by_another_engine_version_image_or_source(monkeypatch,field):
    row=historical(monkeypatch);args={k:row[k]for k in('engine','version','image')}
    if field=='source':
        monkeypatch.setattr(qualification.native_input,'producer',lambda:{**row['producer'],'source_sha256':'0'*64})
    else:args[field]='EXAMPLE-unqualified'
    result=qualification.status(**args)
    assert result['registered']is result['full_check_scope_qualified']is result['whole69_complete']is False


@pytest.mark.parametrize('damage',['missing-positive','new-source','whole-scope','evidence-hash','extra-registry-field'])
def test_bad_or_expanded_qualification_evidence_cannot_create_registration(tmp_path,monkeypatch,damage):
    row=historical(monkeypatch);evidence=json.loads((qualification.ASSETS/row['evidence_file']).read_bytes())
    if damage=='missing-positive':evidence['current_product_request_link_verified']=False
    elif damage=='new-source':evidence['producer']['source_sha256']='0'*64
    elif damage=='whole-scope':evidence['full_req08_or_req09_scope_complete']=True
    raw=json.dumps(evidence).encode();(tmp_path/row['evidence_file']).write_bytes(raw)
    row['evidence_bytes']=len(raw);row['evidence_sha256']=sha256(raw).hexdigest()
    if damage=='evidence-hash':row['evidence_sha256']='0'*64
    if damage=='extra-registry-field':row['full_check_scope_qualified']=True
    table=tmp_path/'qualifications.json';table.write_text(json.dumps({'schema':'guard-native-input-qualifications/1','qualifications':[row]}))
    monkeypatch.setattr(qualification,'ASSETS',tmp_path);monkeypatch.setattr(qualification,'QUALIFICATIONS',table)
    with pytest.raises(ValueError,match='NATIVE_INPUT_QUALIFICATION_DATA_INVALID'):
        qualification.status(row['engine'],row['version'],row['image'])
