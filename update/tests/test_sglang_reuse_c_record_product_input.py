"""Approved normal-record byte relations, never a synthetic TLS qualification."""
from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace

import pytest

from guard.adapters.sglang_audit_auth_record_path import read_hop_originals
from guard.adapters import engine_provider
from guard.core.judge import judge_evidence
from guard.executors import kubernetes_record_delivery as product
from guard.models import canonical_json,sha256_hex,load_pack,utcnow
from tests.builders import evidence,policy
from tests.test_sglang_reuse_c_runtime_lineage import fixture,hop_for
from tools.sglang_reuse_c_runtime_lineage import correlate


def captures(tmp_path,version):
    args=fixture(version);refs=[];raws={}
    first=hop_for(args)
    second={**first,'segment':'collector-sink','sender_binding_sha256':'b'*64,
            'receiver_binding_sha256':'d'*64,'channel':'tls'}
    for index,row in enumerate((first,second)):
        raw=canonical_json({'schema':'guard-owned-runtime-hop-capture/1',
            **{k:v for k,v in row.items() if k!='capture_sha256'}})
        pin=sha256_hex(raw);row['capture_sha256']=pin;raws[pin]=raw
        path=tmp_path/('hop-'+str(index));path.write_bytes(raw)
        refs.append({'path':str(path),'sha256':pin})
    report=correlate(**args,hop_captures=[first,second],hop_originals=raws)
    manifest={'schema':'guard-runtime-hop-original-files/1','environment_sha256':args['env'].ref().sha256,
        'target_sha256':report['target_sha256'],'session':args['session'],'originals':refs}
    path=tmp_path/'originals';path.write_bytes(canonical_json(manifest))
    return args,report,path


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_normal_hop_originals_reach_product_and_final_result_without_wire_promotion(tmp_path,monkeypatch,version):
    args,report,originals=captures(tmp_path,version)
    def saved(name,value):
        p=tmp_path/name;p.write_bytes(canonical_json(value));return p
    target=saved('target',args['target']);path=saved('path',report)
    cfg={'target':str(target),'record_delivery_session':args['session'],
        product.RUNTIME_PATH_OPTION:str(path),product.RUNTIME_PATH_PIN:sha256_hex(path.read_bytes()),
        'runtime_hop_originals':str(originals),'runtime_hop_originals_sha256':sha256_hex(originals.read_bytes())}
    class Transport:
        process_observation_origin='EXAMPLE'
        def __init__(self,*a,**kw):pass
        def report(self):return {'cleanup_errors':[]}
    monkeypatch.setattr(product,'KubernetesHTTP',Transport)
    def captured(*a):
        value=args['receipt'] if a[3]=='record-delivery.json' else args['status']
        return value,{'file_sha256':sha256_hex(canonical_json(value))}
    monkeypatch.setattr(product,'read_collection_file',captured)
    monkeypatch.setattr(engine_provider,'get_provider',lambda _:SimpleNamespace(
        evidence_contract=lambda key,*a:read_hop_originals if key=='runtime_record_hop_originals' else None))
    check=load_pack(Path(__file__).resolve().parents[1]/'packs/PACK-BASELINE').checks['PLT-09']
    draft=product.KubernetesRecordDeliveryExecutor(cfg,expected_target_sha256=report['target_sha256']).run(
        check,args['env'],args['transport_policy'],None,tmp_path/'work')
    row,=draft.observations['record_transport_trials'].value
    assert len(row['event_line_relations'])==1 and len(row['hop_relations'])==2
    assert row['hop_originals']['reference_bytes_reverified']
    assert not row['hop_originals']['TLS_peer_or_channel_verified']
    assert draft.observations['record_transport_segments_tested'].value==[]
    assert draft.observations['record_transport_sender_verified'].value is False
    assert draft.config['runtime_hop_originals_sha256']==cfg['runtime_hop_originals_sha256']
    evd=evidence(check_id=check.id,observations=draft.observations,
        normal=draft.normal_control.model_dump(),attempted=False)
    result=judge_evidence(check,evd,policy(values={check.id:args['transport_policy']}),utcnow(),binary_security=True)
    assert result.verdicts.security.value=='FAIL'
    assert 'CONFIRMED_VIOLATION' not in {tag.value for tag in result.security_failure_tags}


def test_product_rechecks_adjacent_hop_and_first_sender_references(tmp_path):
    args,report,_=captures(tmp_path,'0.5.23')
    kwargs=dict(env=args['env'],target_sha256=report['target_sha256'],session=args['session'],
        receipt=args['receipt'],status=args['status'],segments=args['transport_policy']['record_transport_segments'])
    changed=deepcopy(report);changed['hop_captures'][1]['sender_binding_sha256']='e'*64
    with pytest.raises(ValueError,match='HOP_CHAIN_MISMATCH'):
        product.validate_runtime_path(changed,**kwargs)
    changed=deepcopy(report);changed['sender_binding_sha256']='e'*64
    with pytest.raises(ValueError,match='SENDER_REFERENCE_MISMATCH'):
        product.validate_runtime_path(changed,**kwargs)
