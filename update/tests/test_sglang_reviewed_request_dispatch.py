"""Candidate request mode uses exact reviewed dispatch and recipe file pins."""
from copy import deepcopy
import json
from pathlib import Path

import pytest

from guard.adapters.engine_provider import get_provider
from guard.core.reviewed_normal_dispatch import eligible,required_input_gap
from guard.executors.registry import build_executor
from guard.models import canonical_json,sha256_hex
from tests.test_sglang_record_consumers import PACK
from tests.test_sglang_request_identity_control import world


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_candidate_preparation_exact_class_options_target_and_receipt_hash(tmp_path,monkeypatch,version):
    env,target,prepared,settings,pol,values,runner,calls,binding=world(tmp_path,monkeypatch,version,'LIF-10')
    executor=build_executor('request_termination','kubernetes',{'request_termination':settings},engine='sglang',version=version)
    check=PACK.checks['LIF-10'];digest=sha256_hex(canonical_json(prepared));target_digest=sha256_hex(canonical_json(target))
    assert eligible(check,settings,executor,env=env)
    assert required_input_gap(check,env,values,executor,target_digest,prepared_sha256=digest) is None
    assert required_input_gap(check,env,values,executor,target_digest,prepared_sha256='0'*64)=='CANDIDATE_REQUEST_PREPARED_UNVERIFIED'
    assert required_input_gap(check,env,values,executor,'0'*64,prepared_sha256=digest)=='TERMINATION_TARGET_CHANGED'
    with pytest.raises(ValueError,match='CANDIDATE_REQUEST_PREPARED_UNVERIFIED'):
        executor.run(check,env,values,None,tmp_path/'must-not-run',expected_prepared_sha256='0'*64)
    assert not calls['http'] and not calls['source']
    for changed in ({**settings,'request_identity_control_only':1},{**settings,'extra':True},{k:v for k,v in settings.items() if k!='prepared'}):
        assert not eligible(check,changed,executor,env=env)
    changed=deepcopy(prepared);changed['gpu_execution']=True
    Path(settings['prepared']).write_bytes(canonical_json(changed))
    with pytest.raises(ValueError,match='CANDIDATE_REQUEST_PREPARED_UNVERIFIED'):executor.prepared_recording()


@pytest.mark.parametrize('options',[{},None,{'request_identity_control_only':1},{'request_identity_control_only':False},
    {'other_option':True},{'target':True},['request_identity_control_only'],{'bad key_only':True}])
def test_option_descriptor_is_closed_and_type_sensitive(tmp_path,monkeypatch,options):
    env,target,prepared,settings,pol,values,runner,calls,binding=world(tmp_path,monkeypatch,'0.5.23','LIF-10')
    provider=get_provider('sglang')
    executor=build_executor('request_termination','kubernetes',{'request_termination':settings},engine='sglang',version='0.5.23')
    monkeypatch.setattr(provider,'evidence_contract',lambda *args:('kubernetes_candidate_request_control',
        'KubernetesCandidateRequestControlExecutor',frozenset({'target','prepared'}),options))
    assert not eligible(PACK.checks['LIF-10'],settings,executor,env=env)


@pytest.mark.parametrize('overlay',[False,True])
def test_paired_reviewed_cli_enters_both_candidate_methods_and_preserves_refs(tmp_path,monkeypatch,overlay):
    from typer.testing import CliRunner
    from guard.cli import app
    from guard.store import Store
    from guard.models import utcnow
    from guard.adapters import sglang_request_identity_control as control
    from guard.executors import kubernetes_candidate_request_control as product
    from tools.campaign_config import dumps_toml
    from tests.builders import policy
    worlds={};readers={};sides={};paths={}
    for side,version in (('baseline','0.5.22'),('candidate','0.5.23')):
        directory=tmp_path/side;directory.mkdir()
        result=world(directory,monkeypatch,version,'LIF-10');worlds[side]=result
        env,target,prepared,settings,declared,values,runner,calls,binding=result
        readers[directory]=control.read_key
        env.id='ENV-EXAMPLE-'+side.upper();image='lmsysorg/sglang@sha256:'+('a' if side=='baseline' else 'b')*64
        env.engine.image_digest=image;env=env.seal()
        target['environment_ref']=env.ref().model_dump(mode='json');target['model_mapping']['environment_ref']=env.ref().model_dump(mode='json')
        target['engine']['image_digest']=image;target['kubernetes']['engine'].update(image=image,image_id=image)
        if side=='candidate':target['kubernetes']['engine'].update(namespace='candidate-engine',
            namespace_uid='00000000-0000-0000-0000-000000000006',pod_uid='10000000-0000-0000-0000-000000000009',container_id='containerd://'+'3'*64)
        common_target=directory/'ordinary.json'
        common_target.write_bytes(canonical_json(target))
        if overlay:target['lab']=True
        Path(settings['target']).write_bytes(canonical_json(target));paths[side]=directory/'env.json';paths[side].write_bytes(canonical_json(env.to_dict()))
        sides[side]={'request_termination':{'target':str(common_target) if overlay else settings['target'],'prepared':settings['prepared']}}
        if overlay:sides[side]['check_config']={'LIF-10':{'target':settings['target']}}
    monkeypatch.setattr(control,'read_key',lambda p:readers[Path(p).parent](p))
    config={'executors':{'request_termination':'kubernetes'},'adapter':{'name':'sglang'},
        'update':{'mode':'external','allowed_checks':['LIF-10'],'kubernetes_candidate_binding':'prebound',
            'reviewed_normal_campaign':True,'review_all_selected_checks':True},
        'check_config':{'LIF-10':{'request_identity_control_only':True}},'sides':sides}
    cp=tmp_path/'guard.toml';cp.write_text(dumps_toml(config),encoding='utf-8')
    pol=policy(PACK.ref(),scope={'include':['LIF-10']},values={'LIF-10':worlds['baseline'][4]})
    pp=tmp_path/'policy.json';pp.write_bytes(canonical_json(pol.to_dict()))
    original=product.KubernetesRequestControlHTTP
    monkeypatch.setattr(product,'KubernetesRequestControlHTTP',lambda target,env,**kw:original(target,env,
        **{**kw,'runner':worlds['baseline' if env.engine.version=='0.5.22' else 'candidate'][6]}))
    cli=CliRunner();common=['--config',str(cp),'--store',str(tmp_path/'store')]
    def command(args):
        result=cli.invoke(app,args)
        if result.exit_code:(tmp_path/'original-cli-failure.txt').write_text(result.output,encoding='utf-8')
        assert result.exit_code==0,(args,result.output,repr(result.exception));return result.output
    as_of=utcnow().isoformat()
    command(['update','--pack',str(PACK.path),'--baseline',str(paths['baseline']),'--candidate',str(paths['candidate']),
        '--policy',str(pp),'--output',str(tmp_path/'updates'),'--as-of',as_of,*common])
    command(['verify',*common]);store=Store(tmp_path/'store')
    evds=store.find_latest('EVD',lambda o:True);results=store.find_latest('RES',lambda o:True);plan,=store.find_latest('PLAN',lambda o:True)
    assert len(evds)==len(results)==2
    assert all(e.execution.status.value=='COMPLETED' and e.data_origin.value=='EXAMPLE' for e in evds),[(e.side,e.execution.abort_reason) for e in evds]
    assert all(len(w[7]['http'])==3 for w in worlds.values())
    entered=list((tmp_path/'store/reviewed-normal-dispatch').glob('**/entered.json'));assert len(entered)==2
    for path in entered:
        receipt=json.loads(path.read_bytes());assert receipt['actual_method']=='KubernetesCandidateRequestControlExecutor.run'
        assert receipt['prepared_sha256'] and receipt['target_sha256']
        if overlay:
            side=receipt['side'];settings=worlds[side][3]
            assert receipt['target_sha256']==sha256_hex(Path(settings['target']).read_bytes())
            assert receipt['target_sha256']!=sha256_hex((tmp_path/side/'ordinary.json').read_bytes())
    assert all({t.value for t in r.security_failure_tags}=={'CONDITIONS_UNMET','INSUFFICIENT_EVIDENCE'} for r in results)
    bundle=tmp_path/'bundle.zip'
    command(['evidence','export','--store',str(tmp_path/'store'),'--output',str(bundle)])
    command(['evidence','restore','--bundle',str(bundle),'--destination',str(tmp_path/'restored')])
    restored=Store(tmp_path/'restored');assert all(restored.resolve(e.ref()).to_dict()==e.to_dict() for e in evds)
    command(['judge','--plan',plan.id,'--pack',str(PACK.path),'--as-of',as_of,'--store',str(tmp_path/'restored'),'--config',str(cp)])
    assert {r.ref().sha256 for r in restored.find_latest('RES',lambda o:True)}=={r.ref().sha256 for r in results}
