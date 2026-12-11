"""Actual local Writer/FD/EVD/RES/RPT with own inert buffer specimens only."""
import asyncio,json,subprocess,sys,types
from pathlib import Path
import pytest
from guard.models import Environment,Policy,Plan,Evidence,Pack,canonical_json,sha256_hex,utcnow
from guard.models.objects import Artifact
from guard.store import Store
from guard.core.judge import judge_evidence
from guard.core.report import build_report
from guard.adapters import vllm_lifecycle_sensor as immutable
from guard_sglang.native_a.sglang_reuse_a_buffer_capture import prepare_buffer_session,buffer_capture_contract
from guard_sglang.native_a.sglang_reuse_a_buffer_session import SglangReuseABufferSession
from guard_sglang.native_a.sglang_reuse_a_buffer_analysis import SglangReuseABufferRecordingExecutor
from guard_sglang.native_a.sglang_reuse_a_factory import executor_factory
from test_native_a_buffer_preparation import args,values
from test_native_a_buffer_sensor import specimen
from test_native_a_identity_collection import template

VERSIONS=['0.5.22','0.5.23']


def setup(tmp_path,version,*,over=False):
    check=args(version)[0][0];policy=values()
    if over:policy['buffer_max_write_bytes']=4
    pack=Pack(manifest=dict(pack_id='PACK-OWN-BUFFER',revision=1,engines=['sglang'],checks=['LIF-04'],
        files_sha256=[],review={'status':'DRAFT'}),checks={'LIF-04':check})
    env=Environment(id='ENV-OWN-BUFFER',data_origin='EXAMPLE',engine=dict(name='sglang',version=version)).seal()
    pol=Policy(id='POL-OWN-BUFFER',data_origin='EXAMPLE',status='DRAFT',pack=pack.ref(),values={'LIF-04':policy}).seal()
    plan=Plan(id='PLAN-OWN-BUFFER',data_origin='EXAMPLE',mode='audit',inputs=dict(pack=pack.ref(),policy=pol.ref(),environments=[env.ref()]),
        inventory_complete={'LIF':False},items=[dict(check_id='LIF-04',check_revision=check.revision,
            applicability='UNDETERMINED',reason='OWN sample collection only',selected=True,priority='HIGH')]).seal()
    observer,site,native,parent,owner,events,active,originals,kw,prepared=specimen(tmp_path,version,'054',references=dict(
        environment_ref=env.ref().model_dump(mode='json'),policy_ref=pol.ref().model_dump(mode='json'),plan_ref=plan.ref().model_dump(mode='json')))
    assets,receipt=prepare_buffer_session(prepared,sites=observer.sites,source_receipt_sha256='a'*64)
    root=tmp_path/'source';directory=root/'data'/receipt['session'];directory.mkdir(parents=True,mode=0o700)
    for name,raw in assets.items():
        p=root/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(raw)
    base=types.ModuleType('_owned_analysis_base');base.__file__=immutable.__file__
    exec(compile(Path(base.__file__).read_bytes(),base.__file__,'exec',dont_inherit=True,optimize=0),vars(base))
    original_open=base._open_directory;base._open_directory=lambda path:original_open(str(directory))
    sink=SglangReuseABufferSession(base,receipt=receipt,scopes=prepared['cohort_selection_scopes']);observer.emit=sink.emit
    asyncio.run(observer.wrap(parent,native_original=native,site=site)(owner,dict(type='http.response.body')));sink.close()
    contract=buffer_capture_contract(receipt,prepared,reader_template=template())
    reader=contract['reader_source'].replace("ROOT = Path('/guard-lifecycle')",'ROOT = Path('+repr(str(root))+')')
    packet=subprocess.run([sys.executable,'-I','-c',reader],capture_output=True,check=True).stdout
    calls=[]
    def collect(selected):calls.append(selected);return packet
    selected=executor_factory('stream_buffer','sglang-owned-buffer-recording',version)
    executor=selected(dict(sglang_owned_buffer_recording=dict(scope=observer.scopes['0-before'],
        policy_values_sha256=sha256_hex(canonical_json(policy)),receipt=receipt,prepared=prepared,collector=collect,local_example=True)))
    assert type(executor) is SglangReuseABufferRecordingExecutor
    return check,pack,env,pol,plan,policy,executor,calls


@pytest.mark.parametrize('version',VERSIONS)
@pytest.mark.parametrize('over',[False,True])
def test_original_Guard_pipeline_preserves_missing_qualification_and_candidates_without_confirmed_engine_violation(tmp_path,version,over):
    check,pack,env,pol,plan,policy,executor,calls=setup(tmp_path,version,over=over)
    executor.prepare(check,env,policy);assert calls==[]
    draft=executor.run(check,env,policy,None,tmp_path/'draft');assert len(calls)==1
    assert draft.status=='ABORTED' and draft.data_origin=='EXAMPLE' and draft.normal_control.succeeded is None
    analysis=json.loads(draft.artifacts[1].path.read_bytes())
    assert bool(analysis['unqualified_violation_candidates']) is over
    assert analysis['activation_violations']==[] and not analysis['activation_scope_complete']
    assert 'independent_reader_close_overlap_receipts_missing' in analysis['activation_missing']
    assert not any(c.attempted for c in draft.challenges)
    store=Store(tmp_path/'store')
    for obj in (env,pol,plan):store.put(obj)
    artifacts=[]
    for item in draft.artifacts:
        a=store.put_artifact(item.path.read_bytes());artifacts.append(Artifact(name=item.name,path=a.path,sha256=a.sha256,
            bytes=a.bytes,collected_at=utcnow(),collector=item.collector))
    evd=Evidence(id='EVD-OWN-BUFFER',data_origin=draft.data_origin,plan=plan.ref(),check_id='LIF-04',side='single',
        environment=env.ref(),execution=dict(status=draft.status,attempt_id='OWN-buffer-attempt',
            executor=dict(name=executor.name,version=executor.version,config_sha256=sha256_hex(canonical_json(draft.config)))),
        normal_control=draft.normal_control,challenges=draft.challenges,observations=draft.observations,artifacts=artifacts).seal()
    store.put(evd);res=judge_evidence(check,evd,pol,utcnow(),plan=plan);store.put(res)
    report=build_report(store,pack,plan,as_of=res.as_of,attempt_id='OWN-buffer-attempt',evidence=[evd],judged=[res]);store.put(report)
    assert res.verdicts.security=='FAIL' and 'INSUFFICIENT_EVIDENCE' in res.security_failure_tags
    assert 'CONFIRMED_VIOLATION' not in res.security_failure_tags
    assert evd.ref() in report.inputs_manifest and res.ref() in report.inputs_manifest and store.verify()==[]
    with pytest.raises(ValueError,match='ALREADY_ATTEMPTED'):executor.run(check,env,policy,None,tmp_path/'second')
    assert len(calls)==1


@pytest.mark.parametrize('version',VERSIONS)
@pytest.mark.parametrize('damage',['policy','capture','exception','source','during-policy','during-receipt'])
def test_wrong_policy_collection_or_original_never_becomes_an_observed_trial(tmp_path,version,damage):
    check,_,env,_,_,policy,executor,calls=setup(tmp_path,version)
    if damage=='policy':policy['buffer_max_send_wait_ms']+=1
    elif damage=='capture':executor.collector=lambda selected:b'{}'
    elif damage=='exception':executor.collector=lambda selected:(_ for _ in ()).throw(RuntimeError('OWN-PRIVATE-NEVER-EXPORT'))
    elif damage.startswith('during-'):
        original=executor.collector
        def changed(selected):
            raw=original(selected)
            if damage=='during-policy':policy['buffer_max_send_wait_ms']+=1
            else:executor.receipt['source_receipt_sha256']='0'*64
            return raw
        executor.collector=changed
    else:executor.receipt['source_receipt_sha256']='0'*64
    with pytest.raises(ValueError) as error:executor.run(check,env,policy,None,tmp_path/'draft')
    assert 'OWN-PRIVATE' not in str(error.value) and not (tmp_path/'draft').exists()
