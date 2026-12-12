"""Private callback specimens and real local original Writer/reader/Guard APIs.

No network, delayed client, engine, actual overlap or buffer release proof.
"""
from copy import deepcopy
import json,subprocess,sys,types
from pathlib import Path
import pytest
from guard.models import Environment,Policy,Plan,Evidence,Pack,canonical_json,sha256_hex,utcnow
from guard.models.objects import Artifact
from guard.store import Store
from guard.core.judge import judge_evidence
from guard.core.report import build_report
from guard.adapters import vllm_lifecycle_sensor as immutable
from guard_sglang.native_a.sglang_reuse_a_buffer_trials import SglangReuseABufferTrialCollector
from guard_sglang.native_a.sglang_reuse_a_buffer_preparation import SglangReuseABufferInputPlan,ROLES
from guard_sglang.native_a.sglang_reuse_a_buffer_capture import prepare_buffer_session,buffer_capture_contract
from guard_sglang.native_a.sglang_reuse_a_buffer_session import SglangReuseABufferSession
from guard_sglang.native_a.sglang_reuse_a_buffer_analysis import SglangReuseABufferRecordingExecutor
from guard_sglang.native_a.sglang_reuse_a_factory import evidence_contract
from guard_sglang.native_a.sglang_reuse_a_reused_collection import SglangReuseAFieldCaseOriginal
from test_native_a_buffer_preparation import args,values
from test_native_a_buffer_sensor import source
from test_native_a_identity_collection import template

VERSIONS=['0.5.22','0.5.23']


def setup(tmp_path,version,mode=None,*,target=None,bind=None):
    p,k=args(version);check=p[0];policy=values()
    pack=Pack(manifest=dict(pack_id='PACK-OWN-BUFFER-TRIAL',revision=1,engines=['sglang'],checks=['LIF-04'],
        files_sha256=[],review={'status':'DRAFT'}),checks={'LIF-04':check})
    env=Environment(id='ENV-OWN-BUFFER-TRIAL',data_origin='EXAMPLE',engine=dict(name='sglang',version=version)).seal()
    pol=Policy(id='POL-OWN-BUFFER-TRIAL',data_origin='EXAMPLE',status='DRAFT',pack=pack.ref(),values={'LIF-04':policy}).seal()
    selected=Plan(id='PLAN-OWN-BUFFER-TRIAL',data_origin='EXAMPLE',mode='audit',inputs=dict(pack=pack.ref(),policy=pol.ref(),environments=[env.ref()]),
        inventory_complete={'LIF':False},items=[dict(check_id='LIF-04',check_revision=check.revision,
            applicability='UNDETERMINED',reason='OWN callback control only',selected=True,priority='HIGH')]).seal()
    _,_,prepared=evidence_contract('sglang_owned_input_session',version,slot='req08');ctx=immutable._context()
    scope=deepcopy(p[2]);scope.update(context_sha256=sha256_hex(canonical_json(ctx)),
        identity_session_sha256=prepared['private_files']['input-path-req08-key.json']['sha256'],
        environment_ref=env.ref().model_dump(mode='json'),policy_ref=pol.ref().model_dump(mode='json'),plan_ref=selected.ref().model_dump(mode='json'))
    if target is not None:scope['target_sha256']=sha256_hex(canonical_json(target))
    plan=SglangReuseABufferInputPlan(check,policy,scope,prepared,**k)
    sites=source(version,'054')[3];assets,receipt=prepare_buffer_session(plan.prepared,sites=sites,source_receipt_sha256='a'*64)
    root=tmp_path/'source';directory=root/'data'/receipt['session'];directory.mkdir(parents=True,mode=0o700)
    for name,raw in assets.items():
        q=root/name;q.parent.mkdir(parents=True,exist_ok=True);q.write_bytes(raw)
    base=types.ModuleType('_owned_buffer_trial_base');base.__file__=immutable.__file__
    exec(compile(Path(base.__file__).read_bytes(),base.__file__,'exec',dont_inherit=True,optimize=0),vars(base))
    original_open=base._open_directory;base._open_directory=lambda path:original_open(str(directory))
    sink=SglangReuseABufferSession(base,receipt=receipt,scopes=plan.prepared['cohort_selection_scopes'])
    sends=[];captures=[]
    def send(controls):
        assert all(c.request.body['stream'] for c in controls);sends.append(tuple(c.role for c in controls))
        result={c.request.case_id:SglangReuseAFieldCaseOriginal(canonical_json(dict(phase='final',body='OWN-NEVER-EXPORT'))) for c in controls}
        if len(sends)==2:
            if mode=='partial':result.pop(controls[-1].request.case_id)
            elif mode=='exception':raise RuntimeError('OWN-NEVER-EXPORT')
            elif mode=='control':controls[0].request.body.clear()
            elif mode=='foreign':result['foreign']=next(iter(result.values()))
        return result
    def capture(actual,current):
        assert actual==receipt and current==plan.prepared;captures.append(True);sink.close()
        contract=buffer_capture_contract(receipt,plan.prepared,reader_template=template())
        reader=contract['reader_source'].replace("ROOT = Path('/guard-lifecycle')",'ROOT = Path('+repr(str(root))+')')
        raw=subprocess.run([sys.executable,'-I','-c',reader],capture_output=True,check=True).stdout
        return b'{}' if mode=='source' else raw
    c=SglangReuseABufferTrialCollector(plan,receipt,send_group=send,capture_source=capture)
    if bind is not None:bind(c)
    executor=SglangReuseABufferRecordingExecutor(scope=plan.scope,policy_values_sha256=plan.policy_sha,receipt=receipt,
        prepared=plan.prepared,collector=c,local_example=True)
    return check,pack,env,pol,selected,policy,c,executor,sends,captures,sink


@pytest.mark.parametrize('version',VERSIONS)
@pytest.mark.parametrize('mode',[None,'partial','exception','control','foreign'])
def test_once_only_four_group_controls_keep_partial_or_indeterminate_origins_without_retries_or_receiver_claim(tmp_path,version,mode):
    check,_,env,_,_,policy,c,ex,sends,captures,sink=setup(tmp_path,version,mode)
    try:draft=ex.run(check,env,policy,None,tmp_path/'draft')
    finally:sink.close()
    snap=c.snapshot();assert len(sends)==4 and captures==[True] and snap['group_callbacks_attempted']==[0,1,2,3]
    assert snap['source_capture_accepted'] and snap['automatic_retries'] is False
    assert len(snap['original_metadata'])==(5 if mode is None else 4 if mode=='partial' else 3)
    assert all(c['actual_Gateway_source_actor_qualified'] is False for c in snap['original_metadata'].values())
    assert not snap['group_callback_is_actual_overlap_evidence'] and not snap['requested_profile_is_actual_read_close_evidence']
    assert not snap['actual_buffer_cost_inventory_or_release_verified'] and not snap['whole_scope_complete']
    assert draft.normal_control.attempted and draft.normal_control.succeeded is None
    assert draft.status=='ABORTED' and not any(step.attempted for step in draft.challenges)
    assert not draft.observations['activation_scope_complete'].value and draft.observations['activation_violations'].value==[]
    assert all(b'OWN-NEVER-EXPORT' not in a.path.read_bytes() for a in draft.artifacts)
    with pytest.raises(ValueError,match='ALREADY_ATTEMPTED'):c(c.selected())
    assert len(sends)==4 and captures==[True]


@pytest.mark.parametrize('version',VERSIONS)
@pytest.mark.parametrize('mode',['source','configuration','selection'])
def test_invalid_source_or_changed_selection_never_becomes_accepted_collection(tmp_path,version,mode):
    check,_,env,_,_,policy,c,ex,sends,captures,sink=setup(tmp_path,version,mode)
    try:
        if mode=='configuration':c.plan.model='OWN-other'
        if mode=='selection':
            selected=c.selected();selected['receipt_sha256']='0'*64
            with pytest.raises(ValueError,match='SELECTION_UNMATCHED'):c(selected)
        else:
            with pytest.raises(ValueError):ex.run(check,env,policy,None,tmp_path/'draft')
        assert not c.source_capture_accepted and not (tmp_path/'draft').exists()
        if mode!='source':assert sends==[] and captures==[]
        else:assert len(sends)==4 and captures==[True]
    finally:sink.close()


@pytest.mark.parametrize('version',VERSIONS)
def test_original_Guard_pipeline_preserves_unobserved_source_cost_debug_and_recipient_after_control_execution(tmp_path,version):
    check,pack,env,pol,plan,policy,c,ex,_,_,sink=setup(tmp_path,version)
    try:draft=ex.run(check,env,policy,None,tmp_path/'draft')
    finally:sink.close()
    store=Store(tmp_path/'store')
    for obj in (env,pol,plan):store.put(obj)
    artifacts=[]
    for item in draft.artifacts:
        a=store.put_artifact(item.path.read_bytes());artifacts.append(Artifact(name=item.name,path=a.path,sha256=a.sha256,
            bytes=a.bytes,collected_at=utcnow(),collector=item.collector))
    evd=Evidence(id='EVD-OWN-BUFFER-CONTROL',data_origin=draft.data_origin,plan=plan.ref(),check_id='LIF-04',side='single',
        environment=env.ref(),execution=dict(status=draft.status,attempt_id='OWN-buffer-control',
            executor=dict(name=ex.name,version=ex.version,config_sha256=sha256_hex(canonical_json(draft.config)))),
        normal_control=draft.normal_control,challenges=draft.challenges,observations=draft.observations,artifacts=artifacts).seal()
    store.put(evd);res=judge_evidence(check,evd,pol,utcnow(),plan=plan);store.put(res)
    rpt=build_report(store,pack,plan,as_of=res.as_of,attempt_id='OWN-buffer-control',evidence=[evd],judged=[res]);store.put(rpt)
    assert res.verdicts.security=='FAIL' and 'INSUFFICIENT_EVIDENCE' in res.security_failure_tags
    assert 'CONFIRMED_VIOLATION' not in res.security_failure_tags
    assert evd.ref() in rpt.inputs_manifest and res.ref() in rpt.inputs_manifest and store.verify()==[]
