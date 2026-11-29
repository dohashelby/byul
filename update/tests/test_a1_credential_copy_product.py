"""PLT12 uses existing registry/reader/CLI; all Pod/producer inputs EXAMPLE."""
from copy import deepcopy
from datetime import timedelta
from pathlib import Path
import base64,json,socket,subprocess
import pytest
from typer.testing import CliRunner
from guard.adapters.vllm import VllmAdapter
from guard.cli import app
from guard.executors import credential_copy_contract as contract,kubernetes_credential_copy as copy_executor,run_binding
from guard.executors.kubernetes_observation import KubernetesRequiredEventExecutor
from guard.executors.owned_capture import _FILE_READER,MAX_BYTES
from guard.executors.kubernetes_lifecycle_capture import supervised_source
from guard.models import DataOrigin,ExecStatus,canonical_json,load_pack,sha256_hex,utcnow
from guard.runtime import kubernetes_http as http
from guard.store import Store
from tests.run_binding_support import for_pack, run_table_toml
from tests.builders import assert_unconfirmed_security_failure, baseline_pack,policy,T0
from tests.test_a1_credential_copy_contract import example
from tests.test_a1_required_event_product import World as OriginalWorld,PRIVATE
from tests.test_kubernetes_request_binding import env
from tools.build_kubernetes_credential_copy_pack import derive


class World(OriginalWorld):
    def _packet(self):
        packet=deepcopy(self.copy_packet);packet['recorded_at']=utcnow().isoformat()
        if self.mode=='missing-event':packet['events']=[r for r in packet['events'] if r['type']!='TREATMENT_CLAIM']
        if self.mode=='reuse-allowed':packet['events'][2]['outcome']='allowed'
        if self.mode=='treatment-failed':packet['events'][1]['outcome']='failed'
        if self.mode=='duplicate-event':packet['events'].append(deepcopy(packet['events'][1]))
        if self.mode=='event-conflict':
            row=deepcopy(packet['events'][1]);row['outcome']='failed';packet['events'].append(row)
        if self.mode=='wrong-recipient':packet['events'][1]['recipient_id']='f'*32
        if self.mode=='wrong-source':packet['source_sha256']='f'*64
        if self.mode=='raw-field':packet['events'][0]['credential_value']=PRIVATE
        if self.mode=='trust-claim':packet['producer_authenticated']=True
        if self.mode=='partial':packet['declared_complete']=False
        if self.mode=='empty':packet['events']=[]
        if self.mode=='after-invalid' and self.reads>1:packet['schema']='unsupported'
        if self.mode=='producer-changed' and self.reads>1:packet['producer_id']='f'*32
        if self.mode in {'restart','pod-replaced'} and self.reads>1:self.after_exec=True
        return packet

    def runner(self,argv,**kwargs):
        if 'input_bytes' in kwargs:raise AssertionError('PLT12 read-only consumer sent an HTTP/issuer/reuse request')
        if 'exec' in argv:
            self.reads+=1;command=argv[argv.index('--')+1:]
            assert command[:5]==['python3','-I','-S','-B','-c'] and command[5]==supervised_source(_FILE_READER)
            assert command[7:]==['/guard-observation/data/'+self.values['copy_record_session']+'/required-events.json',str(MAX_BYTES)]
            assert '--container=engine' in argv and '-i' not in argv and '-t' not in argv
            if self.mode=='missing' or self.mode=='recovered' and self.reads==1 or self.mode=='final-missing' and self.reads==2:raise OSError(PRIVATE)
            raw=canonical_json(self._packet());identity={'device':1,'inode':2,'size':len(raw),'mtime_ns':3,'ctime_ns':4}
            value={'schema':'guard-container-file/2','source_complete':True,'file_identity_stable':True,'truncated':False,
                'nofollow_components':True,'regular_file':True,'raw_base64':base64.b64encode(raw).decode(),
                'raw_retained_bytes':len(raw),'raw_retained_sha256':sha256_hex(raw),'file_before':identity,'file_after':identity,'path_after':identity}
            pipe={'complete':True,'bounded_at_source':True,'timed_out':False,'truncated':False}
            if self.mode=='record-cleanup':pipe.update(pipes_closed=False,read_errors=['child_reap'])
            return {'returncode':0,'stdout_bytes':canonical_json(value),'stderr_bytes':PRIVATE.encode(),'capture':pipe}
        return super().runner(argv,**kwargs)


def inputs(tmp_path,mode='normal'):
    environment=env();world=World(environment,mode);inventory,values,packet,_=example()
    values['copy_environment_sha256']=environment.ref().sha256
    values['copy_target_sha256']=sha256_hex(canonical_json(world.target))
    packet.update(environment_ref=environment.ref().model_dump(mode='json'),target_sha256=values['copy_target_sha256'])
    if mode=='late':inventory['copies'][0]['deadline_at']=(utcnow()-timedelta(seconds=1)).isoformat()
    if mode=='retention':
        inventory['copies'][0]['retention_exception']={'exception_id':'f'*32,'expires_at':values['copy_validity_end'],'restrictions_required':['access-denied','audited']}
        packet['events'][1].update(outcome='retained',restriction_claims=['access-denied','audited'])
    path=tmp_path/'copy-inventory.json';path.write_bytes(canonical_json(inventory))
    values['copy_inventory_sha256']=sha256_hex(path.read_bytes());packet['inventory_sha256']=values['copy_inventory_sha256']
    world.copy_packet=packet;world.values=values
    receipt=derive(baseline_pack().path,tmp_path/'pack');pack=load_pack(tmp_path/'pack')
    if 4 in run_binding.stages_for(pack.checks['PLT-12']):
        values['copy_treatments']=contract.treatments(inventory)
        values['copy_policy_sha256']=sha256_hex(canonical_json(for_pack(pack,'PLT-12',values)))
        inventory['policy_sha256']=packet['policy_sha256']=values['copy_policy_sha256']
        path.write_bytes(canonical_json(inventory))
        values['copy_inventory_sha256']=packet['inventory_sha256']=sha256_hex(path.read_bytes())
    return environment,world,values,pack,receipt,path


@pytest.mark.parametrize('mode',['normal','reuse-allowed','treatment-failed','late','retention','missing-event','duplicate-event','event-conflict',
    'wrong-recipient','wrong-source','raw-field','trust-claim','partial','empty','after-invalid','producer-changed','missing','recovered',
    'final-missing','restart','pod-replaced','record-cleanup','owner-unbound','attachment'])
def test_existing_registry_cli_copy_records_and_exact_refs(tmp_path,monkeypatch,mode):
    # 모의 사건 생성과 실제 run-binding 계산이 같은 시계에서 시작하도록 고정한다.
    # fixture 준비가 초 경계를 넘더라도 정상 사건을 실행 창 이전으로 만들지 않는다.
    clock=utcnow()
    for path in ('tests.test_a1_credential_copy_contract.utcnow',
                 'tests.test_a1_credential_copy_product.utcnow',
                 'guard.application.utcnow','guard.core.run.utcnow'):
        monkeypatch.setattr(path,lambda:clock)
    environment,world,values,pack,receipt,inventory_path=inputs(tmp_path,mode)
    monkeypatch.setattr(http,'capture_pipes',world.runner);monkeypatch.setattr(copy_executor,'capture_pipes',world.runner)
    if mode=='owner-unbound':
        original_read=copy_executor.RequiredEventReader.read_file
        def unbound(*args,**kwargs):
            raw,provenance=original_read(*args,**kwargs);return raw,{**provenance,'owner_binding_verified':False}
        monkeypatch.setattr(copy_executor.RequiredEventReader,'read_file',unbound)
    def forbidden(*args,**kwargs):raise AssertionError('unexpected network/subprocess outside existing selected reader')
    monkeypatch.setattr(subprocess,'Popen',forbidden);monkeypatch.setattr(socket,'socket',forbidden)
    if mode=='attachment':
        original=Path.open
        def open_file(path,*args,**kwargs):
            if path.name=='probe_log.jsonl' and args and args[0]=='w':raise OSError(PRIVATE)
            return original(path,*args,**kwargs)
        monkeypatch.setattr(Path,'open',open_file)
    pol=policy(pack.ref(),scope={'include':['PLT-12']},values={'PLT-12':for_pack(pack,'PLT-12',values)})
    for name,value in [('environment',environment.to_dict()),('policy',pol.to_dict()),('target',world.target)]:
        (tmp_path/(name+'.json')).write_bytes(canonical_json(value))
    cfg=tmp_path/'guard.toml';cfg.write_text('[executors]\nrequired_event_record="kubernetes"\n[adapter]\nname="vllm"\n[required_event_record]\ntarget='
        +json.dumps(str(tmp_path/'target.json'))+'\ncopy_inventory='+json.dumps(str(inventory_path))+'\n'+run_table_toml(pack,'PLT-12',values),encoding='utf-8')
    runner=CliRunner();common=['--store',tmp_path/'store','--config',cfg]
    def cli(args,code=0):
        result=runner.invoke(app,list(map(str,args)));assert result.exit_code==code,(args,result.output,result.exception)
        assert PRIVATE not in result.output
    cli(['select','--pack',pack.path,'--env',tmp_path/'environment.json','--policy',tmp_path/'policy.json',*common])
    plan,=Store.read_only(tmp_path/'store').iter_kind('PLAN');assert next(i for i in plan.items if i.check_id=='PLT-12').selected
    # Existing CLI deliberately returns 1 when owned capture cleanup is incomplete.
    cli(['run','--plan',plan.id,'--pack',pack.path,*common],1 if mode=='record-cleanup' else 0)
    cli(['judge','--plan',plan.id,'--as-of',T0.isoformat(),*common]);cli(['report','--plan',plan.id,'--as-of',T0.isoformat(),'--json',tmp_path/'report.json',*common]);cli(['verify',*common])
    store=Store.read_only(tmp_path/'store');evd,=store.iter_kind('EVD');result,=store.iter_kind('RES')
    assert evd.data_origin.value=='EXAMPLE' and evd.normal_control.attempted is False and evd.normal_control.succeeded is None
    assert_unconfirmed_security_failure(result)
    assert result.verdicts.functional == result.verdicts.performance == "UNKNOWN"
    assert all(evd.observations[key].value is False for key in ('copy_producer_authenticated','copy_membership_verified','copy_treatment_verified','copy_reuse_enforcer_verified','copy_issuer_verified','copy_scope_complete'))
    assert world.sent==[] and receipt['unchanged_definition_bytes']==76 and not receipt['full_PLT12_complete']
    rows=evd.observations['copy_event_declarations'].value
    if mode=='normal':assert len(rows)==4 and evd.execution.status.value=='COMPLETED' and world.reads==2
    if mode=='duplicate-event':assert len(rows)==4
    if mode=='reuse-allowed':assert evd.observations['copy_reuse_candidates'].value[0]['declared_reuse_allowed']
    if mode=='treatment-failed':assert evd.observations['copy_treatment_candidates'].value[0]['declared_failure']
    if mode=='late':assert evd.observations['copy_treatment_candidates'].value[0]['declared_deadline_exceeded']
    if mode=='retention':assert evd.observations['copy_treatment_candidates'].value[0]['declared_restricted_retention_match']
    if mode in {'after-invalid','final-missing','restart','pod-replaced','record-cleanup','attachment'}:assert rows
    if mode in {'after-invalid','final-missing','restart','pod-replaced','record-cleanup','missing','partial','empty','event-conflict','wrong-recipient','wrong-source','raw-field','trust-claim','missing-event','producer-changed','recovered','owner-unbound','attachment'}:
        assert evd.execution.status.value=='ABORTED'
    assert bool(evd.execution.cleanup_errors)==(mode=='record-cleanup')
    assert PRIVATE not in canonical_json(evd.to_dict()).decode()
    for artifact in evd.artifacts:assert PRIVATE.encode() not in (tmp_path/'store'/artifact.path).read_bytes()
    objects=[o for kind in ('ENV','POL','PLAN','EVD','RES','RPT') for o in store.iter_kind(kind)];assert len(objects)==6
    cli(['evidence','export','--store',tmp_path/'store','--output',tmp_path/'bundle.zip'])
    cli(['evidence','restore','--bundle',tmp_path/'bundle.zip','--destination',tmp_path/'restored'])
    restored=Store.read_only(tmp_path/'restored');assert all(restored.resolve(o.ref()).to_dict()==o.to_dict() for o in objects)
    cli(['judge','--plan',plan.id,'--as-of',T0.isoformat(),'--store',tmp_path/'restored','--config',cfg])
    assert [r.ref() for r in Store.read_only(tmp_path/'restored').iter_kind('RES')]==[result.ref()]
    cli(['verify','--store',tmp_path/'restored','--config',cfg])


def test_original_PLT12_question_criteria_and_other_definitions_preserved(tmp_path):
    _,_,_,pack,receipt,_=inputs(tmp_path)
    seed=baseline_pack().path
    for path in seed.rglob('*'):
        if path.is_file() and path.name!='pack.yaml' and path.relative_to(seed).as_posix()!='checks/PLT-12.yaml':
            assert (pack.path/path.relative_to(seed)).read_bytes()==path.read_bytes()
    import yaml
    old=yaml.safe_load((seed/'checks/PLT-12.yaml').read_text(encoding='utf-8'))
    new=yaml.safe_load((pack.path/'checks/PLT-12.yaml').read_text(encoding='utf-8'))
    for key in ('question','normal_control','challenge_steps','satisfied_if','fail_criteria','unknown_criteria','method_and_evidence'):
        assert new[key]==old[key]
    assert receipt['unchanged_definition_bytes']==76


@pytest.mark.parametrize('change',['env','target','inventory','window','source-type','session','delay-bool','unknown','actual-lab','profile'])
def test_configuration_binding_rejected_before_any_remote_io(tmp_path,monkeypatch,change):
    from guard.adapters.vllm import VllmAdapter
    from guard.executors.kubernetes_observation import KubernetesRequiredEventExecutor
    environment,world,values,pack,_,path=inputs(tmp_path)
    if change=='env':values['copy_environment_sha256']='f'*64
    elif change=='target':values['copy_target_sha256']='f'*64
    elif change=='inventory':values['copy_inventory_sha256']='f'*64
    elif change=='window':values['copy_validity_end']=values['copy_validity_start']
    elif change=='source-type':values['copy_record_source_sha256']=True
    elif change=='session':values['copy_record_session']='../not-supported'
    elif change=='delay-bool':values['copy_max_record_delay_ms']=True
    elif change=='unknown':values['new_policy']=None
    elif change=='actual-lab':world.target['lab']=False;values['copy_target_sha256']=sha256_hex(canonical_json(world.target))
    target=tmp_path/'target.json';target.write_bytes(canonical_json(world.target))
    def forbidden(*args,**kwargs):raise AssertionError('configuration caused remote IO')
    executor=KubernetesRequiredEventExecutor({'target':str(target),'copy_inventory':str(path)},runner=forbidden,environ={})
    check=pack.checks['PLT-12']
    if change=='profile':check=check.model_copy(update={'collection_profile':'kubernetes-required-event-record-observation-v1'})
    with pytest.raises(ValueError,match='COPY_'):
        executor.run(check,environment,values,VllmAdapter(),tmp_path/'work')


def test_read_only_copy_profile_never_loads_role_keys(tmp_path):
    from guard.adapters.vllm import VllmAdapter
    from guard.executors.kubernetes_observation import KubernetesRequiredEventExecutor
    environment,world,values,pack,_,path=inputs(tmp_path)
    target=tmp_path/'target.json';target.write_bytes(canonical_json(world.target))
    class NoCredentialReads(dict):
        def get(self,*args,**kwargs):raise AssertionError('copy consumer read a credential')
        def __getitem__(self,key):raise AssertionError('copy consumer read a credential')
    executor=KubernetesRequiredEventExecutor({'target':str(target),'copy_inventory':str(path),
        'roles':{'allowed':{'key_env':'UNUSED_ACTUAL_KEY'}}},runner=world.runner,environ=NoCredentialReads())
    draft=executor.run(pack.checks['PLT-12'],environment,values,VllmAdapter(),tmp_path/'work')
    assert draft.normal_control.attempted is False and world.sent==[]
    assert draft.observations['copy_producer_authenticated'].value is False


def test_copy_collection_reuses_bound_file_digest(tmp_path, monkeypatch):
    from guard.adapters.vllm import VllmAdapter

    environment, world, values, pack, _, inventory = inputs(tmp_path)
    target = tmp_path / 'target.json'
    target.write_bytes(canonical_json(world.target))
    file_bytes = []

    def runner(argv, **kwargs):
        response = world.runner(argv, **kwargs)
        if 'exec' in argv:
            packet = json.loads(response['stdout_bytes'])
            file_bytes.append(base64.b64decode(packet['raw_base64'], validate=True))
        return response

    def hash_without_rehashing_captured_files(raw):
        assert raw not in file_bytes, 'PLT-12 hashed bytes already bound by the file reader'
        return sha256_hex(raw)

    monkeypatch.setattr(copy_executor, 'sha256_hex', hash_without_rehashing_captured_files)
    executor = copy_executor.KubernetesCredentialCopyRecordExecutor(
        {'target': str(target), 'copy_inventory': str(inventory)}, runner=runner, environ={})
    draft = executor.run(pack.checks['PLT-12'], environment, values, VllmAdapter(), tmp_path / 'work')
    rows = draft.observations['copy_collection'].value
    assert len(rows) == len(file_bytes) == 2
    assert [row['file_bytes_sha256'] for row in rows] == [sha256_hex(raw) for raw in file_bytes]
    assert [row['file_bytes'] for row in rows] == [len(raw) for raw in file_bytes]
    assert all(row['owner_binding_verified'] for row in rows)


def snapshot_inputs(tmp_path,mode='normal',*,declared=False):
    environment,world,values,_,_,path=inputs(tmp_path,mode)
    if declared:
        environment=environment.model_copy(update={'data_origin':DataOrigin.DECLARED}).seal()
        ref=environment.ref().model_dump(mode='json')
        world.target['environment_ref']=ref
        world.copy_packet['environment_ref']=ref
        values['copy_environment_sha256']=environment.ref().sha256
    world.target['lab']=False
    digest=sha256_hex(canonical_json(world.target))
    values['copy_target_sha256']=world.copy_packet['target_sha256']=digest
    inventory=json.loads(path.read_bytes())
    values[contract.DECISION_KEY]=contract.treatments(inventory)
    business={key:values[key] for key in ('copy_max_record_delay_ms',contract.DECISION_KEY)}
    values['copy_policy_sha256']=inventory['policy_sha256']=world.copy_packet['policy_sha256']=sha256_hex(canonical_json(business))
    path.write_bytes(canonical_json(inventory))
    values['copy_inventory_sha256']=world.copy_packet['inventory_sha256']=sha256_hex(path.read_bytes())
    target=tmp_path/'target.json';target.write_bytes(canonical_json(world.target))
    pack=load_pack(Path(__file__).resolve().parents[1]/'packs/PACK-BASELINE')
    return environment,world,values,pack,{'target':str(target),'copy_inventory':str(path),'copy_record_snapshot_only':True},digest


@pytest.mark.parametrize('case', ['owned-match', 'changed-file', 'outside-observation-window', 'read-expired',
                                  'unbound', 'future-recorded-at', 'predates-owner',
                                  'no-inventory-claims', 'partial-inventory-claims'])
def test_preobserved_copy_snapshot_requires_exact_receipt(tmp_path, monkeypatch, case):
    environment, world, values, pack, cfg, digest = snapshot_inputs(tmp_path, declared=True)
    now = utcnow()
    values['copy_validity_start'] = now.isoformat()
    values['copy_validity_end'] = (now + timedelta(minutes=1)).isoformat()
    observed_from = now - timedelta(seconds=15)
    packet = deepcopy(world.copy_packet)
    recorded_at = now - timedelta(seconds=10)
    if case == 'future-recorded-at':
        recorded_at = now + timedelta(seconds=5)
    elif case == 'predates-owner':
        owner_started_at = contract.stamp(world.target['kubernetes']['engine']['started_at'])
        recorded_at = owner_started_at - timedelta(seconds=1)
        observed_from = recorded_at - timedelta(seconds=5)
    packet['recorded_at'] = recorded_at.isoformat()
    for row in packet['events']:
        row['at'] = (observed_from + timedelta(seconds=4)).isoformat()
    if case == 'outside-observation-window':
        packet['events'][0]['at'] = (observed_from - timedelta(seconds=1)).isoformat()
    if case == 'no-inventory-claims':
        other_events = [row for row in packet['events'] if row['type'] != 'COPY_INVENTORY_CLAIM']
        packet['events'] = [{**row, 'seq': index} for index, row in enumerate(other_events)]
        assert packet['events']
    if case == 'partial-inventory-claims':
        packet['declared_complete'] = False
    receipt = {'observed_from': observed_from.isoformat(), 'recorded_at': packet['recorded_at'],
               'file_sha256': sha256_hex(canonical_json(packet))}
    cfg[contract.SNAPSHOT_RECEIPT] = receipt
    if case != 'unbound':
        values[contract.SNAPSHOT_BINDING] = sha256_hex(canonical_json(receipt))
    if case in {'changed-file', 'read-expired'}:
        packet['declared_complete'] = not packet['declared_complete']
    monkeypatch.setattr(world, '_packet', lambda: packet)
    clock = now

    def runner(argv, **kwargs):
        nonlocal clock
        captured = world.runner(argv, **kwargs)
        if case == 'read-expired' and 'exec' in argv:
            clock = now + timedelta(minutes=2)
        return captured

    monkeypatch.setattr(copy_executor, 'utcnow', lambda: clock)
    executor = KubernetesRequiredEventExecutor(cfg, runner=runner, expected_target_sha256=digest)
    check = pack.checks['PLT-12']
    if case == 'unbound':
        with pytest.raises(ValueError, match='COPY_SNAPSHOT_RECEIPT_UNBOUND'):
            executor.run(check, environment, values, VllmAdapter(), tmp_path / 'work')
        assert world.reads == 0
        return
    time_error = {'future-recorded-at': 'COPY_SNAPSHOT_RECEIPT_IN_FUTURE',
                  'predates-owner': 'COPY_SNAPSHOT_RECEIPT_BEFORE_OWNER_START'}.get(case)
    if time_error is not None:
        def transport_forbidden(*args, **kwargs):
            pytest.fail('An invalid retained receipt time must be rejected before transport construction')

        monkeypatch.setattr(copy_executor.KubernetesCredentialCopyRecordExecutor, '_transport', transport_forbidden)
        with pytest.raises(ValueError, match=f'^{time_error}$'):
            executor.prepared_copy_record_snapshot(check, environment, values, expected_target_sha256=digest)
        with pytest.raises(ValueError, match=f'^{time_error}$'):
            executor.run(check, environment, values, VllmAdapter(), tmp_path / 'work')
        assert world.reads == 0
        return

    if case == 'owned-match':
        executor.prepared_copy_record_snapshot(check, environment, values, expected_target_sha256=digest)
    draft = executor.run(check, environment, values, VllmAdapter(), tmp_path / 'work')
    assert world.reads == 1 and not world.sent
    completed = case in {'owned-match', 'partial-inventory-claims'}
    assert draft.status == (ExecStatus.COMPLETED if completed else ExecStatus.ABORTED)
    assert draft.observations['copy_records_collected'].value is (case not in {'changed-file', 'read-expired'})
    assert draft.observations['copy_scope_complete'].value is False
    if case == 'outside-observation-window':
        assert 'copy_declared_event_outside_window' in draft.observations['copy_missing'].value
    if case == 'changed-file':
        row, = draft.observations['copy_collection'].value
        assert row['owner_binding_verified'] and not row['collected']
        assert row['file_bytes_sha256'] != receipt['file_sha256']
    if case == 'read-expired':
        row, = draft.observations['copy_collection'].value
        assert not row['owner_binding_verified'] and row['file_bytes_sha256'] is None
    if case == 'no-inventory-claims':
        row, = draft.observations['copy_collection'].value
        snapshot, = draft.observations['copy_record_snapshots'].value
        assert row['collected'] and row['owner_binding_verified'] and row['file_bytes_sha256'] == receipt['file_sha256']
        assert snapshot['source_event_count'] == len(packet['events']) and snapshot['packet']['events'] == []
        assert draft.observations['copy_event_declarations'].value == []
        assert draft.abort_reason == 'COPY_RECORD_SNAPSHOT_INCOMPLETE'
        artifact, = [item for item in draft.artifacts if item.name == 'probe_log.jsonl']
        summary = json.loads(artifact.path.read_text().splitlines()[-1])
        assert 'COPY_SNAPSHOT_INVENTORY_CLAIM_UNAVAILABLE' in summary['diagnostic_codes']
    if case == 'partial-inventory-claims':
        assert draft.observations['copy_event_declarations'].value
        assert 'copy_producer_declared_partial' in draft.observations['copy_missing'].value
    if case == 'owned-match':
        shift = timedelta(seconds=1)
        other_packet = deepcopy(packet)
        other_packet['session'] = '6' * 32
        other_packet['recorded_at'] = (recorded_at + shift).isoformat()
        for event in other_packet['events']:
            event['at'] = (contract.stamp(event['at']) + shift).isoformat()
        other_receipt = {'observed_from': (observed_from + shift).isoformat(), 'recorded_at': other_packet['recorded_at'],
                         'file_sha256': sha256_hex(canonical_json(other_packet))}
        other_inventory = tmp_path / 'other-copy-inventory.json'
        other_inventory.write_bytes(Path(cfg['copy_inventory']).read_bytes())
        other_cfg = {**cfg, 'copy_inventory': str(other_inventory), contract.SNAPSHOT_RECEIPT: other_receipt}
        other_values = {**values, 'copy_record_session': other_packet['session'],
                        contract.SNAPSHOT_BINDING: sha256_hex(canonical_json(other_receipt))}
        world.values = other_values
        monkeypatch.setattr(world, '_packet', lambda: other_packet)
        alternate = KubernetesRequiredEventExecutor(other_cfg, runner=runner, expected_target_sha256=digest)
        alternate.prepared_copy_record_snapshot(check, environment, other_values, expected_target_sha256=digest)
        alternate_draft = alternate.run(check, environment, other_values, VllmAdapter(), tmp_path / 'other-work')
        assert alternate_draft.status == ExecStatus.COMPLETED and world.reads == 2 and not world.sent
        assert draft.config['settings'][contract.SNAPSHOT_RECEIPT] == receipt
        assert alternate_draft.config['settings'][contract.SNAPSHOT_RECEIPT] == other_receipt
        assert draft.config['settings']['copy_inventory'] != alternate_draft.config['settings']['copy_inventory']
        assert receipt['file_sha256'] != other_receipt['file_sha256']
        assert draft.comparability.config_sha256 is not None
        assert alternate_draft.comparability.config_sha256 == draft.comparability.config_sha256

        longer_receipt = {**other_receipt, 'observed_from': observed_from.isoformat()}
        longer_cfg = {**other_cfg, contract.SNAPSHOT_RECEIPT: longer_receipt}
        longer_values = {**other_values, contract.SNAPSHOT_BINDING: sha256_hex(canonical_json(longer_receipt))}
        longer = KubernetesRequiredEventExecutor(longer_cfg, runner=runner, expected_target_sha256=digest)
        longer_draft = longer.run(check, environment, longer_values, VllmAdapter(), tmp_path / 'longer-work')
        assert longer_draft.status == ExecStatus.COMPLETED
        assert longer_draft.comparability.config_sha256 != draft.comparability.config_sha256


@pytest.mark.parametrize('mode',['normal','missing','wrong-source','pod-replaced','outside-inventory',
                                 'interleaved-sequence','source-sequence-gap','hidden-event-conflict',
                                 'duplicate-inventory-event','duplicate-unselected-event'])
def test_copy_snapshot_only_reads_exactly_one_owned_file(tmp_path,monkeypatch,mode):
    environment,world,values,pack,cfg,digest=snapshot_inputs(tmp_path,mode,declared=True)
    if mode=='outside-inventory':world.copy_packet['events'][0]['copy_id']='0'*32
    source_checksums=[]
    if mode in {'interleaved-sequence','source-sequence-gap'}:
        first_claim,unselected,*_=world.copy_packet['events']
        second_claim={**first_claim,'event_id':'a'*32,'seq':2}
        world.copy_packet['events']=[first_claim,unselected,second_claim] if mode=='interleaved-sequence' else [first_claim,second_claim]
    if mode=='hidden-event-conflict':
        inventory_claim,unselected,*_=world.copy_packet['events']
        hidden_actor=sha256_hex(b'EXAMPLE PLT-12 hidden conflict actor')[:32]
        assert hidden_actor.encode() not in canonical_json([world.copy_packet,world.target,values])
        world.copy_packet['events'].append({
            **unselected,'event_id':inventory_claim['event_id'],'seq':inventory_claim['seq'],'actor_id':hidden_actor})
    if mode in {'duplicate-inventory-event','duplicate-unselected-event'}:
        inventory_claim,unselected,*_=world.copy_packet['events']
        duplicate = inventory_claim if mode=='duplicate-inventory-event' else unselected
        world.copy_packet['events'].append(deepcopy(duplicate))

    def read_only(argv,**kwargs):
        assert 'input_bytes' not in kwargs
        output=world.runner(argv,**kwargs)
        if 'exec' in argv:
            world.after_exec=True
            raw=base64.b64decode(json.loads(output['stdout_bytes'])['raw_base64'])
            source_checksums.append((len(raw),sha256_hex(raw)))
        return output

    monkeypatch.setattr(copy_executor,'capture_pipes',read_only)
    monkeypatch.setattr(http,'capture_pipes',read_only)
    class NoCredentialReads(dict):
        def get(self,*args,**kwargs):raise AssertionError('copy snapshot read a credential')
        def __getitem__(self,key):raise AssertionError('copy snapshot read a credential')
    executor=KubernetesRequiredEventExecutor(cfg,environ=NoCredentialReads(),expected_target_sha256=digest)
    assert executor.roles()=={} and executor.keys()=={}
    draft=executor.run(pack.checks['PLT-12'],environment,values,VllmAdapter(),tmp_path/'snapshot')
    assert world.reads==1 and not world.sent
    completed=mode in {'normal','interleaved-sequence','source-sequence-gap'}
    assert draft.data_origin==DataOrigin.DECLARED and draft.status==(ExecStatus.COMPLETED if completed else ExecStatus.ABORTED)
    assert not draft.normal_control.attempted and all(not row.attempted for row in draft.challenges)
    for key in ('copy_treatment_candidates','copy_reuse_candidates','copy_issuer_declarations'):
        assert not draft.observations[key].collected
    for key in ('copy_producer_authenticated','copy_membership_verified','copy_treatment_verified',
                'copy_reuse_enforcer_verified','copy_issuer_verified','copy_scope_complete'):
        assert draft.observations[key].value is False
    if mode=='normal':
        snapshot,=draft.observations['copy_record_snapshots'].value
        record,=draft.observations['copy_event_declarations'].value
        assert snapshot['stage']=='snapshot' and snapshot['event_scope']=='copy-inventory-claims-only'
        assert snapshot['source_event_count']>1 and record['type']=='COPY_INVENTORY_CLAIM'
        attachment,=draft.observations['copy_collection'].value
        assert attachment['stage']=='snapshot' and attachment['owner_binding_verified'] and attachment['file_bytes_sha256']
    if mode in {'interleaved-sequence','source-sequence-gap'}:
        snapshot,=draft.observations['copy_record_snapshots'].value
        attachment,=draft.observations['copy_collection'].value
        events=draft.observations['copy_event_declarations'].value
        assert [row['seq'] for row in snapshot['packet']['events']]==[0,2]
        assert [(row['seq'],row['type']) for row in events]==[(0,'COPY_INVENTORY_CLAIM'),(2,'COPY_INVENTORY_CLAIM')]
        assert snapshot['source_event_count']==(3 if mode=='interleaved-sequence' else 2)
        assert source_checksums==[(attachment['file_bytes'],attachment['file_bytes_sha256'])]
        assert attachment['owner_binding_verified']
        missing=draft.observations['copy_missing'].value
        assert ('copy_declared_event_sequence_gap' in missing)==(mode=='source-sequence-gap')
        assert all(unselected['event_id'].encode() not in artifact.path.read_bytes() for artifact in draft.artifacts)
    if mode=='hidden-event-conflict':
        snapshot,=draft.observations['copy_record_snapshots'].value
        record,=draft.observations['copy_event_declarations'].value
        attachment,=draft.observations['copy_collection'].value
        assert snapshot['packet']['events']==[inventory_claim]
        assert snapshot['source_event_count']==len(world.copy_packet['events'])
        assert record['event_id']==inventory_claim['event_id'] and record['event_id_ambiguous'] is True
        assert draft.observations['copy_conflicts'].value==['copy_event_id_conflict','copy_event_sequence_conflict']
        assert 'copy_declared_event_sequence_gap' not in draft.observations['copy_missing'].value
        assert source_checksums==[(attachment['file_bytes'],attachment['file_bytes_sha256'])]
        assert draft.abort_reason=='COPY_RECORD_SNAPSHOT_INCOMPLETE'
        assert draft.artifacts
        assert all(hidden_actor.encode() not in artifact.path.read_bytes() for artifact in draft.artifacts)
    if mode in {'duplicate-inventory-event','duplicate-unselected-event'}:
        attachment,=draft.observations['copy_collection'].value
        record,=draft.observations['copy_event_declarations'].value
        assert record['event_id']==inventory_claim['event_id'] and record['event_id_ambiguous'] is False
        assert draft.observations['copy_conflicts'].value==['copy_event_sequence_conflict']
        assert source_checksums==[(attachment['file_bytes'],attachment['file_bytes_sha256'])]
        assert draft.abort_reason=='COPY_RECORD_SNAPSHOT_INCOMPLETE'
        assert all(unselected['event_id'].encode() not in artifact.path.read_bytes() for artifact in draft.artifacts)
    if mode in {'missing','wrong-source','pod-replaced'}:
        assert draft.observations['copy_record_snapshots'].collected is False
    assert all(PRIVATE.encode() not in artifact.path.read_bytes() for artifact in draft.artifacts)


@pytest.mark.parametrize('damage',['no-exact-target','old-lab','roles','obs01','obs01-option','policy','inventory'])
def test_copy_snapshot_opt_in_rejects_unbound_or_sibling_configuration(tmp_path,damage):
    environment,world,values,pack,cfg,digest=snapshot_inputs(tmp_path)
    if damage=='roles':cfg['roles']={'allowed':'UNUSED'}
    if damage=='obs01-option':cfg['record_snapshot_only']=True
    if damage=='policy':values['copy_policy_sha256']='f'*64
    if damage=='inventory':values['copy_inventory_sha256']='f'*64
    if damage=='old-lab':
        world.target['lab']=True
        Path(cfg['target']).write_bytes(canonical_json(world.target))
        digest=values['copy_target_sha256']=sha256_hex(canonical_json(world.target))
    executor=KubernetesRequiredEventExecutor(cfg,runner=world.runner,
        expected_target_sha256=None if damage=='no-exact-target' else digest)
    check=pack.checks['OBS-01' if damage=='obs01' else 'PLT-12']
    with pytest.raises(ValueError,match='COPY_'):
        executor.run(check,environment,values,VllmAdapter(),tmp_path/'snapshot')
    assert not world.calls and not world.reads and not world.sent


@pytest.mark.parametrize('case,error', [
    ('ordinary', None),
    ('foreign-model-revision', 'KUBERNETES_HTTP_BINDING_UNAVAILABLE'),
    ('over-budget', 'KUBERNETES_HTTP_BINDING_UNAVAILABLE'),
    ('unbound-session', 'COPY_POLICY_INVALID'),
    ('inventory-hash', 'COPY_CONFIGURATION_INVALID'),
    ('target-pin', 'COPY_CONFIGURATION_INVALID'),
    ('legacy-stage', 'COPY_RECORD_SNAPSHOT_CONFIGURATION_INVALID'),
])
def test_copy_snapshot_preparation_checks_bound_declarations_without_collecting(tmp_path, monkeypatch, case, error):
    from guard.models.checkdef import PolicyParam

    def forbidden(*args, **kwargs):
        pytest.fail('PLT-12 preparation must not contact the target or read the copy records')

    monkeypatch.setattr(http.KubernetesHTTP, '_verify', forbidden)
    monkeypatch.setattr(http.KubernetesHTTP, '__call__', forbidden)
    monkeypatch.setattr(copy_executor.RequiredEventReader, 'read_file', forbidden)
    environment, world, values, pack, cfg, digest = snapshot_inputs(tmp_path)
    check = pack.checks['PLT-12']
    if case == 'foreign-model-revision':
        world.target['model_mapping']['revision'] = 'EXAMPLE-other-revision'
        raw = canonical_json(world.target)
        Path(cfg['target']).write_bytes(raw)
        digest = values['copy_target_sha256'] = sha256_hex(raw)
    elif case == 'over-budget':
        cfg['max_duration_seconds'] = 301
    elif case == 'unbound-session':
        values['copy_record_session'] = 'invalid'
    elif case == 'inventory-hash':
        values['copy_inventory_sha256'] = 'f' * 64
    elif case == 'legacy-stage':
        check = check.model_copy(update={'policy_params': [
            *check.policy_params, PolicyParam(key='copy_record_session', type='str')]})

    executor = KubernetesRequiredEventExecutor(
        cfg, runner=forbidden, expected_target_sha256='0' * 64 if case == 'target-pin' else None)
    if error is None:
        executor.prepared_copy_record_snapshot(check, environment, values, expected_target_sha256=digest)
    else:
        with pytest.raises(ValueError, match=f'^{error}$'):
            executor.prepared_copy_record_snapshot(check, environment, values, expected_target_sha256=digest)


def test_copy_snapshot_rejects_same_content_target_symlink_after_preparation(tmp_path, monkeypatch):
    environment, world, values, pack, cfg, digest = snapshot_inputs(tmp_path)
    check = pack.checks['PLT-12']
    executor = KubernetesRequiredEventExecutor(cfg, runner=world.runner, expected_target_sha256=digest)
    executor.prepared_copy_record_snapshot(check, environment, values, expected_target_sha256=digest)

    target = Path(cfg['target'])
    original = target.with_name('original-target.json')
    target.rename(original)
    target.symlink_to(original.name)

    def forbidden(*args, **kwargs):
        pytest.fail('PLT-12 must reject the replaced target before constructing the transport')

    monkeypatch.setattr(copy_executor.KubernetesCredentialCopyRecordExecutor, '_transport', forbidden)
    with pytest.raises(ValueError, match='^COPY_CONFIGURATION_INVALID$'):
        executor.run(check, environment, values, VllmAdapter(), tmp_path / 'snapshot')
    assert not world.calls and not world.reads and not world.sent
