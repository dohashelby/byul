"""REQ12 canonical CLI/native selection/Ref procedure; serving is EXAMPLE."""
from copy import deepcopy
from datetime import timedelta
import json
from pathlib import Path
import shutil
import socket
import subprocess
import sys
from types import SimpleNamespace
import pytest
from typer.testing import CliRunner
from guard.adapters import vllm_lifecycle_sensor as sensor
from guard.adapters.vllm import VllmAdapter
from guard.cli import app
from guard.collectors.lifecycle import prepare_assets
from guard.executors import kubernetes_request_attempts as attempts
from guard.models import canonical_json,load_pack,sha256_hex,utcnow
from guard.runtime import kubernetes_http as http
from guard.runtime.bounded import capture_pipes
from guard.store import Store
from tests.builders import assert_unconfirmed_security_failure, baseline_pack,policy,T0
from tests.test_a1_kubernetes_model_authorization_product import World as BaseWorld
from tests.test_kubernetes_lifecycle import group,target as native_target
from tests.test_lifecycle_capture import case,external,revised
from tests.test_lifecycle_sensor import writer_factory
from tests.test_kubernetes_request_binding import target as public_target,env as public_env
from tests.test_kubernetes_sampling import World as PodWorld
from tests.test_stream_probe import _server
from tools.build_kubernetes_request_attempts_pack import derive

PRIVATE="EXAMPLE_REQ12_PRIVATE"


class World(BaseWorld):
    def add_attempt(self,rid,session,slot):
        wire=sha256_hex(rid.encode());native_text='native-'+session
        if self.mode=='duplicate-native' and slot in {'disconnect','replacement'}:native_text='native-shared'
        native=sha256_hex(native_text.encode())
        invocation=sha256_hex(('invocation-'+('shared' if self.mode=='shared-invocation' and slot in {'disconnect','replacement'} else session)).encode())
        token=sensor._ROUTE_REQUEST.set({'pid':sensor.os.getpid(),'closed':False,'request':wire,'invocation':invocation,
            'path':sha256_hex(b'/v1/completions'),'root':sha256_hex(b''),'method':sha256_hex(b'POST')})
        try:
            observer=sensor.Observer({'session':self.group.prepared['session']},'b'*64)
            selected=observer.request_selection('InputProcessor.assign_request_id',None,True,
                {'request_id':native_text,'session_id':None if self.mode=='native-unlinked' else session})
        finally:sensor._ROUTE_REQUEST.reset(token)
        def change(rows):
            start=rows[-1]['monotonic_ns'];added=[]
            def put(event,payload,delta):added.append({'event':event,'payload':payload,'monotonic_ns':start+delta})
            module='vllm.v1.engine.output_processor'
            if not any(r['event']=='MODULE' and r['payload']['module']==module for r in rows):
                put('MODULE',{'module':module,'verified':True,'source_sha256':sensor.SOURCE_SHA[module],'code_sha256':'c'*64},0)
            state={'request_sha256':native,'request_present':None,'output_state_present':None,'batch_row_present':None,'status_code':None}
            def payload(point,metadata,states=None):
                source='vllm.v1.engine.input_processor' if point.startswith('InputProcessor') else module
                return {'point':point,'phase':'RETURN','source_sha256':sensor.SOURCE_SHA[source],'requests':[{**state,**(states or {})}],
                    'metadata':metadata,'selection_observed':True,'observation_started_ns':0,'observation_finished_ns':0}
            put('NATIVE',payload('InputProcessor.assign_request_id',{'external_request_sha256':wire,'asgi_request_sha256':wire}),1)
            put('SELECTION',{'point':'InputProcessor.assign_request_id','phase':'RETURN','source_sha256':sensor.SOURCE_SHA['vllm.v1.engine.input_processor'],
                'requests':[],'metadata':{'request_selection':selected},'selection_observed':False,'observation_started_ns':0,'observation_finished_ns':0},2)
            put('NATIVE',payload('OutputProcessor.add_request',{}, {'output_state_present':True}),3)
            if slot=='disconnect':put('ASGI',{'request_sha256':wire,'phase':'DISCONNECT_RECEIVED','more_body':None},4)
            if slot in {'disconnect','replacement'}:
                put('ASGI',{'request_sha256':wire,'phase':'BODY_SEND_RETURN','more_body':True},5)
                put('ASGI',{'request_sha256':wire,'phase':'APP_RETURN','more_body':None},6)
            rows[-1:-1]=added;rows[-1]['monotonic_ns']=max(rows[-1]['monotonic_ns'],added[-1]['monotonic_ns'])
        self.group.raw_by_pid[42]=revised(self.group.raw_by_pid[42],change)

    def runner(self,argv,**kwargs):
        if 'exec' not in argv or 'input_bytes' not in kwargs:return super().runner(argv,**kwargs)
        request,=json.loads(kwargs['input_bytes'])['requests'];self.sent.append(request)
        slot=request['id'].removeprefix('req12-');body=request['body']
        assert set(body)=={'model','prompt','max_tokens','temperature','stream','session_id'} and body['prompt']=='hello'
        self.add_attempt(request['headers']['X-Request-Id'],body['session_id'],slot)
        if slot=='after' and self.mode=='after-timeout':raise TimeoutError(PRIVATE)
        closed=slot=='disconnect';text='d' if closed else json.dumps({'model':'fixture-model','choices':[{'text':PRIVATE,'finish_reason':'length'}]})
        row={'id':request['id'],'mode':request['mode'],'method':'POST','outcome':200,'body':text,'body_bytes':len(text.encode()),
            'body_sha256':sha256_hex(text.encode()),'body_truncated':False,'utf8_valid':True,'capture_complete':not closed,'eof':not closed,
            'terminal_seen':False,'content_type':'text/event-stream' if closed else 'application/json'}
        if closed:
            row.update(client_closed=True,client_close_ms=3,read_count=1,read_pause_count=0,
                read_observations=[{'seq':0,'started_ms':1,'finished_ms':2,'bytes':1}],stop_reason='client_close',relative_clock='monotonic')
            if self.mode=='close-unverified':row['client_closed']=False
            if self.mode=='wrong-response-id':row['id']='normal-first'
        if self.mode=='before-shape' and slot=='normal-first':row['body']='{}'
        pipe={'complete':True,'bounded_at_source':True,'timed_out':False,'truncated':False}
        if self.mode=='http-cleanup' and slot=='after':pipe.update(pipes_closed=False,read_errors=['child_reap'])
        return {'returncode':0,'stdout_bytes':canonical_json([row]),'stderr_bytes':PRIVATE.encode(),'capture':pipe}


def inputs(tmp_path,group,target,mode):
    env=group.env.model_copy(deep=True);env.model.id='EXAMPLE-model';env.model.revision='EXAMPLE-revision';group.env=env.seal()
    target=deepcopy(target);target['environment_ref']=group.env.ref().model_dump(mode='json')
    world=World(group,target,mode);receipt=derive(baseline_pack().path,tmp_path/'pack');pack=load_pack(tmp_path/'pack');now=utcnow()
    values={'attempt_environment_sha256':group.env.ref().sha256,'attempt_target_sha256':sha256_hex(canonical_json(world.target)),
        'attempt_validity_start':(now-timedelta(minutes=1)).isoformat(),'attempt_validity_end':(now+timedelta(minutes=1)).isoformat()}
    shutil.copytree(group.manifest_path.parent,tmp_path/'prepared')
    return world,values,pack,receipt


@pytest.mark.parametrize('mode', ['complete', 'partial', 'other-clock', 'incomplete-census', 'incomplete-file-tail',
                                  'unverified-file-owner', 'preflight-blocked', 'unapproved-profile',
                                  'scheduler-before-assignment', 'scheduler-tied-across-files'])
@pytest.mark.parametrize('profile', [attempts.attempt_sensor.PROFILE, attempts.release_sensor.PROFILE])
def test_normal_only_attempts_keep_read_only_native_scope(tmp_path, group, native_target, monkeypatch, mode, profile):
    normal_cases = ['req12-normal-first', 'req12-normal-repeat']
    world, values, pack, _ = inputs(tmp_path, group, native_target, 'actual-lab-false')
    target_path = tmp_path / 'target.json'
    target_path.write_bytes(canonical_json(world.target))
    assets_path = tmp_path / 'native-attempt'
    repository = Path(__file__).resolve().parents[2]
    prepared = prepare_assets(assets_path, repository, profile=profile)
    captured, snapshots = [], []
    context = {'pid': 42, 'start_ticks': 10, 'boot_sha256': '1' * 64, 'pid_namespace': 3,
               'time_namespace': 4, 'time_offsets_sha256': '2' * 64}

    def runner(argv, **kwargs):
        if 'exec' not in argv or 'input_bytes' not in kwargs:
            return world.runner(argv, **kwargs)
        request, = json.loads(kwargs['input_bytes'])['requests']
        assert snapshots == [True]
        assert request['id'] in normal_cases and request['mode'] == 'json'
        assert request['body']['stream'] is False and request['body']['max_tokens'] == 1
        assert 'read_profile' not in request
        result = world.runner(argv, **kwargs)
        if mode == 'partial' and request['id'] == normal_cases[1]:
            response, = json.loads(result['stdout_bytes'])
            response['outcome'] = 503
            result['stdout_bytes'] = canonical_json([response])
        return result

    class Reader:
        owner_identity = read_file = image_check = None

        def __init__(self, target, env, assets, *, read_only, request_attempts_normal_only, **kwargs):
            assert read_only is True and request_attempts_normal_only is True and target['lab'] is False
            assert assets['session'] == prepared['session']
            assert env.ref().sha256 == values['attempt_environment_sha256']
            self.binding = target['kubernetes']

        def snapshot(self):
            if mode == 'preflight-blocked':
                raise ValueError('fixture reader unavailable')
            snapshots.append(True)

        def seal_session(self):
            pytest.fail('normal-only collector must not seal the session')

        def report(self):
            return {'collection_gap': False}

    def capture(reader, target, **kwargs):
        assert snapshots == [True]
        captured.append(kwargs['prepared']['session'])
        assignment_rows = [{'event': 'START', 'seq': 0, 'monotonic_ns': 0,
                            'payload': {'profile': profile, 'context': context}}]
        scheduler_context = {**context, 'pid': 43, 'time_namespace': 9 if mode == 'other-clock' else 4}
        scheduler_rows = [{'event': 'START', 'seq': 0, 'monotonic_ns': 0,
                           'payload': {'profile': profile, 'context': scheduler_context}}]
        recorded = world.sent[:1] if mode == 'partial' else world.sent
        for i, request in enumerate(recorded, start=1):
            external = sha256_hex(request['headers']['X-Request-Id'].encode())
            session = sha256_hex(request['body']['session_id'].encode())
            native = sha256_hex(f'fixture-attempt-{i}'.encode())
            assignment_clock = i * 10
            scheduler_offset = ({'scheduler-before-assignment': -1, 'scheduler-tied-across-files': 0}.get(mode, 2)
                                if i == 1 else 2)
            assignment_rows.extend([
                {'event': 'NATIVE', 'seq': i * 2 - 1, 'monotonic_ns': assignment_clock,
                 'payload': {'point': 'InputProcessor.assign_request_id', 'phase': 'RETURN',
                    'requests': [{'request_sha256': native}], 'metadata': {'external_request_sha256': external, 'asgi_request_sha256': external}}},
                {'event': 'SELECTION', 'seq': i * 2, 'monotonic_ns': assignment_clock + 1,
                 'payload': {'point': 'InputProcessor.assign_request_id', 'phase': 'RETURN',
                    'metadata': {'request_selection': {'asgi_request_sha256': external, 'session_observed': True,
                        'selected_session_sha256': session, 'entry_path_sha256': sha256_hex(b'/v1/completions'),
                        'entry_method_sha256': sha256_hex(b'POST'), 'request_id_observed': True,
                        'selected_request_id_sha256': native, 'asgi_invocation_sha256': sha256_hex(f'fixture-invocation-{i}'.encode())}}}},
            ])
            scheduler_rows.append({'event': 'NATIVE', 'seq': i, 'monotonic_ns': assignment_clock + scheduler_offset, 'payload': {
                'point': 'Scheduler._free_request_blocks', 'phase': 'RETURN', 'metadata': {}, 'requests': [
                    {'request_sha256': native, 'request_present': False, 'output_state_present': None, 'batch_row_present': None}]}})
        return {'recorded_files_covered': mode != 'incomplete-census', 'recordings': [
            {'session_owner_match': True, 'listed_file_identity_match': True,
             'capture': {'records': rows, 'process_context_verified': True,
                         'summary': {'recording_closed': False,
                                     'incomplete_final_row': mode == 'incomplete-file-tail' and index == 1,
                                     'discarded_tail_bytes': int(mode == 'incomplete-file-tail' and index == 1)},
                         'provenance': {'owner': {'pid_namespace': 3}, 'capture_sha256': str(3 + index) * 64,
                                        'owner_binding_verified': not (mode == 'unverified-file-owner' and index == 1)}}}
            for index, rows in enumerate((assignment_rows, scheduler_rows))]}

    monkeypatch.setattr(attempts, 'KubernetesLifecycleReader', Reader)
    monkeypatch.setattr(attempts, 'capture_session', capture)
    manifest_path = (tmp_path / 'prepared' if mode == 'unapproved-profile' else assets_path) / 'manifest.json'
    executor = attempts.KubernetesRequestTerminationExecutor({attempts.NORMAL_ONLY_OPTION: True,
        'target': str(target_path), 'prepared': str(manifest_path)}, runner=runner)
    workdir = tmp_path / 'work'
    if mode == 'unapproved-profile':
        with pytest.raises(ValueError, match='TERMINATION_CONFIGURATION_INVALID'):
            executor.run(pack.checks['REQ-12'], group.env, values, VllmAdapter(), workdir)
        assert not snapshots and not captured and not world.sent and not workdir.exists()
        return
    draft = executor.run(pack.checks['REQ-12'], group.env, values, VllmAdapter(), workdir)
    summary = json.loads((workdir / 'probe_log.jsonl').read_text().splitlines()[-1])
    observations = draft.observations

    count = 0 if mode == 'preflight-blocked' else 2
    assert [request['id'] for request in world.sent] == normal_cases[:count]
    assert captured == ([] if mode == 'preflight-blocked' else [prepared['session']])
    assert not draft.challenges and summary['whole_scope_complete'] is False
    assert observations['activation_scope_complete'].value is False
    assert observations['automatic_retry_verified'].value is False
    assert observations['late_delivery_verified'].value is False
    assert observations['activation_violations'].value == []
    assert draft.normal_control.attempted is bool(count)
    assert draft.normal_control.succeeded is (mode != 'partial' if count else None)
    steps = observations['activation_steps'].value
    assert [step['step'] for step in steps] == (normal_cases if count else [])
    scheduler_cases = {'complete': normal_cases, 'partial': normal_cases[:1], 'incomplete-census': normal_cases,
                       'scheduler-before-assignment': normal_cases[1:], 'scheduler-tied-across-files': normal_cases[1:]}.get(mode, [])
    assert summary['normal_scheduler_cases'] == scheduler_cases
    assert [step['step'] for step in steps if step['scheduler_observed']] == scheduler_cases
    assert (attempts.NORMAL_NATIVE_GAP in summary['diagnostic_codes']) is (scheduler_cases != normal_cases)
    if mode == 'complete':
        for index, step in enumerate(steps, start=1):
            assert step['scheduler_source_receipt'] == {
                'request_assignment': {'recording_sha256': '3' * 64, 'event_seq': index * 2 - 1},
                'scheduler_event': {'recording_sha256': '4' * 64, 'event_seq': index},
            }
    else:
        assert all('scheduler_source_receipt' not in step for step in steps)
    if mode in {'incomplete-file-tail', 'unverified-file-owner', 'scheduler-before-assignment', 'scheduler-tied-across-files'}:
        trials = observations['request_attempt_trials'].value
        assert all(row['normal_shape_verified'] and row['capture_complete'] and row['response_body_sha256']
                   for row in trials)
    assert len(observations['request_attempt_native_events'].value) == (1 if mode == 'partial' else count)
    assert draft.status.value == ('COMPLETED' if mode == 'complete' else 'ABORTED')
    if count:
        assert summary['native']['sealed'] is False


@pytest.mark.parametrize(('assignment_seq', 'scheduler_seq', 'qualified'), [(1, 2, True), (2, 1, False)])
def test_normal_scheduler_receipt_uses_same_recording_sequence_to_order_equal_ticks(
        assignment_seq, scheduler_seq, qualified):
    capture = {'records': [{'seq': seq, 'monotonic_ns': 10} for seq in range(3)],
               'summary': {'incomplete_final_row': False, 'discarded_tail_bytes': 0},
               'provenance': {'owner_binding_verified': True, 'capture_sha256': '3' * 64}}
    match = ({'recording': 0, 'seq': assignment_seq}, {'recording': 0, 'seq': scheduler_seq})
    receipt = attempts._normal_scheduler_source_receipt({'recordings': [{'capture': capture}]}, match)
    assert receipt == ({'request_assignment': {'recording_sha256': '3' * 64, 'event_seq': assignment_seq},
                        'scheduler_event': {'recording_sha256': '3' * 64, 'event_seq': scheduler_seq}}
                       if qualified else None)


@pytest.mark.parametrize('mode', ['approved', 'offline-as-of', 'lab-target', 'target-pin', 'unapproved-profile',
                                  'model-mapping', 'duration'])
def test_normal_attempt_readiness_checks_local_bindings_without_contacting_target(
        tmp_path, group, native_target, monkeypatch, mode):
    world, values, pack, _ = inputs(tmp_path, group, native_target, 'actual-lab-false')
    target = deepcopy(world.target)
    if mode == 'lab-target':
        target['lab'] = True
    if mode == 'model-mapping':
        target.pop('model_mapping')
    target_path = tmp_path / 'target.json'
    target_path.write_bytes(canonical_json(target))
    values['attempt_target_sha256'] = sha256_hex(canonical_json(target))
    expected = '0' * 64 if mode == 'target-pin' else values['attempt_target_sha256']
    assets_path = tmp_path / 'prepared'
    if mode != 'unapproved-profile':
        assets_path = tmp_path / 'native-attempt'
        prepare_assets(assets_path, Path(__file__).resolve().parents[2], profile=attempts.attempt_sensor.PROFILE)

    def forbidden(*args, **kwargs):
        pytest.fail('normal readiness must not initialize a reader or start a process')

    monkeypatch.setattr(attempts, 'KubernetesLifecycleReader', forbidden)
    monkeypatch.setattr('subprocess.Popen', forbidden)
    cfg = {attempts.NORMAL_ONLY_OPTION: True, 'target': str(target_path), 'prepared': str(assets_path / 'manifest.json')}
    if mode == 'duration':
        cfg['max_duration_seconds'] = 301
    executor = attempts.KubernetesRequestAttemptsExecutor(cfg, runner=forbidden)
    check = pack.checks['REQ-12']
    if mode == 'approved':
        executor.prepared_normal_attempts(check, group.env, values, expected_target_sha256=expected)
    elif mode == 'offline-as-of':
        checked_at = utcnow() - timedelta(hours=1)
        values['attempt_validity_start'] = (checked_at - timedelta(minutes=1)).isoformat()
        values['attempt_validity_end'] = (checked_at + timedelta(minutes=1)).isoformat()
        executor.prepared_normal_attempts(check, group.env, values, expected_target_sha256=expected,
                                          checked_at=checked_at)
        with pytest.raises(ValueError, match='^REQUEST_ATTEMPT_NORMAL_INPUTS_INVALID$'):
            executor.prepared_normal_attempts(check, group.env, values, expected_target_sha256=expected)
        workdir = tmp_path / 'runtime'
        with pytest.raises(ValueError, match='^TERMINATION_CONFIGURATION_INVALID$'):
            executor.run(check, group.env, values, object(), workdir)
        assert not workdir.exists()
    else:
        with pytest.raises(ValueError, match='REQUEST_ATTEMPT_NORMAL_INPUTS_INVALID'):
            executor.prepared_normal_attempts(check, group.env, values, expected_target_sha256=expected)


@pytest.mark.parametrize('settings', [
    {attempts.NORMAL_ONLY_OPTION: value} for value in (False, 'true', 1, None)
] + [{attempts.NORMAL_ONLY_OPTION: True, 'common_inputs': {}}])
def test_normal_only_attempts_configuration_requires_explicit_true(settings):
    check = SimpleNamespace(id='REQ-12', collection_profile=attempts.PROFILE)
    executor = attempts.KubernetesRequestAttemptsExecutor(settings)
    with pytest.raises(ValueError, match='REQUEST_ATTEMPT_NORMAL_ONLY_CONFIGURATION_INVALID'):
        executor.validate_policy(check, {})


@pytest.mark.parametrize('mode',['normal','native-unlinked','shared-invocation','duplicate-native','native-one-missing','native-partial',
    'before-shape','after-timeout','close-unverified','wrong-response-id','engine-replaced','seal-failure','attachment','http-cleanup','actual-lab-false'])
def test_existing_plugin_canonical_cli_attempts_and_exact_refs(tmp_path,group,native_target,monkeypatch,mode):
    world,values,pack,_=inputs(tmp_path,group,native_target,mode)
    monkeypatch.setattr(http,'capture_pipes',world.runner);monkeypatch.setattr('guard.executors.kubernetes_lifecycle_capture.capture_pipes',world.runner)
    def forbidden(*a,**kw):raise AssertionError('unexpected external runtime')
    monkeypatch.setattr(subprocess,'Popen',forbidden);monkeypatch.setattr(socket,'socket',forbidden)
    if mode=='attachment':
        original=Path.open
        def open_file(path,*a,**kw):
            if path.name=='probe_log.jsonl' and a and a[0]=='w':raise OSError(PRIVATE)
            return original(path,*a,**kw)
        monkeypatch.setattr(Path,'open',open_file)
    pol=policy(pack.ref(),scope={'include':['REQ-12']},values={'REQ-12':values})
    for name,data in [('environment',group.env.to_dict()),('policy',pol.to_dict()),('target',world.target)]:
        (tmp_path/(name+'.json')).write_bytes(canonical_json(data))
    cfg=tmp_path/'guard.toml';cfg.write_text('[executors]\nrequest_termination="kubernetes"\n[adapter]\nname="vllm"\n[request_termination]\ntarget='
        +json.dumps(str(tmp_path/'target.json'))+'\nprepared='+json.dumps(str(tmp_path/'prepared/manifest.json'))+'\n',encoding='utf-8')
    runner=CliRunner();common=['--store',tmp_path/'store','--config',cfg]
    def cli(args,code=0):
        result=runner.invoke(app,list(map(str,args)));assert result.exit_code==code,(args,result.output,result.exception)
        assert PRIVATE not in result.output
    cli(['select','--pack',pack.path,'--env',tmp_path/'environment.json','--policy',tmp_path/'policy.json',*common])
    plan,=Store.read_only(tmp_path/'store').iter_kind('PLAN');assert next(i for i in plan.items if i.check_id=='REQ-12').selected
    cli(['run','--plan',plan.id,'--pack',pack.path,*common],1 if mode=='http-cleanup' else 0)
    cli(['judge','--plan',plan.id,'--as-of',T0.isoformat(),*common]);cli(['report','--plan',plan.id,'--as-of',T0.isoformat(),'--json',tmp_path/'report.json',*common]);cli(['verify',*common])
    store=Store.read_only(tmp_path/'store');e,=store.iter_kind('EVD');res,=store.iter_kind('RES')
    assert e.data_origin.value=='EXAMPLE'
    assert_unconfirmed_security_failure(res)
    assert res.verdicts.functional == res.verdicts.performance == "UNKNOWN"
    for key in ('late_delivery_verified','automatic_retry_verified','request_attempt_scope_complete'):assert e.observations[key].value is False
    trials=e.observations['request_attempt_trials'].value;bindings=e.observations['request_attempt_native_bindings'].value
    linked=mode in {'normal','shared-invocation','native-one-missing','after-timeout','seal-failure','attachment','http-cleanup'}
    assert e.observations['native_attempt_binding_observed'].value is linked
    assert bool(e.observations['request_attempt_conflict_candidates'].value)==(mode=='shared-invocation')
    assert all(c['confirmed_violation'] is False for c in e.observations['request_attempt_conflict_candidates'].value)
    assert all(row['attempt_case_id'] is None for row in e.observations['request_attempt_unbound_asgi_events'].value)
    assert len(world.sent)=={'actual-lab-false':0,'before-shape':3,'engine-replaced':1,'wrong-response-id':3,'close-unverified':4}.get(mode,5)
    if linked:
        assert len(bindings)==5
        byid={r['case_id']:r for r in trials}
        assert byid['req12-normal-first']['external_request_sha256']==byid['req12-normal-repeat']['external_request_sha256']
        assert byid['req12-disconnect']['external_request_sha256']==byid['req12-replacement']['external_request_sha256']
        assert len({t['auxiliary_session_sha256'] for t in trials})==5
    if mode=='normal':assert e.execution.status.value=='COMPLETED'
    if mode in {'native-one-missing','native-partial','after-timeout','attachment','seal-failure','http-cleanup','before-shape','close-unverified','wrong-response-id','engine-replaced','actual-lab-false'}:
        assert e.execution.status.value=='ABORTED'
    assert PRIVATE not in canonical_json(e.to_dict()).decode()
    for a in e.artifacts:assert PRIVATE.encode() not in (tmp_path/'store'/a.path).read_bytes()
    objects=[o for kind in ('ENV','POL','PLAN','EVD','RES','RPT') for o in store.iter_kind(kind)];assert len(objects)==6
    cli(['evidence','export','--store',tmp_path/'store','--output',tmp_path/'bundle.zip']);cli(['evidence','restore','--bundle',tmp_path/'bundle.zip','--destination',tmp_path/'restored'])
    restored=Store.read_only(tmp_path/'restored');assert all(restored.resolve(o.ref()).to_dict()==o.to_dict() for o in objects)
    cli(['judge','--plan',plan.id,'--as-of',T0.isoformat(),'--store',tmp_path/'restored','--config',cfg])
    assert [o.ref() for o in Store.read_only(tmp_path/'restored').iter_kind('RES')]==[res.ref()]
    cli(['verify','--store',tmp_path/'restored','--config',cfg])


def test_pack_preserves_both_branches_and_other_seventy_six_definition_bytes(tmp_path):
    seed=baseline_pack();receipt=derive(seed.path,tmp_path/'pack');pack=load_pack(tmp_path/'pack')
    assert len(pack.checks)==77 and receipt['unchanged_definition_bytes']==76 and not receipt['full_REQ12_complete']
    for key in ('question','normal_control','challenge_steps','satisfied_if','fail_criteria','unknown_criteria','legacy','method_and_evidence'):
        assert getattr(seed.checks['REQ-12'],key)==getattr(pack.checks['REQ-12'],key)
    for p in seed.path.rglob('*'):
        if p.is_file() and p.relative_to(seed.path).as_posix() not in {'pack.yaml','checks/REQ-12.yaml'}:
            assert p.read_bytes()==(pack.path/p.relative_to(seed.path)).read_bytes()


def request(transport,case,token='ab'*16):
    group='normal' if case.startswith('normal-') else 'shared' if case in {'disconnect','replacement'} else 'after'
    closed=case=='disconnect'
    value={'id':'req12-'+case,'method':'POST','mode':'sse' if closed else 'json','url':transport.endpoint.geturl()+'/v1/completions',
        'headers':{'X-Request-Id':'byul-req12-'+token+'-'+group},'body':{'model':'fixture-model','prompt':'hello','max_tokens':8 if closed else 1,
            'temperature':0,'stream':closed,'session_id':'byul-req12-'+token+'-'+case}}
    if closed:value['read_profile']={'profile':'slow-reader-v1','chunk_bytes':1,'interval_ms':1,'close_after_reads':1}
    return value


@pytest.mark.parametrize('damage',['session','sid-type','bool-count','stream-type','wrong-header','authorization','wrong-mode','other-path','interval','replacement-first','over-time','wrong-token'])
def test_closed_attempt_profile_invalid_request_never_reaches_io(damage):
    target=public_target();world=PodWorld(target);transport=http.KubernetesHTTP(target,public_env(),duration=60,runner=world.runner,profile=http.REQUEST_ATTEMPTS_PROFILE)
    value=request(transport,'normal-first');timeout=10
    if damage=='session':value['body']['session_id']+='foreign'
    elif damage=='sid-type':value['body']['session_id']=None
    elif damage=='bool-count':value['body']['max_tokens']=True
    elif damage=='stream-type':value['body']['stream']=0
    elif damage=='wrong-header':value['headers']['X-Request-Id']+='other'
    elif damage=='authorization':value['headers']['Authorization']=PRIVATE
    elif damage=='wrong-mode':value['mode']='sse'
    elif damage=='other-path':value['url']+='/other'
    elif damage=='interval':value['read_profile']={'profile':'slow-reader-v1','chunk_bytes':1,'interval_ms':0,'close_after_reads':1}
    elif damage=='replacement-first':value=request(transport,'replacement')
    elif damage=='over-time':timeout=31
    elif damage=='wrong-token':value['body']['session_id']=value['body']['session_id'].replace('ab'*16,'ef'*16)
    with pytest.raises(http.KubernetesBindingError):transport('kubernetes-probe',[value],timeout)
    assert not world.calls


def test_real_pinned_probe_repeated_ids_and_distinct_auxiliary_sessions():
    seen=[]
    def handle(conn,raw,index,stop):
        head,_,wire=raw.partition(b'\r\n\r\n');body=json.loads(wire)
        seen.append((next(h for h in head.split(b'\r\n') if h.lower().startswith(b'x-request-id:')),body['session_id']))
        value=b'data: '+PRIVATE.encode()+b'\n\n' if body['stream'] else json.dumps({'model':'fixture-model','choices':[{'text':PRIVATE}]}).encode()
        content=b'text/event-stream' if body['stream'] else b'application/json'
        conn.sendall(b'HTTP/1.1 200 OK\r\nContent-Type: '+content+b'\r\nContent-Length: '+str(len(value)).encode()+b'\r\nConnection: close\r\n\r\n'+value)
    with _server(handle) as (url,accepted):
        target=public_target();target['engine']['trusted_url']=url;world=PodWorld(target)
        def runner(argv,**kw):
            if 'exec' in argv:return capture_pipes([sys.executable,'-c',argv[-2],argv[-1]],**kw)
            return world.runner(argv,**kw)
        transport=http.KubernetesHTTP(target,public_env(),duration=30,runner=runner,profile=http.REQUEST_ATTEMPTS_PROFILE)
        for slot in attempts.CASES:transport('kubernetes-probe',[request(transport,slot)],10)
        assert len(accepted)==5
    assert seen[0][0]==seen[1][0] and seen[2][0]==seen[3][0] and len({s for _,s in seen})==5
    report=transport.report();assert not report['collection_gap'] and not report['native_attempt_delivery_verified']
    assert PRIVATE not in json.dumps(report)
