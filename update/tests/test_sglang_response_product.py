"""REQ06 executor, owned collection, parser and artifact using EXAMPLE HTTP I/O."""
import asyncio
import base64
from copy import deepcopy
import json

import pytest

from guard.adapters import sglang_response_sensor as sensor
from guard.adapters.engine_provider import get_provider
from guard.adapters.sglang_combined_preparation import candidate_session
from guard.adapters.sglang_response_collection import contract,SCHEMA
from guard.executors.registry import build_executor
from guard.executors.stored_response_contract import reviewed_sources
from guard.models import canonical_json,sha256_hex
from tests.test_a1_stored_responses_product import inputs,KEY_A,KEY_B,PRIVATE,ROLES
from tests.test_sglang_response_observation import native,framed,wire,CONTEXT
from tests.test_sglang_request_identity_collection import packet


@pytest.mark.parametrize("version,damaged", [("0.5.22", False), ("0.5.23", False), ("0.5.23", True)])
def test_strict_campaign_reads_bound_response_source_and_assets_without_http(tmp_path, version, damaged):
    from guard.configuration import STORED_SOURCE_METADATA_OPTION
    from guard.core.run import _normalize
    from guard.executors import run_binding
    from guard.judges.rule_table import RuleTableJudge
    from guard.models import DataOrigin, Verdict, load_pack, utcnow
    from tests.builders import evidence
    from tests.test_gpu_a_run_inputs import UPDATE
    from tests.test_kubernetes_sampling import World, normal_sampling_inputs
    from tests.test_sglang_installed_sources import inventory
    from tests.test_sglang_snapshot_consumers import rebind

    env, target, _, path = normal_sampling_inputs(tmp_path, version)
    env, _ = rebind(env, target, version)
    _, _, prepared = candidate_session(version, include_stored_responses=True)
    target['engine']['command'] = prepared['launch_command']
    target['comparison_config'] = {'launch': {'argv': ['--served-model-name', 'fixture-model']}}
    path.write_bytes(canonical_json(target))
    prepared_path = tmp_path / 'prepared.json'
    prepared_path.write_bytes(canonical_json(prepared))
    options = {'target': str(path), 'prepared': str(prepared_path), STORED_SOURCE_METADATA_OPTION: True}
    claims = {'stored_origins': ['gateway', 'direct'], 'stored_operations': ['read', 'cancel', 'previous', 'overwrite'],
              'stored_retention': 'retain-owned-lab-objects'}
    inputs = {'record_session': prepared['stored_responses']['session']}
    check = load_pack(UPDATE / 'packs/PACK-BASELINE').checks['REQ-06']
    _, values = run_binding.effective_values(check, options, env, claims, side='baseline', attempt_id=None,
        issued_at=utcnow(), valid_from=None, valid_until=None, run_cfg=inputs)
    executor = build_executor('stored_responses', 'kubernetes', {
        'stored_responses': options, '_kubernetes_target_sha256': sha256_hex(path.read_bytes())},
        engine='sglang', version=version)
    with pytest.raises(ValueError, match='STORED_RESPONSE_SOURCE_SESSION_UNVERIFIED'):
        executor.prepared_sources(check, env, claims, {'record_session': '0' * 32})
    _, strategy = executor.prepared_sources(check, env, claims, inputs)
    world = World(target)
    for_read = []

    def project_owned(role, doc, _):
        if role == 'namespaces':
            for item in doc['items']:
                item['kind'] = 'Namespace'
        else:
            doc['kind'] = 'Pod'
        if role == 'engine':
            doc['spec']['containers'][0].update(command=prepared['launch_command'],
                args=target['comparison_config']['launch']['argv'], env=[{'name': 'PYTHONPATH', 'value': '/guard-lifecycle'}],
                volumeMounts=[{'name': 'observer', 'mountPath': '/guard-lifecycle', 'readOnly': True}])

    world.mutate = project_owned

    def read_only_runner(argv, **kwargs):
        assert 'input_bytes' not in kwargs
        if 'get' in argv:
            return world.runner(argv, **kwargs)
        assert 'exec' in argv
        script = argv[-1]
        if script == strategy['source_profile']['inventory_script']:
            for_read.append('installed')
            document = inventory(strategy['source_profile'])
            if damaged:
                source = next(row for row in document['sources'] if row['path'].endswith('serving_responses.py'))
                source['sha256'] = '0' * 64
        else:
            assert script == strategy['asset_profile']['inventory_script']
            for_read.append('observer')
            document = {'schema': 'guard-sglang-combined-asset-inventory/1', 'assets': {
                name: {**identity, 'mount_readonly': True}
                for name, identity in {**prepared['assets'], **prepared['private_files']}.items()},
                'mountinfo_sha256': 'a' * 64, 'producer_authenticated': False}
        return {'returncode': 0, 'stdout_bytes': canonical_json(document), 'stderr_bytes': b'',
                'capture': {'complete': True}}

    executor.runner = read_only_runner
    draft = executor.run(check, env, values, get_provider('sglang').adapter(), tmp_path / 'work')
    report = json.loads(draft.artifacts[0].path.read_bytes())
    assert for_read == (['installed'] if damaged else ['installed', 'observer']) and not world.execs
    assert (report['installed'] is None) is damaged
    assert draft.data_origin == DataOrigin.EXAMPLE
    evd = evidence(check_id=check.id, observations=_normalize(check, draft)['observations'],
                   normal=draft.normal_control.model_dump())
    assert RuleTableJudge().judge(check, evd, check.judge.params, claims).verdicts['security'] == Verdict.UNKNOWN


@pytest.mark.parametrize('version,damage',[(v,d) for v in ('0.5.22','0.5.23') for d in (None,'source','process','missing-create','one-create')])
def test_owned_http_and_native_store_candidates_remain_unqualified(tmp_path,monkeypatch,version,damage):
    env,world,values,pack,_=inputs(tmp_path,operations=['read','cancel'])
    env.engine.name,env.engine.version='sglang',version;env=env.seal();target=world.t
    assets,private,prepared=candidate_session(version,include_stored_responses=True)
    target.update(engine_kind='sglang',observed_version=version,environment_ref=env.ref().model_dump(mode='json'))
    if target['model_mapping'].get('schema'):target['model_mapping']['environment_ref']=env.ref().model_dump(mode='json')
    target['engine']['command']=prepared['launch_command']
    values.update(stored_environment_sha256=env.ref().sha256,stored_target_sha256=sha256_hex(canonical_json(target)),
        **{'stored_'+k+'_source_sha256':v for k,v in reviewed_sources(env).items()})
    tp,pp=tmp_path/'target.json',tmp_path/'candidate-session.json'
    tp.write_bytes(canonical_json(target));pp.write_bytes(canonical_json(prepared))
    for name,raw in private.items():(tmp_path/name).write_bytes(raw)
    from guard.adapters import sglang_response_control as control
    def key_read(path):
        assert path==tmp_path/sensor.KEY_FILE
        return private[sensor.KEY_FILE]
    # Windows test fixture supplies a key; production Linux owner/mode checks
    # remain intact and no real cloud transport is used.
    monkeypatch.setattr(control,'_read_request_binding_key',key_read)
    native_dir=tmp_path/'native';native_dir.mkdir()
    _,m,events,_,_=native(native_dir,monkeypatch,version,selected=(assets,private,prepared['stored_responses']))
    strategy=contract(env,prepared,'seal');counts={'source':0,'assets':0,'records':0};raw_packets=[]
    fallback=world.runner;handle=world.handle
    with asyncio.Runner() as loop:
        async def owner_new():return m[sensor.SERVING].OpenAIServingResponses()
        owner=loop.run(owner_new())
        def http_handle(request):
            status,value=handle(request)
            if status==200 and value.get('id'):
                rid=value['id'];path=request['url'].split('/v1/responses',1)[-1]
                if not path:
                    loop.run(owner.create_responses(m[sensor.PROTOCOL].ResponsesRequest(rid)))
                elif path.endswith('/cancel'):loop.run(owner.cancel_responses(rid))
                else:loop.run(owner.retrieve_responses(rid))
            return status,value
        world.handle=http_handle
        def runner(argv,**kwargs):
            if 'exec' in argv and argv[-1]==strategy['source_profile']['inventory_script']:
                from tests.test_sglang_installed_sources import inventory
                counts['source']+=1;value=inventory(strategy['source_profile'])
                if damage=='source':next(r for r in value['sources'] if r['path'].endswith('serving_responses.py'))['sha256']='0'*64
            elif 'exec' in argv and argv[-1]==strategy['asset_profile']['inventory_script']:
                counts['assets']+=1
                value={'schema':'guard-sglang-combined-asset-inventory/1','assets':{n:{**v,'mount_readonly':True}
                    for n,v in {**prepared['assets'],**prepared['private_files']}.items()},
                    'mountinfo_sha256':'a'*64,'producer_authenticated':False}
            elif 'exec' in argv and argv[-1]==strategy['reader_source']:
                counts['records']+=1;records=framed(prepared['stored_responses'],events)
                if damage in {'missing-create','one-create'}:
                    removed={p['operation'] for e,p in records if e=='SG_RESPONSE' and p['point'].endswith('.create_responses')}
                    if damage=='one-create':removed={min(removed)}
                    records=[(e,{**p,'parent_operation':None} if e=='SG_RESPONSE' and p['parent_operation'] in removed else p)
                        for e,p in records if not(e=='SG_RESPONSE' and p['operation'] in removed)]
                raw=wire(records);value=packet(prepared,'req12','seal');selected=prepared['stored_responses']
                value.update(schema=SCHEMA,session=selected['session'],settings_sha256=selected['assets']['responses-settings.json']['sha256'],
                    reader_context={**CONTEXT,'pid':9999,'start_ticks':100})
                value['files'][0].update(name='pid-1234-11.jsonl',wire_b64=base64.b64encode(raw).decode(),bytes=len(raw),sha256=sha256_hex(raw),
                    context_before=deepcopy(CONTEXT),context_after=deepcopy(CONTEXT))
                value['files'][0]['identity'][4]=len(raw)
                if damage=='process':value['files'][0]['context_after']['start_ticks']+=1
                (tmp_path/'original-response-recording.jsonl').write_bytes(raw)
                (tmp_path/'original-response-capture.json').write_bytes(canonical_json(value));raw_packets.append(raw)
            else:
                result=fallback(argv,**kwargs)
                if 'get' in argv and target['kubernetes']['engine']['pod'] in argv:
                    pod=json.loads(result['stdout_bytes']);container=pod['spec']['containers'][0]
                    container.update(command=prepared['launch_command'],args=target['comparison_config']['launch']['argv'],env=[{'name':'PYTHONPATH','value':'/guard-lifecycle'}])
                    container.setdefault('volumeMounts',[]).append({'name':'observer','mountPath':'/guard-lifecycle','readOnly':True})
                    result['stdout_bytes']=canonical_json(pod)
                return result
            return {'returncode':0,'stdout_bytes':canonical_json(value),'stderr_bytes':b'','capture':{'complete':True}}
        executor=build_executor('stored_responses','kubernetes',{'stored_responses':{'target':str(tp),'prepared':str(pp),'roles':ROLES},
            '_runtime_environ':{'REQ06_A':KEY_A,'REQ06_B':KEY_B},'_kubernetes_target_sha256':sha256_hex(tp.read_bytes())},engine='sglang',version=version)
        executor.runner=runner
        draft=executor.run(pack.checks['REQ-06'],env,values,get_provider('sglang').adapter(),tmp_path/'work')
    summary=json.loads(draft.artifacts[0].path.read_text(encoding='utf-8').splitlines()[-1])
    assert draft.data_origin.value=='EXAMPLE'
    assert draft.status.value==('COMPLETED' if damage is None else 'ABORTED'),summary['diagnostic_codes']
    assert all(draft.observations[k].value is False for k in ('stored_producer_authenticated','stored_object_owner_verified','stored_worker_effect_verified','stored_scope_complete'))
    if damage=='source':assert not world.sent and counts['records']==0
    else:
        assert counts=={'source':3,'assets':3,'records':1}
        assert summary['native_collection'] is not None
        if damage is None:
            candidates=summary['native_owned_candidates']['candidates'];assert candidates
            assert any(c['call']['returned_stored_object'] for c in candidates)
            assert any(c['call']['point'].endswith('.abort_request') and c['call']['tokenizer_state']['abort_sent'] for c in candidates)
            assert not summary['native_owned_candidates']['unobserved_created_object_sha256']
        if damage=='one-create':
            assert summary['native_collection']['projection']['create_call_metadata_collected'] is True
            assert len(summary['native_owned_candidates']['unobserved_created_object_sha256'])==1
    artifact=draft.artifacts[0].path.read_bytes()
    assert all(s.encode() not in artifact for s in (KEY_A,KEY_B,PRIVATE,sensor.PREFIX,private[sensor.KEY_FILE].decode()))
