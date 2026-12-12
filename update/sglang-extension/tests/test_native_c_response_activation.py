"""Selected source/activation composition, owned EXAMPLE metadata, no server."""
from copy import deepcopy
import json
from pathlib import Path
import pytest
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_c import response_native as native,response_native_mailbox as mailbox,response_startup as startup
from guard_sglang.native_c.response_wire import ObservedResponseContentExecutor
from guard_sglang.native_c.response_installation import prepare_response_source_probe,review_response_source_probe,ROOT_ID,SOURCE_FILES
from guard_sglang.native_c.sglang_input_path_sources import release
from guard_sglang.native_c.response_activation import (response_activation_executor,review_response_activation_report,CAPTURE,STDOUT,STATUS)
from guard.adapters import vllm_lifecycle_sensor as base
from test_native_c_response_native import fixture,dispatch
from test_native_c_response_startup import startup_trace
from test_native_c_response_execution import produce
from test_native_b_installation import world as source_example


def capture(env,target,p,controller,state):
    # The source metadata is an explicit B EXAMPLE schema fixture aligned to
    # the fixed-body unit monitor. It is not independent/actual source evidence.
    context=deepcopy(controller.context);config,recipe=prepare_response_source_probe(env,target,attempt_id=p['attempt_id'],
        site_packages_root='/EXAMPLE/site-packages',reader_context=context,mount_namespace=123,input_kind='EXAMPLE')
    _,_,packet,envelope=source_example(env.engine.version)
    for k in ('version','environment_sha256','target_sha256','binding_sha256','attempt_sha256','input_kind'):packet[k]=config[k]
    packet.update(actor_before=deepcopy(context),actor_after=deepcopy(context),distributions=[],pth_files=[],metadata_approval_match=False)
    packet['roots'][0].update(id=ROOT_ID,metadata=False)
    template=deepcopy(packet['source_files'][0]);packet['source_files']=[]
    selected=native._points(env.engine.version,p['endpoint'])['convert'][0].replace('.','/')+'.py'
    for index,path in enumerate(SOURCE_FILES):
        pin=release(env.engine.version)['sources'][path];row={**deepcopy(template),'root':ROOT_ID,
            'relative_sha256':sha256_hex(path.encode()),'sha256':pin['sha256'],'bytes':pin['size'],'approved_digest_matches':True}
        row['identity'][1]+=index;row['identity'][5]=pin['size']
        if path==selected:row['identity']=deepcopy(controller.monitor.before['convert']['source_file_identity'])
        packet['source_files'].append(row)
    if state=='inode_changed':next(r for r in packet['source_files'] if r['relative_sha256']==sha256_hex(selected.encode()))['identity'][1]+=5
    if state=='actor_changed':
        config['expected_context']['pid']+=7
        packet['actor_before']=deepcopy(config['expected_context']);packet['actor_after']=deepcopy(config['expected_context'])
    if state=='late_source':packet['finished_ns']=controller.monitor.prepared['start_ns']+1
    envelope.update(stdin_sha256=sha256_hex(canonical_json(config)),binding_before_sha256=config['binding_sha256'],
        binding_after_sha256=config['binding_sha256'],packet=packet)
    source_review=review_response_source_probe(env,target,attempt_id=p['attempt_id'],config=config,envelope=envelope,launch_argv_sha256='8'*64)
    raw=canonical_json(packet)
    value={'schema':'guard-sglang-selected-response-source-collection/1','status':'METADATA_MATCH',
        'plan':p['plan_ref'],'policy':p['policy_ref'],'environment':p['environment_ref'],'attempt_id':p['attempt_id'],
        'target_sha256':p['target_sha256'],'binding_sha256':config['binding_sha256'],'config':config,
        'installation_envelope':envelope,'raw_stdout':raw,'raw_stdout_sha256':sha256_hex(raw),
        'launch_argv_sha256':'8'*64,'review':source_review,'whole_scope_complete':False}
    if state=='attempt_changed':value['attempt_id']+='-other'
    if state=='raw_changed':value['raw_stdout']+=b' '
    return value


def graph(tmp_path,version,state,endpoint='/v1/completions'):
    class Executor(ObservedResponseContentExecutor):
        def run(self,check,env,values,adapter,workdir):
            _,_,target,p,_=self.prepare(check,env,values)
            old,wrapped,table=fixture(tmp_path,version,p,full_chat=True)
            _,boot=native.prepare_native_response_bootstrap(env,endpoint=p['endpoint'],output_directory='/guard-lifecycle/data/'+'b'*32)
            boot['input_kind']='EXAMPLE';files={}
            def put(name,raw):assert name not in files;files[name]=raw
            def publish(m):
                raw=m.seal();name='response-native-'+m.scope_sha256+'.json';put(name,raw)
                return {'name':name,'sha256':sha256_hex(raw),'bytes':len(raw),'producer_authenticated':False}
            c=mailbox.DeferredController(boot,api=native._API,base=base,bounded=native.bounded,context_reader=old.context_reader,
                make_monitor=lambda scope:native.ResponseNativeMonitor(scope,module_table=table,context_reader=old.context_reader,file_reader=old.reader),
                publish=publish,read=lambda name:files.get(name),write=put)
            app=mailbox.DeferredMiddleware(wrapped.app,controller=c)
            def read(name,limit,*,timeout):c.poll_once();return files.get(name)
            def write(name,raw,*,timeout):put(name,raw);c.poll_once()
            request,started=startup_trace(tmp_path,version,p,env,old,c,table,boot)
            world=self.runner.__self__;previous=world.backend
            class Backend:
                def handle(self,origin,request):
                    _,messages=dispatch(app,p['endpoint'],request['body']);body=messages[1]['body'].decode()
                    return {'id':request['id'],'outcome':messages[0]['status'],'body':body,'body_bytes':len(body.encode())}
            world.backend=Backend()
            try:
                with startup.open_native_startup_session(p,request=request,read_startup=lambda *a,**k:started,read=read,write=write) as collect:
                    inputs=capture(env,target,p,c,state)
                    if state=='native_missing':
                        def unavailable(p):raise FileNotFoundError('EXAMPLE-private-not-retained')
                        collect.collect=unavailable
                    if state=='output_exists':
                        workdir.mkdir(parents=True,exist_ok=True);(workdir/CAPTURE).write_bytes(b'EXAMPLE-existing-not-adopted')
                    selected=response_activation_executor(self.config,collect_native=collect,source_capture=inputs,runner=self.runner,environ=self.environ)
                    try:return selected.run(check,env,values,adapter,workdir)
                    except ValueError:
                        assert state in {'actor_changed','attempt_changed','late_source','raw_changed'} and not world.packets
                        raise
            finally:
                world.backend=previous
                if c.monitor and not c.monitor.closed:c.monitor.abort()
    return produce(tmp_path,version,endpoint=endpoint,executor_class=Executor,
        artifact_transform=lambda name,raw:None if state=='missing_capture' and name==CAPTURE else raw)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('state',['complete','inode_changed','missing_capture','actor_changed','attempt_changed','late_source','raw_changed','native_missing','output_exists'])
def test_original_source_scope_and_actual_unit_handler_calls_reach_Guard_without_authority_promotion(tmp_path,version,state):
    if state in {'actor_changed','attempt_changed','late_source','raw_changed'}:
        with pytest.raises(ValueError,match='C_RESPONSE_ACTIVATION_'):graph(tmp_path,version,state)
        return
    store,evd,result,report,world,p=graph(tmp_path,version,state)
    if state in {'missing_capture','native_missing','output_exists'}:
        with pytest.raises(ValueError):review_response_activation_report(store,report.ref(),evd.ref())
        if state!='missing_capture':assert evd.execution.status.value=='ABORTED' and result.verdicts.security.value!='PASS'
        if state=='output_exists':assert (tmp_path/'work'/CAPTURE).read_bytes()==b'EXAMPLE-existing-not-adopted'
        return
    reviewed=review_response_activation_report(store,report.ref(),evd.ref());joined=reviewed['source_activation_review']
    assert joined['installed_converter_builder_file_metadata_correlated']==(state=='complete')
    if state=='inode_changed':assert evd.execution.status.value=='ABORTED' and result.verdicts.security.value!='PASS'
    else:
        case=next(x for x in joined['cases'] if x['case']=='option:return_token_ids')
        assert case['source_instance_and_option_observations_correlated']
    assert reviewed['original_security_verdict']==result.verdicts.security.value
    assert not joined['actual_protocol_class_loaded_verified'] and not joined['native_mount_readonly_enforced']
    assert not reviewed['actual_source_authority_verified'] and not reviewed['whole_check_verified']
    for a in evd.artifacts:
        raw=(store.root/a.path).read_bytes()
        assert b'EXAMPLE-private-not-retained' not in raw and b'EXAMPLE-secret-not-persisted' not in raw


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_public_reviewer_rejects_a_different_release_before_consuming_native_metadata(tmp_path,version):
    from guard_sglang.native_c.response_activation import review_response_activation
    from guard_sglang.native_c.response_native_review import ARTIFACT as NATIVE
    from guard_sglang.native_c.response_wire import ARTIFACT as WIRE
    store,evd,result,report,world,p=graph(tmp_path,version,'complete')
    def raw(name):
        a=next(a for a in evd.artifacts if a.name==name);return (store.root/a.path).read_bytes()
    source=json.loads(raw(CAPTURE));source['raw_stdout']=raw(STDOUT)
    bad=deepcopy(p);bad['version']='0.5.23' if version=='0.5.22' else '0.5.22'
    with pytest.raises(ValueError,match='C_RESPONSE_ACTIVATION_SOURCE_SCOPE_CHANGED'):
        review_response_activation(source,env=store.resolve(evd.environment),target=json.loads(raw('sglang-response-target.json')),
            prepared=bad,native_raw=raw(NATIVE),wire_packet=json.loads(raw(WIRE)))


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_chat_endpoint_joins_selected_chat_source_without_assuming_completion_file_identity(tmp_path,version):
    store,evd,result,report,world,p=graph(tmp_path,version,'complete',endpoint='/v1/chat/completions')
    reviewed=review_response_activation_report(store,report.ref(),evd.ref());joined=reviewed['source_activation_review']
    assert joined['installed_converter_builder_file_metadata_correlated']
    assert all(x['source_path'].endswith('/serving_chat.py') for x in joined['points'])
    case=next(x for x in joined['cases'] if x['case']=='option:return_token_ids')
    assert case['source_instance_and_option_observations_correlated']
    assert reviewed['original_security_verdict']==result.verdicts.security.value and not reviewed['whole_check_verified']
