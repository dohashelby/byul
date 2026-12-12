"""Selected actual source getter on OWN classes; no engine/plugin execution."""
import ast,json,os,sys,tempfile,types,time
from pathlib import Path
from copy import deepcopy
from typing import Any,Callable
from contextlib import contextmanager
import pytest
from guard.models import canonical_json,sha256_hex,load_pack,ExecStatus,Evidence
from guard.executors.base import DraftArtifact
from guard.core.select import select
from guard.core.run import _normalize
from guard.core.judge import judge_plan
from guard.core.report import build_report
from guard.store import Store
from tests.builders import environment,policy,T0
from guard_sglang.native_b import plugin_environment as subject,plugin_environment_observation as raw,supply,startup_inputs
from guard_sglang.native_b import ancestry_journal_observation as helper
from test_native_b_initialization import CONTEXT

ROOT=Path(__file__).resolve().parents[2]
CACHE=Path(__file__).resolve().parents[4]/'output/sglang-source-review-20261130.git'
COMMITS={'0.5.22':'baa9befa381511cd4d56f83980951e5a45fffc6d','0.5.23':'297e54fd105e974cdf401e5b4d20253a22c16f90'}


def module(path,name,source,*,tree=None,values=None):
    path.write_bytes(source);m=types.ModuleType(name);m.__file__=str(path)
    if values:vars(m).update(values)
    exec(compile(tree if tree is not None else source,str(path),'exec',dont_inherit=True,optimize=0),vars(m));return m


def setup(tmp_path,version,value='OWN-normal'):
    import subprocess
    source_env=subprocess.check_output(['git','--git-dir='+str(CACHE),'show',COMMITS[version]+':python/sglang/srt/environ.py'])
    source_plugins=subprocess.check_output(['git','--git-dir='+str(CACHE),'show',COMMITS[version]+':python/sglang/srt/plugins/__init__.py'])
    assert len(source_env)==raw.ENV_SOURCES[version][0] and sha256_hex(source_env)==raw.ENV_SOURCES[version][1]
    assert sha256_hex(source_plugins)==raw.PLUGIN_SOURCE[1]
    # Full-module compilation retains CPython's imported-name call flags.
    # Execute only the selected class CodeObjects, never module imports or
    # its engine/default initialization. Bytecode validation stays exact.
    p=tmp_path/'environ.py';p.write_bytes(source_env);em=types.ModuleType(raw.ENV);em.__file__=str(p)
    vars(em).update(Any=Any,os=os,contextmanager=contextmanager,warnings=__import__('warnings'))
    tree=compile(source_env,str(p),'exec',dont_inherit=True,optimize=0)
    build=__import__('builtins').__build_class__
    em.EnvField=build(types.FunctionType(raw._code(tree,'EnvField'),vars(em)),'EnvField')
    em.EnvStr=build(types.FunctionType(raw._code(tree,'EnvStr'),vars(em)),'EnvStr',em.EnvField)
    em.Envs=type('Envs',(),{'__module__':raw.ENV,'SGLANG_PLUGINS':em.EnvStr('')});em.envs=em.Envs()
    calls=[]
    def ep(name):return types.SimpleNamespace(name=name,value='OWN-only:never-imported',dist=types.SimpleNamespace(name='OWN-dist'),load=lambda:calls.append(name) or object())
    p=tmp_path/'plugins.py';p.write_bytes(source_plugins);pm=types.ModuleType(raw.PLUGINS);pm.__file__=str(p)
    vars(pm).update(Any=Any,Callable=Callable,envs=em.envs,entry_points=lambda **kw:[ep('OWN-normal'),ep('OWN-한글')],
        logger=types.SimpleNamespace(debug=lambda *a:None,info=lambda *a:None,exception=lambda *a:None))
    tree=compile(source_plugins,str(p),'exec',dont_inherit=True,optimize=0)
    pm.load_plugins_by_group=types.FunctionType(raw._code(tree,'load_plugins_by_group'),vars(pm),'load_plugins_by_group',(None,))
    bsource=supply.lifecycle_base();base=module(tmp_path/'base.py','_guard_sglang_env_private_base',bsource)
    hsource=Path(helper.__file__).read_bytes();hm=module(tmp_path/'helper.py','_guard_sglang_env_journal_helper',hsource)
    context=base._context() if os.name=='posix' else {**CONTEXT,'pid':os.getpid()}
    pack=load_pack(ROOT/'packs/PACK-BASELINE');env=environment(engine={'name':'sglang','version':version},
        model={'id':startup_inputs.MODEL,'revision':startup_inputs.REVISION,'inventory_sha256':'e'*64})
    pol=policy(pack.ref(),scope={'include':['SUP-10'],'exclude':[]})
    scope={k:sha256_hex(k.encode()) for k in raw.SCOPE};scope.update(environment_sha256=env.ref().sha256,policy_sha256=pol.ref().sha256)
    def read(path,pin):
        data=Path(path).read_bytes();assert sha256_hex(data)==pin;return data
    return em,pm,base,bsource,hm,hsource,context,scope,env,pol,pack,read,calls


def typed_unsupported_wire(recipe,selected):
    # Windows codec-only fixture. It explicitly makes no actual source caller
    # claim; Linux tests below use the genuine private producer and reader.
    c=recipe['config'];rows=[('START',{'schema':raw.SCHEMA,'profile':raw.PROFILE,'commit':'source-filter-return-not-engine-verdict',
        'session':c['session'],'settings_sha256':raw.sha(raw.canonical(c)),'sensor_sha256':recipe['source_pins']['observer'],
        'context':c['expected_context'],'producer_authenticated':False}),('INSTALL',{'scope':c['scope'],
        'environment_source_sha256':recipe['source_pins']['environ'],'plugins_source_sha256':recipe['source_pins']['plugins'],
        'global_getter_or_environment_changed':False})]
    rows.append(('ENV_READ',{'operation':1,'phase':'RETURN','thread_id':1,'started_ns':1,'finished_ns':2,'context':c['expected_context'],
        'source_qualified':False,'actual_native_loader_caller_observed':False,'environment_value_sha256':selected,
        'native_filter_kind':'name_set','native_name_total':1,'native_name_sha256':[sha256_hex(b'OWN-normal')],
        'native_name_details_omitted':0,'exception_identity_hmac_sha256':None,'actual_plugin_import_or_hook_verified':False,
        'policy_effect_verified':False,'whole_check_verified':False}))
    rows.extend([('FINAL',{'active':False,'attempted':1,'recorded':1,'details_omitted':0,'metadata_omitted':0,'export_failures':0,'in_flight':0,'last_gap':None,
        'current_process_generation':True,'owned_instance_callback_present':False,'journal_closed':False,'journal_sequence':3,
        'writer_authenticated':False,'whole_check_verified':False}),('END',{'reason':'OBSERVER_CLOSED'})])
    result=b'';previous='0'*64
    for seq,(event,payload) in enumerate(rows):
        line=raw.canonical({'seq':seq,'event':event,'payload':payload,'monotonic_ns':seq+1,'previous_sha256':previous})+b'\n';result+=line;previous=sha256_hex(line)
    ctx=c['expected_context']
    return result,{'sha256':sha256_hex(result),'collector_before':ctx,'collector_after':ctx,'started_ns':6,'finished_ns':7,
        'file_identity':[1,1,ctx['uid'],0o100600,1,len(result),1,1],'producer_authenticated':False}


def captured(tmp_path,monkeypatch,version='0.5.23',value='OWN-normal',fail=False,repeats=1,context_changed=False,restore_context_after_first=False):
    em,pm,base,bsource,hm,hsource,ctx,scope,env,pol,pack,read,calls=setup(tmp_path,version,value)
    selected=sha256_hex(canonical_json({'SGLANG_PLUGINS':value}));monkeypatch.setenv('SGLANG_PLUGINS',value)
    native_reads=[];getenv=os.getenv
    def read_once(name,*a,**kw):
        result=getenv(name,*a,**kw)
        if name=='SGLANG_PLUGINS':native_reads.append(result)
        return result
    monkeypatch.setattr(os,'getenv',read_once)
    if fail:vars(em.Envs.SGLANG_PLUGINS)['_set_to_none']=True
    with tempfile.TemporaryDirectory(prefix='owned-b128-') as directory:
        recipe=subject.plugin_environment_contract(version=version,session='a'*32,
            directory=directory if os.name=='posix' else '/owned-not-executed',expected_context=ctx,**scope)
        kwargs={'base_module':base,'base_source':bsource,'journal_helper':hm,'journal_helper_source':hsource,
            'source_reader':read,'observer_source':recipe['source']}
        if os.name!='posix':
            with pytest.raises(ValueError,match='CURRENT_ACTOR_UNVERIFIED'):raw.install(recipe['config'],em,pm,**kwargs)
            original,packet=typed_unsupported_wire(recipe,selected)
        else:
            before=vars(em.EnvField)['get'];field=em.Envs.SGLANG_PLUGINS
            handle=raw.install(recipe['config'],em,pm,**kwargs)
            unknown_calls=[];context_original=base._context
            if context_changed:base._context=lambda:unknown_calls.append(True) or ctx
            # Unrelated direct reads aren't treated as loader consumption.
            if not fail:
                returned=field.get();assert returned is native_reads[-1]
            if fail:
                with pytest.raises(AssertionError):pm.load_plugins_by_group('sglang.srt.plugins')
            else:
                for index in range(repeats):
                    pm.load_plugins_by_group('sglang.srt.plugins')
                    if restore_context_after_first and index==0:base._context=context_original
            assert len(native_reads)==(1 if fail else 1+repeats)
            assert unknown_calls==[]
            status=handle.close();assert handle.close()==status and 'get' not in vars(field)
            assert vars(em.EnvField)['get'] is before
            rb=module(tmp_path/'reader.py','_guard_sglang_env_private_reader',bsource)
            packet=hm.collect_profile_journal(directory=directory,expected_context=ctx,base_module=rb,base_source=bsource)
            original=packet.pop('raw');assert packet['sha256']==sha256_hex(original)
    envelope={'source_before':recipe['source_pins'],'source_after':recipe['source_pins'],
        'binding_before_sha256':scope['binding_sha256'],'binding_after_sha256':scope['binding_sha256'],
        'actor_before':ctx,'actor_after':ctx,'collector_packet':packet,
        'transport_report':{'capture_complete':True,'collection_gap':False,'cleanup_errors':[]},'data_origin':'EXAMPLE'}
    args={'config_raw':recipe['config_raw'],'config_sha256':recipe['config_sha256'],'journal_raw':original,'journal_sha256':sha256_hex(original),
        'envelope_raw':canonical_json(envelope),'envelope_sha256':sha256_hex(canonical_json(envelope)),
        'environment_ref':env.ref().model_dump(mode='json'),'target_sha256':scope['target_sha256'],'binding_sha256':scope['binding_sha256'],
        'capture_attempt_sha256':scope['attempt_sha256'],'selected_policy_sha256':scope['policy_sha256'],
        'normal_launch_plan_sha256':scope['normal_launch_plan_sha256'],'selected_environment_sha256':selected}
    return args,env,pol,pack


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('value',['OWN-normal',',','OWN-한글'])
def test_actual_native_getter_return_reaches_source_consumer_with_no_extra_reads(version,value,tmp_path,monkeypatch):
    args,env,_,pack=captured(tmp_path,monkeypatch,version,value)
    ex=subject.PluginEnvironmentOriginalExecutor(**args);result=ex.prepare(pack.checks['SUP-10'],env,{})
    row,=result['analysis']['reads'];assert row['eligible_native_input_read'] is (os.name=='posix')
    assert row['matches_selected_environment'] is (True if os.name=='posix' else None)
    if os.name=='posix':assert row['native_filter_kind']==('empty_set' if value==',' else 'name_set')
    assert not row['actual_plugin_import_or_hook_verified'] and not result['whole_check_verified']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_original_native_assertion_is_preserved_without_exception_text(version,tmp_path,monkeypatch):
    args,env,_,pack=captured(tmp_path,monkeypatch,version,fail=True)
    result=subject.PluginEnvironmentOriginalExecutor(**args).prepare(pack.checks['SUP-10'],env,{})
    row,=result['analysis']['reads']
    if os.name=='posix':assert row['phase']=='RAISE' and row['exception_identity_hmac_sha256'] and not row['eligible_native_input_read']
    assert b'AssertionError' not in args['journal_raw'] and not result['whole_check_verified']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_total_calls_detail_bound_and_unknown_context_are_not_filled_or_retroactively_discarded(version,tmp_path,monkeypatch):
    args,env,_,pack=captured(tmp_path,monkeypatch,version,repeats=17)
    result=subject.PluginEnvironmentOriginalExecutor(**args).prepare(pack.checks['SUP-10'],env,{})
    if os.name=='posix':
        f=result['analysis']['original_final_counters'];assert (f['attempted'],f['recorded'],f['details_omitted'])==(17,16,1)
        assert len(result['analysis']['reads'])==16 and all(r['eligible_native_input_read'] for r in result['analysis']['reads'])
        assert not result['analysis']['coverage_complete']
    assert not result['whole_check_verified']


def test_changed_context_callback_is_not_invoked_and_its_missing_metadata_remains_explicit(tmp_path,monkeypatch):
    args,env,_,pack=captured(tmp_path,monkeypatch,context_changed=True)
    result=subject.PluginEnvironmentOriginalExecutor(**args).prepare(pack.checks['SUP-10'],env,{})
    if os.name=='posix':
        assert result['analysis']['reads']==[] and result['analysis']['original_final_counters']['metadata_omitted']==1
        assert not result['analysis']['coverage_complete']
    assert not result['whole_check_verified']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_known_later_source_read_keeps_its_actual_operation_after_metadata_omission(version,tmp_path,monkeypatch):
    args,env,_,pack=captured(tmp_path,monkeypatch,version,repeats=2,context_changed=True,restore_context_after_first=True)
    result=subject.PluginEnvironmentOriginalExecutor(**args).prepare(pack.checks['SUP-10'],env,{})
    if os.name=='posix':
        read,=result['analysis']['reads'];assert read['operation']==2 and read['eligible_native_input_read']
        assert result['analysis']['original_final_counters']['metadata_omitted']==1 and not result['analysis']['coverage_complete']
    assert not result['whole_check_verified']


@pytest.mark.parametrize('damage',['source','helper','actor','binding','transport','raw','plan','permission'])
def test_wrong_source_target_or_original_never_becomes_native_consumption(damage,tmp_path,monkeypatch):
    args,env,_,pack=captured(tmp_path,monkeypatch);envelope=json.loads(args['envelope_raw'])
    if damage=='raw':args['journal_raw']+=b' '
    elif damage=='plan':args['normal_launch_plan_sha256']='0'*64
    else:
        if damage=='source':envelope['source_after']['environ']='0'*64
        elif damage=='helper':envelope['source_after']['journal_helper']='0'*64
        elif damage=='actor':envelope['actor_after']['start_ticks']+=1
        elif damage=='binding':envelope['binding_after_sha256']='0'*64
        elif damage=='transport':envelope['transport_report']['collection_gap']=True
        else:envelope['collector_packet']['file_identity'][3]=0o100644
        args.update(envelope_raw=canonical_json(envelope),envelope_sha256=sha256_hex(canonical_json(envelope)))
    ex=subject.PluginEnvironmentOriginalExecutor(**args)
    if damage in ('actor','binding','transport'):
        result=ex.prepare(pack.checks['SUP-10'],env,{})
        assert not result['analysis_available'] and not any(r['eligible_native_input_read'] for r in result['analysis']['reads'])
    else:
        with pytest.raises(ValueError):ex.prepare(pack.checks['SUP-10'],env,{})


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_originals_and_explicit_factory_reach_unmodified_Guard_evd_res_report(version,tmp_path,monkeypatch):
    args,env,pol,pack=captured(tmp_path,monkeypatch,version);ex=subject.PluginEnvironmentOriginalExecutor(**args);check=pack.checks['SUP-10']
    value=ex.prepare(check,env,{});public,private=ex._payloads(value)
    # Only fixed explicit constructor selection is allowed; no archive class.
    selection={k:args[k] for k in ('environment_ref','target_sha256','binding_sha256','capture_attempt_sha256','selected_policy_sha256','normal_launch_plan_sha256','selected_environment_sha256')}
    restored=subject.plugin_environment_original_factory(payloads={**public,**private},manifest_sha256=sha256_hex(public[ex.artifact_name]),**selection)
    assert restored.prepare(check,env,{})==value
    def calibration(result,workdir):
        a,b=ex._payloads(result);Path(workdir).mkdir(parents=True,exist_ok=True);items=[]
        for name,data in {**a,**b}.items():p=Path(workdir)/name;p.write_bytes(data);items.append(DraftArtifact(name=name,path=p,collector='EXAMPLE-private-IO-calibration'))
        return items
    monkeypatch.setattr(ex,'_persist',calibration);draft=ex.run(check,env,{},None,tmp_path/'draft')
    store=Store(tmp_path/'store');store.put(env);store.put(pol);plan=select(pack,[env],pol);store.put(plan);artifacts=[]
    for a in draft.artifacts:
        saved=store.put_artifact(a.path.read_bytes());artifacts.append({'name':a.name,'path':saved.path,'sha256':saved.sha256,'bytes':saved.bytes,'collector':a.collector,'collected_at':T0})
    ev=Evidence(id='EVD-B128-'+version.replace('.',''),created_at=T0,data_origin=draft.data_origin,plan=plan.ref(),check_id=check.id,
        side='single',environment=env.ref(),execution={'status':draft.status,'abort_reason':draft.abort_reason},artifacts=artifacts,**_normalize(check,draft)).seal();store.put(ev)
    results=judge_plan(store,pack,plan,T0,evidence=[ev]);report=build_report(store,pack,plan,T0,evidence=[ev],judged=results)
    assert ev.hash_ok() and report.hash_ok() and draft.status==ExecStatus.ABORTED and results[0].verdicts.security.value!='PASS'
    assert not ev.observations['supply_boot_complete'].value and 'CONFIRMED_VIOLATION' not in results[0].security_failure_tags


@pytest.mark.parametrize('when',['pre-instance','post-class','post-instance'])
def test_foreign_callback_is_kept_and_never_peeled_or_replaced(when,tmp_path,monkeypatch):
    em,pm,base,bsource,hm,hsource,ctx,scope,env,pol,pack,read,calls=setup(tmp_path,'0.5.23')
    field=em.Envs.SGLANG_PLUGINS;sentinel=object();foreign=lambda *a,**k:sentinel
    with tempfile.TemporaryDirectory(prefix='owned-b128-foreign-') as directory:
        recipe=subject.plugin_environment_contract(version='0.5.23',session='b'*32,
            directory=directory if os.name=='posix' else '/owned-not-executed',expected_context=ctx,**scope)
        if when=='pre-instance':vars(field)['get']=foreign
        args=dict(base_module=base,base_source=bsource,journal_helper=hm,journal_helper_source=hsource,source_reader=read,observer_source=recipe['source'])
        if os.name!='posix' or when=='pre-instance':
            with pytest.raises(ValueError):raw.install(recipe['config'],em,pm,**args)
            if when=='pre-instance':assert vars(field)['get'] is foreign
            return
        handle=raw.install(recipe['config'],em,pm,**args)
        if when=='post-class':setattr(em.EnvField,'get',foreign)
        else:vars(field)['get']=foreign
        assert field.get() is sentinel
        status=handle.close();assert status['last_gap']=='foreign_native_env_callback_preserved'
        assert (vars(em.EnvField).get('get') if when=='post-class' else vars(field).get('get')) is foreign


def test_fork_child_does_not_write_parent_journal_or_claim_current_actor_coverage(tmp_path,monkeypatch):
    if os.name!='posix':
        assert not hasattr(os,'fork');return
    import select,signal
    em,pm,base,bsource,hm,hsource,ctx,scope,*rest=setup(tmp_path,'0.5.23');read=rest[-2]
    monkeypatch.setenv('SGLANG_PLUGINS','OWN-normal')
    with tempfile.TemporaryDirectory(prefix='owned-b128-fork-') as directory:
        recipe=subject.plugin_environment_contract(version='0.5.23',session='c'*32,directory=directory,expected_context=ctx,**scope)
        handle=raw.install(recipe['config'],em,pm,base_module=base,base_source=bsource,journal_helper=hm,journal_helper_source=hsource,
            source_reader=read,observer_source=recipe['source'])
        receive,send=os.pipe();child=os.fork();waited=False
        if child==0:
            try:
                os.close(receive);pm.load_plugins_by_group('sglang.srt.plugins');s=handle.status()
                result={'owned_binding':s['owned_instance_callback_present'],'current_generation':s['current_process_generation'],
                    'recorded':s['recorded'],'gap':s['last_gap']};os.write(send,canonical_json(result))
            except BaseException:os.write(send,b'{"OWN_child_failed":true}')
            finally:os.close(send);os._exit(0)
        os.close(send)
        try:
            ready,_,_=select.select([receive],[],[],10);assert ready,'OWN child did not return within direct bound'
            result=json.loads(os.read(receive,4096));_,status=os.waitpid(child,0);waited=True;assert status==0
            assert result=={'owned_binding':False,'current_generation':False,'recorded':0,'gap':'inherited_observer_disposed_without_coverage'}
            pm.load_plugins_by_group('sglang.srt.plugins');assert handle.close()['recorded']==1
        finally:
            os.close(receive)
            if not waited:
                try:os.kill(child,signal.SIGTERM)
                except ProcessLookupError:pass
                os.waitpid(child,0)
            handle.close()
