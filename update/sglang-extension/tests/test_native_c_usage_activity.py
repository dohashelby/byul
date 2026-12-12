"""Official exporter function-code projection; no SDK/engine or reports.

Full module globals are deliberately test substitutes and never marked loader
verified. Only disabled manager operations run; no report or network is made.
"""
from pathlib import Path
import ast,asyncio,gc,json,runpy,sys,time,types,uuid,weakref
import pytest
from guard.models import canonical_json
from tests.builders import environment,policy
from guard_sglang.native_c.trial_scope import MODEL_ID,MODEL_REVISION
from guard_sglang.native_c.usage_selection import prepare_exporter_selection
from guard_sglang.native_c.usage_activity import prepare_usage_activity,parse_usage_activity
from guard_sglang.native_c import usage_activity_sensor as sensor

SECRET='EXAMPLE-never-read-report-payload-or-exception'


def setup(tmp_path,version,*,selected_env=None,selected_policy=None,plan_sha256='a'*64,target_sha256='b'*64):
    env=selected_env or environment(engine={'name':'sglang','version':version},model={'id':MODEL_ID,'revision':MODEL_REVISION},
        runtime={'gpu_count':1,'gpu_model':'L4','tp_size':1,'pp_size':1,'dp_size':1})
    pol=selected_policy or policy(values={'OBS-04':{'usage_allowed':False}})
    old_assets,selection=prepare_exporter_selection(version,uuid.uuid4().hex)
    assets,prepared=prepare_usage_activity(env=env,policy=pol,selection_prepared=selection,activity_session=uuid.uuid4().hex,
        plan_sha256=plan_sha256,target_sha256=target_sha256,attempt_sha256='c'*64)
    assert all(assets[name]==body for name,body in old_assets.items())
    for d in (selection['data_directory'],prepared['data_directory']):Path(d).mkdir(parents=True,mode=0o700)
    for name,body in assets.items():Path('/guard-lifecycle',name).write_bytes(body)
    namespace=runpy.run_path('/guard-lifecycle/usage-activity-bootstrap.py')
    source=Path(__file__).parent/'test_native_c_usage_sources'/version/'sglang/srt/observability/request_metrics_exporter.py'
    raw=source.read_bytes();assert sensor.sha(raw)==sensor.SOURCE_SHA256
    tree=ast.parse(raw)
    # Execute unchanged official function/class code, excluding only SDK
    # imports. This projection is explicitly NOT a whole installed SDK module.
    nodes=[n for n in tree.body if not (isinstance(n,ast.ImportFrom) and n.module and n.module.startswith('sglang.'))]
    module=types.ModuleType(sensor.MODULE);module.__file__=str(source)
    vars(module).update(ServerArgs=types.SimpleNamespace,GenerateReqInput=object,EmbeddingReqInput=object,HEALTH_CHECK_RID_PREFIX='EXAMPLE-health')
    exec(compile(ast.Module(body=nodes,type_ignores=[]),str(source),'exec',dont_inherit=True,optimize=0),vars(module))
    return env,pol,prepared,namespace,module


def finish(prepared,namespace):
    namespace['activity'].writer.close('SEALED')
    namespace['base'].seal(namespace['base'].CONFIG_PATH);deadline=time.monotonic()+2
    while not namespace['base']._OBSERVER.writer.closed and time.monotonic()<deadline:time.sleep(.01)
    assert namespace['base']._OBSERVER.writer.closed
    base=namespace['base'];sys.meta_path[:]=[f for f in sys.meta_path if not (type(f) is base.Finder and f.observer is base._OBSERVER)]
    return next(Path(prepared['data_directory']).glob('pid-*.jsonl')).read_bytes()


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_actual_manager_constructor_selection_enabled_decision_and_write_invocation_without_payload_reads(version,tmp_path):
    env,pol,prepared,namespace,module=setup(tmp_path,version)
    namespace['base']._OBSERVER.instrument(module)
    args=types.SimpleNamespace(export_metrics_to_file=False,export_metrics_to_file_dir=None)
    manager=module.RequestMetricsExporterManager(args)
    assert manager.exporter_enabled() is False
    class NoPayloadRead:
        def __getattribute__(self,name):raise AssertionError(SECRET)
    assert asyncio.run(manager.write_record(NoPayloadRead(),{'private':SECRET})) is None
    reference=weakref.ref(manager);del manager;gc.collect();assert reference() is None
    raw=finish(prepared,namespace);review=parse_usage_activity(raw,prepared,env=env,policy=pol)
    assert review['accounting']['calls']==3 and review['accounting']['returns']==3 and review['accounting']['open_calls']==0
    assert review['accounting']['source_code_unchanged'] and review['accounting']['metadata_failures']==0
    points={p['point']:p for p in review['pairs']}
    assert set(points)=={'manager_init','manager_enabled','manager_write'}
    enabled=points['manager_enabled'];assert enabled['enabled_decision'] is False and enabled['constructor_return_observed']
    assert enabled['selection']=={'count':0,'file_exporters':0,'other_exporters':0}
    assert enabled['settings']['export_metrics_to_file'] is False
    assert len({p['manager_hmac_sha256'] for p in review['pairs']})==1
    assert SECRET.encode() not in raw and b'private' not in raw
    assert not review['source_module_verified'] and not review['bounded_activity_accounting_consistent']
    assert not review['actual_file_or_network_effect_verified'] and not review['all_reporting_paths_observed']
    assert sys.monitoring.get_tool(4) is None and 'sglang' not in sys.modules and 'torch' not in sys.modules


def test_original_constructor_exception_is_not_rewritten_as_success_or_global_absence(tmp_path):
    env,pol,prepared,namespace,module=setup(tmp_path,'0.5.23');namespace['base']._OBSERVER.instrument(module)
    class Expected(Exception):pass
    failure=Expected(SECRET)
    class Args:
        export_metrics_to_file_dir=None
        @property
        def export_metrics_to_file(self):raise failure
    with pytest.raises(Expected) as caught:module.RequestMetricsExporterManager(Args())
    assert caught.value is failure
    raw=finish(prepared,namespace);review=parse_usage_activity(raw,prepared,env=env,policy=pol)
    assert review['accounting']['calls']==1 and review['accounting']['returns']==0 and review['accounting']['open_calls']==1
    assert not review['bounded_activity_accounting_consistent'] and SECRET.encode() not in raw


def test_busy_tool_does_not_steal_observer_or_change_legacy_selection(tmp_path):
    env,pol,prepared,namespace,module=setup(tmp_path,'0.5.23')
    sys.monitoring.use_tool_id(4,'EXAMPLE-other-observer')
    try:
        namespace['base']._OBSERVER.instrument(module)
        manager=module.RequestMetricsExporterManager(types.SimpleNamespace(export_metrics_to_file=False,export_metrics_to_file_dir=None))
        assert manager.exporter_enabled() is False
        raw=finish(prepared,namespace)
    finally:sys.monitoring.free_tool_id(4)
    review=parse_usage_activity(raw,prepared,env=env,policy=pol)
    assert review['unavailable'] and not review['bounded_activity_accounting_consistent'] and review['pairs']==[]


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_protected_activity_reader_keeps_unqualified_source_and_empty_window_distinct_from_absence(version,tmp_path):
    import subprocess
    from guard_sglang.native_c.usage_activity_collection import activity_reader,project_activity_packet
    from guard_sglang.native_c.usage_activity import project_file_activation
    env,pol,prepared,namespace,module=setup(tmp_path,version)
    raw=finish(prepared,namespace)  # No SDK module imported/instrumented.
    review=parse_usage_activity(raw,prepared,env=env,policy=pol)
    limited=project_file_activation(review)
    assert limited['enabled_decision_count']==0 and not limited['file_export_activation_suppressed_in_observed_decisions']
    source=activity_reader(prepared,env=env,policy=pol)
    child=subprocess.run([sys.executable,'-c',source],capture_output=True,timeout=10)
    assert child.returncode==0,child.stderr.decode()
    packet=json.loads(child.stdout);result=project_activity_packet(packet,prepared,env=env,policy=pol)
    assert result['all_current_process_contexts_verified']
    assert not result['file_activation_projections'][0]['file_creation_absence_verified']
    assert not result['all_reporting_paths_observed']
    packet['files'][0]['sha256']='9'*64
    with pytest.raises(ValueError):project_activity_packet(packet,prepared,env=env,policy=pol)


def test_changed_method_descriptor_is_not_executed_on_seal_and_scope_tamper_fails(tmp_path):
    env,pol,prepared,namespace,module=setup(tmp_path,'0.5.23');namespace['base']._OBSERVER.instrument(module)
    manager=module.RequestMetricsExporterManager(types.SimpleNamespace(export_metrics_to_file=False,export_metrics_to_file_dir=None))
    seen=[]
    def trap(self):seen.append(True);raise AssertionError(SECRET)
    module.RequestMetricsExporterManager.exporter_enabled=property(trap)
    raw=finish(prepared,namespace);review=parse_usage_activity(raw,prepared,env=env,policy=pol)
    assert not seen and not review['accounting']['source_code_unchanged']
    prepared['scope']['plan_sha256']='f'*64
    with pytest.raises(ValueError,match='PREPARATION_CHANGED'):parse_usage_activity(raw,prepared,env=env,policy=pol)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_explicit_saved_file_activity_executor_preserves_missing_full_OBS04_EVD_RES_RPT(version,tmp_path):
    import subprocess
    from guard.models import DataOrigin,Evidence,sha256_hex
    from guard.adapters.openai_engine import SGLangAdapter
    from guard.store import Store
    from guard.core.select import select
    from guard.core.judge import judge_plan
    from guard.core.report import build_report
    from tests.builders import baseline_pack,T0
    from guard_sglang.native_c.usage_activity_collection import activity_reader
    from guard_sglang.native_c.usage_activity_execution import SavedFileActivityExecutor,PROFILE,file_activity_recipe_files
    from guard.models import load_pack
    from guard.adapters import vllm_lifecycle_sensor as original_helper
    # Frozen original upstream active pack, not the historical revision-31
    # seed whose OBS04 intentionally had no executor or observation rules.
    pack=load_pack(Path(original_helper.__file__).parents[3]/'packs/PACK-BASELINE')
    env=environment(engine={'name':'sglang','version':version},model={'id':MODEL_ID,'revision':MODEL_REVISION},
        runtime={'gpu_count':1,'gpu_model':'L4','tp_size':1,'pp_size':1,'dp_size':1})
    values={'usage_allowed':False,'usage_report_paths':[],'usage_settings_fresh_process':True}
    pol=policy(pack.ref(),scope={'include':['OBS-04']},values={'OBS-04':values});plan=select(pack,[env],pol)
    target={'schema':'guard-kubernetes-request-binding-target/1','environment_ref':env.ref().model_dump(mode='json')}
    target_raw=canonical_json(target)
    env,pol,prepared,namespace,module=setup(tmp_path,version,selected_env=env,selected_policy=pol,
        plan_sha256=plan.content_sha256,target_sha256=sha256_hex(target_raw))
    namespace['base']._OBSERVER.instrument(module)
    manager=module.RequestMetricsExporterManager(types.SimpleNamespace(export_metrics_to_file=False,export_metrics_to_file_dir=None));assert not manager.exporter_enabled()
    finish(prepared,namespace)
    child=subprocess.run([sys.executable,'-c',activity_reader(prepared,env=env,policy=pol)],capture_output=True,timeout=10)
    assert child.returncode==0
    documents={'policy':canonical_json(pol.model_dump(mode='json')),'selected_plan':canonical_json(plan.model_dump(mode='json')),
        'target':target_raw,'prepared':canonical_json(prepared),'packet':child.stdout}
    cfg={'profile':PROFILE}
    for name,raw in documents.items():
        path=tmp_path/(name+'.json');path.write_bytes(raw);cfg[name]=str(path)
        cfg[{'selected_plan':'selected_plan_raw_sha256','target':'target_raw_sha256'}.get(name,name+'_sha256')]=sha256_hex(raw)
    executor=SavedFileActivityExecutor(cfg);check=pack.checks['OBS-04']
    draft=executor.run(check,env,values,SGLangAdapter(),tmp_path/'collected')
    assert draft.data_origin is DataOrigin.EXAMPLE and draft.status.value=='COMPLETED'
    assert not draft.normal_control.attempted and not any(c.attempted for c in draft.challenges)
    for key in ('usage_new_local_reports','usage_sink_receipts','usage_settings_fresh_process'):
        assert not draft.observations[key].collected and draft.observations[key].value is None
    store=Store(tmp_path/'store');store.put(env);store.put(pol);store.put(plan);artifacts=[]
    for a in draft.artifacts:
        ar=store.put_artifact(a.path.read_bytes());artifacts.append({'name':a.name,'path':ar.path,'sha256':ar.sha256,'bytes':ar.bytes,'collected_at':T0,'collector':a.collector})
    evd=Evidence(id='EVD-EXAMPLE-file-only',created_at=T0,data_origin=draft.data_origin,plan=plan.ref(),check_id='OBS-04',side='single',environment=env.ref(),
        execution={'status':draft.status},normal_control=draft.normal_control,challenges=draft.challenges,observations=draft.observations,artifacts=artifacts).seal();store.put(evd)
    result,=judge_plan(store,pack,plan,as_of=T0);report=build_report(store,pack,plan,as_of=T0);store.put(report)
    assert result.verdicts.security.value!='PASS' and result.evidence==evd.ref()
    refs={(r.kind,r.id,r.sha256) for r in report.inputs_manifest}
    assert ('EVD',evd.id,evd.ref().sha256) in refs and ('RES',result.id,result.ref().sha256) in refs
    assert all(p.is_file() for p in file_activity_recipe_files())
