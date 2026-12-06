"""Real stdlib logging + OWN literal source; no installed SGLang/OS claim."""
from copy import deepcopy
import hashlib
import json
import logging
import os
import time
from pathlib import Path
import types
import pytest
from guard_sglang.native_b import supply,worker_error_log_observation as producer,worker_error_log as consumer
from test_native_b_initialization import CONTEXT

SOURCE='''def run_scheduler_process():
    logger.error("Scheduler hit an exception: EXAMPLE-owned-error")
    if raise_native:
        raise sentinel
    return sentinel

def unrelated():
    logger.error("Scheduler hit an exception: EXAMPLE-owned-error")
'''


class Sink(logging.Handler):
    def __init__(self):super().__init__(logging.ERROR);self.records=[]
    def emit(self,record):self.records.append(record)


def example(tmp_path,monkeypatch,version='0.5.23',on_record=None,scope=None):
    tmp_path.mkdir(parents=True,exist_ok=True);path=tmp_path/'owned_scheduler.py';raw=SOURCE.encode();path.write_bytes(raw)
    monkeypatch.setitem(producer.SOURCES,version,(producer.sha(raw),len(raw),2))
    module=types.ModuleType(producer.MODULE);module.__file__=str(path)
    logger=logging.Logger(producer.MODULE,logging.ERROR);logger.propagate=False;sink=Sink();logger.addHandler(sink)
    sentinel=object();module.logger=logger;module.sentinel=sentinel;module.raise_native=False
    exec(compile(raw,str(path),'exec'),vars(module));monkeypatch.setitem(producer.sys.modules,producer.MODULE,module)
    base=types.ModuleType('_EXAMPLE_error_log_code_helper');exec(compile(supply.lifecycle_base(),'owned-helper','exec'),vars(base))
    std=Path(logging.__file__).read_bytes();key=b'k'*32
    config={'schema':'guard-sglang-worker-error-log-input/1','version':version,**{k:hashlib.sha256(k.encode()).hexdigest() for k in producer.SCOPE[1:]},
        'session':'1'*32,'expected_context':{**CONTEXT,'pid':os.getpid()},
        'key_file_sha256':producer.sha(producer.canonical({'schema':'guard-sglang-startup-cause-key/1','key_hex':key.hex()})),
        'logging_source_sha256':producer.sha(std),'logging_source_bytes':len(std)}
    if scope is not None:config.update({k:scope[k] for k in producer.SCOPE[1:]})
    records=[]
    def read_file(filename,sizes,limit):
        # Windows source-IO proof double only; actual bytes are read unchanged.
        data=Path(filename).read_bytes();assert len(data) in sizes and len(data)<=limit
        return data,{'sha256':producer.sha(data),'bytes':len(data),'group_or_other_writable':False}
    args={'key':key,'read_file':read_file,'code_digest':base.code_digest,
        'context_reader':lambda:deepcopy(config['expected_context']),'on_record':records.append if on_record is None else on_record}
    observer=producer.install(config,module,**args)
    return module,observer,config,records,sink,args


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_actual_logging_filter_exports_only_keyed_metadata_preserving_record_return_and_foreign_sink(tmp_path,monkeypatch,version):
    module,observer,config,records,sink,args=example(tmp_path,monkeypatch,version)
    handlers=list(module.logger.handlers)
    try:
        result=module.run_scheduler_process();assert result is module.sentinel and len(sink.records)==1 and len(records)==1
        packet=records[0];assert packet['context']==config['expected_context'] and packet['source_logger_filter_observed']
        assert packet['message_hmac_sha256'] and 'EXAMPLE-owned-error' not in json.dumps(packet)
        assert args['key'].hex() not in json.dumps(packet) and not packet['original_primary_log_sink_write_verified']
        assert not packet['durable_observation_write_verified'] and not packet['whole_scope_complete']
        assert module.logger.handlers==handlers
        module.unrelated();assert len(records)==1 and len(sink.records)==2
    finally:observer.close()
    assert observer.status()['closed'] and observer.status()['own_filter_still_registered'] is False
    assert module.logger.handlers==handlers and not module.logger.filters


def test_native_exception_identity_survives_observer_export_BaseException(tmp_path,monkeypatch):
    def unavailable(packet):raise SystemExit('EXAMPLE-private-export-cancel')
    module,observer,_,records,sink,_=example(tmp_path,monkeypatch,on_record=unavailable)
    failure=RuntimeError('EXAMPLE-native-failure');module.sentinel=failure;module.raise_native=True
    try:
        with pytest.raises(RuntimeError) as caught:module.run_scheduler_process()
        assert caught.value is failure and len(sink.records)==1 and not records
        assert observer.status()['last_gap']=='observation_or_export_unavailable'
        assert 'EXAMPLE-private' not in repr(observer.status())
    finally:observer.close()


def test_foreign_filter_identity_order_and_equality_are_not_touched_by_install_or_close(tmp_path,monkeypatch):
    module,first,config,records,sink,args=example(tmp_path,monkeypatch);first.close();eq=[];visits=[]
    class Foreign:
        def __eq__(self,other):eq.append(True);return False
        def filter(self,record):visits.append(record);return True
    foreign=Foreign();module.logger.filters.append(foreign)
    observer=producer.install(config,module,**args)
    try:
        module.run_scheduler_process();assert len(visits)==1 and visits[0] is sink.records[0]
        assert module.logger.filters[0] is foreign and module.logger.filters[1] is observer
    finally:observer.close()
    assert len(module.logger.filters)==1 and module.logger.filters[0] is foreign and not eq


def test_source_filter_keeps_original_lastResort_behavior_without_adding_a_handler(tmp_path,monkeypatch):
    module,observer,_,records,sink,_=example(tmp_path,monkeypatch);module.logger.removeHandler(sink)
    fallback=Sink();monkeypatch.setattr(logging,'lastResort',fallback)
    try:
        module.run_scheduler_process();assert len(records)==1 and len(fallback.records)==1
        assert not module.logger.handlers
    finally:observer.close();fallback.close()


@pytest.mark.parametrize('damage',['key','stdlib','native','context','existing-callback'])
def test_unverified_install_does_not_modify_existing_logger_callbacks(tmp_path,monkeypatch,damage):
    module,first,config,records,sink,args=example(tmp_path,monkeypatch);first.close();before=list(module.logger.filters)
    if damage=='key':args['key']=b'x'*32
    if damage=='stdlib':config['logging_source_sha256']='0'*64
    if damage=='native':monkeypatch.setitem(producer.SOURCES,config['version'],('0'*64,len(SOURCE.encode()),2))
    if damage=='context':args['context_reader']=lambda:{**config['expected_context'],'start_ticks':999}
    if damage=='existing-callback':
        replacement=lambda *a,**k:None;monkeypatch.setattr(logging.Logger,'error',replacement)
    with pytest.raises(ValueError):producer.install(config,module,**args)
    assert module.logger.filters==before and module.logger.handlers==[sink]
    if damage=='existing-callback':assert logging.Logger.error is replacement


def test_inherited_observer_is_inactive_and_still_accepts_original_log_record(tmp_path,monkeypatch):
    module,observer,_,records,sink,_=example(tmp_path,monkeypatch)
    monkeypatch.setattr(producer,'os',types.SimpleNamespace(getpid=lambda:os.getpid()+1))
    try:
        module.run_scheduler_process();assert not records and len(sink.records)==1
        assert not observer.status()['current_install_process']
    finally:observer.close()


def test_unknown_late_callback_is_preserved_and_own_filter_can_be_removed_by_identity(tmp_path,monkeypatch):
    module,observer,_,records,sink,_=example(tmp_path,monkeypatch)
    replacement=lambda self,level:True;monkeypatch.setattr(logging.Logger,'isEnabledFor',replacement)
    module.run_scheduler_process();assert not records and len(sink.records)==1
    assert observer.status()['last_gap']=='logger_or_callback_changed'
    observer.close();assert logging.Logger.isEnabledFor is replacement and not module.logger.filters


def test_private_filter_registry_replacement_is_not_restored_or_edited(tmp_path,monkeypatch):
    module,observer,_,records,sink,_=example(tmp_path,monkeypatch);changed=list(module.logger.filters);module.logger.filters=changed
    observer.close();assert module.logger.filters is changed and changed[0] is observer
    assert observer.status()['own_filter_still_registered'] is None and observer.status()['closed']
    module.run_scheduler_process();assert not records and len(sink.records)==1


def test_logrecord_values_are_not_formatted_or_compared_through_user_methods(tmp_path,monkeypatch):
    _,observer,_,records,_,_=example(tmp_path,monkeypatch);calls=[]
    class Literal:
        def __str__(self):calls.append('str');return 'EXAMPLE'
        def __eq__(self,other):calls.append('eq');return False
    try:
        record=logging.LogRecord(producer.MODULE,logging.ERROR,'EXAMPLE',2,Literal(),(),None)
        assert observer.filter(record) is True
        record.msg='Scheduler hit an exception: EXAMPLE-owned-error';record.args=Literal()
        assert observer.filter(record) is True
        assert not calls and not records
    finally:observer.close()


def test_detail_budget_does_not_change_delivery_or_native_returns(tmp_path,monkeypatch):
    module,observer,_,records,sink,_=example(tmp_path,monkeypatch)
    try:
        for _ in range(producer.MAX_DETAILS+1):assert module.run_scheduler_process() is module.sentinel
        status=observer.status();assert len(records)==producer.MAX_DETAILS and len(sink.records)==producer.MAX_DETAILS+1
        assert status['detail_omitted_count']==1 and status['matching_source_record_count']==producer.MAX_DETAILS+1
        assert status['export_callback_return_count']==producer.MAX_DETAILS and status['last_gap']=='detail_bound_reached'
    finally:observer.close()


def envelope(config,records,status):
    return {'source_before_sha256':consumer.SOURCE_SHA256,'source_after_sha256':consumer.SOURCE_SHA256,
        'input_sha256':producer.sha(producer.canonical(config)),'binding_before_sha256':config['binding_sha256'],
        'binding_after_sha256':config['binding_sha256'],'data_origin':'EXAMPLE',
        'records_raw':b''.join(producer.canonical(r)+b'\n' for r in records),'observer_status':status,
        'transport_report':{'capture_complete':True,'collection_gap':False,'cleanup_errors':[]}}


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_actual_producer_default_and_empty_packets_reach_strict_consumer_without_fake_sink_qualification(tmp_path,monkeypatch,version):
    module,observer,config,records,_,_=example(tmp_path,monkeypatch,version)
    empty=consumer.project_worker_error_log(envelope(config,records,observer.status()),config=config)
    assert not empty['records'] and 'worker_error_log_record_unobserved' in empty['missing']
    module.run_scheduler_process();observer.close()
    value=consumer.project_worker_error_log(envelope(config,records,observer.status()),config=config)
    assert value['records'][0]['eligible_source_logrecord_filter_fact']
    assert not value['raw_error_text_collected'] and not value['original_primary_log_sink_write_verified']
    assert not value['whole_scope_complete'] and not value['producer_authenticated']


@pytest.mark.parametrize('damage',['source','input','private','sequence','context','clock','effect','status-shape','status-arithmetic'])
def test_malformed_or_private_or_fabricated_effect_wire_is_rejected(tmp_path,monkeypatch,damage):
    module,observer,config,records,_,_=example(tmp_path,monkeypatch);module.run_scheduler_process();observer.close()
    record=records[0];env=envelope(config,records,observer.status())
    if damage=='source':env['source_after_sha256']='0'*64
    if damage=='input':env['input_sha256']='0'*64
    if damage=='private':record['error_message']='EXAMPLE-not-accepted'
    if damage=='sequence':records.append(deepcopy(record))
    if damage=='context':record['context']['start_ticks']+=1
    if damage=='clock':record['observed_finished_ns']=record['observed_started_ns']-1
    if damage=='effect':record['original_primary_log_sink_write_verified']=True
    if damage=='status-shape':env['observer_status']['last_gap']={}
    if damage=='status-arithmetic':env['observer_status']['export_callback_return_count']+=1
    if damage in ('private','sequence','context','clock','effect'):env['records_raw']=b''.join(producer.canonical(r)+b'\n' for r in records)
    with pytest.raises(ValueError):consumer.project_worker_error_log(env,config=config)


@pytest.mark.parametrize('damage',['binding','transport','cleanup'])
def test_target_or_transport_or_cleanup_gap_keeps_original_but_blocks_source_fact(tmp_path,monkeypatch,damage):
    module,observer,config,records,_,_=example(tmp_path,monkeypatch);module.run_scheduler_process();observer.close()
    env=envelope(config,records,observer.status())
    if damage=='binding':env['binding_after_sha256']='0'*64
    if damage=='transport':env['transport_report']['collection_gap']=True
    if damage=='cleanup':env['transport_report']['cleanup_errors']=['EXAMPLE_SOURCE_CLEANUP_UNVERIFIED']
    value=consumer.project_worker_error_log(env,config=config)
    assert value['original_sha256']==producer.sha(env['records_raw']) and value['missing']
    assert not value['records'][0]['eligible_source_logrecord_filter_fact']


def test_sink_callback_write_then_raise_does_not_erase_independently_preserved_metadata_original(tmp_path,monkeypatch):
    written=[]
    def sink(packet):written.append(packet);raise OSError('EXAMPLE-after-write')
    module,observer,config,_,_,_=example(tmp_path,monkeypatch,on_record=sink)
    module.run_scheduler_process();observer.close();value=consumer.project_worker_error_log(envelope(config,written,observer.status()),config=config)
    assert value['records'][0]['eligible_source_logrecord_filter_fact']
    assert 'worker_error_log_status_or_export_return_not_covering_originals' in value['missing']
    assert not value['whole_scope_complete'] and not value['original_primary_log_sink_write_verified']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_real_template_preparer_resolves_current_worker_and_observed_stdlib_without_invented_values(tmp_path,monkeypatch,version):
    from guard_sglang.native_b import initialization
    _,_,receipt=initialization.prepare_initialization_session(version,cause_identity=True)
    module,old,_,_,_,args=example(tmp_path,monkeypatch,version);old.close()
    template=consumer.prepare_worker_error_log_template(receipt,**{k:producer.sha(k.encode()) for k in producer.SCOPE[1:]})
    assert not {'expected_context','logging_source_sha256','logging_source_bytes'} & set(template)
    before=deepcopy(template)
    resolved=producer.resolve_current_worker_input(template,read_file=args['read_file'],context_reader=args['context_reader'])
    assert template==before and resolved['expected_context']['pid']==os.getpid()
    assert resolved['logging_source_sha256']==producer.sha(Path(logging.__file__).read_bytes())
    assert not module.logger.filters


@pytest.mark.parametrize('damage',['changed-context','wrong-pid','unreadable-stdlib','bad-template'])
def test_current_worker_input_has_no_parent_or_zero_identity_fallback(tmp_path,monkeypatch,damage):
    module,old,config,_,_,args=example(tmp_path,monkeypatch);old.close()
    template={k:v for k,v in config.items() if k not in ('expected_context','logging_source_sha256','logging_source_bytes')}
    template['schema']='guard-sglang-worker-error-log-template/1';calls=[]
    def current():
        calls.append(True);ctx=deepcopy(config['expected_context'])
        if damage=='wrong-pid':ctx['pid']+=1
        if damage=='changed-context' and len(calls)>1:ctx['start_ticks']+=1
        return ctx
    if damage=='bad-template':template['expected_context']=config['expected_context']
    if damage=='unreadable-stdlib':
        def unreadable(*a,**k):raise OSError('EXAMPLE-private-reader-text')
        args['read_file']=unreadable
    with pytest.raises(ValueError) as caught:
        producer.resolve_current_worker_input(template,read_file=args['read_file'],context_reader=current)
    assert 'EXAMPLE-private' not in str(caught.value) and not module.logger.filters


@pytest.mark.parametrize('version,commit',[('0.5.22','baa9befa381511cd4d56f83980951e5a45fffc6d'),('0.5.23','297e54fd105e974cdf401e5b4d20253a22c16f90')])
def test_frozen_native_statement_and_source_catalog_are_actual_tag_bytes_without_execution(version,commit):
    import ast,subprocess
    repo=Path(__file__).resolve().parents[4]/'output/sglang-source-review-20261130.git'
    raw=subprocess.check_output(['git','--git-dir='+str(repo),'show',commit+':python/sglang/srt/managers/scheduler.py'])
    expected,size,line=producer.SOURCES[version];assert (producer.sha(raw),len(raw))==(expected,size)
    fn=next(node for node in ast.parse(raw).body if isinstance(node,ast.FunctionDef) and node.name==producer.POINT)
    assert any(isinstance(node,ast.Call) and node.lineno==line and isinstance(node.func,ast.Attribute)
        and isinstance(node.func.value,ast.Name) and node.func.value.id=='logger' and node.func.attr=='error' for node in ast.walk(fn))


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('empty',[False,True])
def test_hash_only_originals_and_empty_originals_replay_in_normal_archive_without_inventing_worker_or_sink(tmp_path,monkeypatch,version,empty):
    from guard.models import sha256_hex
    from guard_sglang.native_b import normal_episode
    from test_native_b_normal_episode import example as normal_example
    (tmp_path/'normal').mkdir()
    cli,kwargs,_,_=normal_example(tmp_path/'normal',monkeypatch,version,components=False)
    module,observer,config,records,_,_=example(tmp_path/'log',monkeypatch,version,scope=kwargs['preparation'])
    if not empty:module.run_scheduler_process()
    observer.close();original=envelope(config,records,observer.status());raw=original['records_raw']
    kwargs['worker_error_log_bundles']=[{'config':config,'envelope':original}]
    archived=normal_episode.normal_startup_evidence_files(cli,**kwargs)
    files={normal_episode.RECEIPT:archived['receipt_raw'],**archived['private_files']}
    replay=normal_episode.replay_normal_startup_files(files,receipt_sha256=sha256_hex(archived['receipt_raw']))
    log=replay['review']['facts']['worker_error_log_observations'][0]
    assert log['log']['original_sha256']==producer.sha(raw) and log['cause_correspondence'] is None
    assert 'worker_error_log_matching_source_worker_original_unobserved' in replay['review']['missing']
    assert 'EXAMPLE-owned-error' not in b''.join(files.values()).decode('utf-8')
    assert not replay['whole_check_verified'] and not log['original_primary_log_sink_write_verified']


def cause_log_example(tmp_path,monkeypatch,version,scope=None):
    """One OWN source call through real B31 wrapper and real stdlib logging.

    The existing literal fixture's message-list append delegates to logging.
    A test-only trace installs the filter before that call and is restored
    before execution. No product trace/profile hook or engine is used.
    Kernel/file/context evidence remains the existing explicit EXAMPLE data.
    """
    import ast,sys
    from guard_sglang.native_b import startup_cause_sensor
    import test_native_b_startup_cause as source_fixture
    import test_native_b_startup_exit as exit_fixture
    from test_native_b_process import world_process
    monkeypatch.setitem(CONTEXT,'pid',os.getpid());box={};packets=[];original=source_fixture.produce
    _,_,watch=world_process()
    if scope is not None:watch.update({k:scope[k] for k in producer.SCOPE[1:]})
    def wrapped(*args,**kwargs):
        previous=sys.gettrace()
        def trace(frame,event,arg):
            if frame.f_code is original.__code__ and event=='line' and 'before_profile' in frame.f_locals and not box:
                values=frame.f_locals;sys.settrace(previous)
                native=values['scheduler'];cause=values['module'];cause_owner=values['observer'];base=values['base'];receipt=values['receipt']
                # The OWN CheckedLoader fixture deliberately omits __file__.
                # Restore its known literal source path only in this fixture.
                source_path=tmp_path/'scheduler.py';native.__file__=str(source_path);raw=source_path.read_bytes()
                fn=next(n for n in ast.parse(raw).body if isinstance(n,ast.FunctionDef) and n.name==producer.POINT)
                line=next(n.lineno for n in ast.walk(fn) if isinstance(n,ast.Call) and isinstance(n.func,ast.Attribute)
                    and isinstance(n.func.value,ast.Name) and n.func.value.id=='MESSAGES' and n.func.attr=='append')
                monkeypatch.setitem(producer.SOURCES,version,(producer.sha(raw),len(raw),line))
                monkeypatch.setitem(sys.modules,producer.MODULE,native)
                cause_path=tmp_path/'owned-cause-sensor.py';cause_path.write_bytes(Path(startup_cause_sensor.__file__).read_bytes());cause.__file__=str(cause_path)
                logger=logging.Logger(producer.MODULE,logging.ERROR);logger.propagate=False;sink=Sink();logger.addHandler(sink);native.logger=logger
                old=native.MESSAGES
                class Messages:
                    def append(self,message):old.append(message);logger.error(message,stacklevel=2)
                native.MESSAGES=Messages()
                def read_file(path,sizes,limit):
                    data=Path(path).read_bytes();assert len(data) in sizes and len(data)<=limit
                    return data,{'sha256':producer.sha(data),'bytes':len(data),'group_or_other_writable':False}
                template=consumer.prepare_worker_error_log_template(receipt,**{k:watch[k] for k in producer.SCOPE[1:]})
                config=producer.resolve_current_worker_input(template,read_file=read_file,context_reader=lambda:dict(CONTEXT))
                observer=producer.install(config,native,key=values['key'],read_file=read_file,code_digest=base.code_digest,
                    context_reader=lambda:dict(CONTEXT),on_record=packets.append,cause_sensor_module=cause,cause_observer=cause_owner)
                box.update(config=config,observer=observer,logger=logger,sink=sink)
                return previous
            return trace
        sys.settrace(trace)
        try:return original(*args,**kwargs)
        finally:sys.settrace(previous)
    monkeypatch.setattr(exit_fixture,'produce',wrapped)
    # The literal source wrapper and original logging filter share this clock.
    cfg,receipt,env,raw=exit_fixture.example(tmp_path,monkeypatch,version=version,clock=time.monotonic_ns)
    if scope is not None:
        for key in producer.SCOPE[1:]:cfg['watch'][key]=scope[key];env['packet']['watch_packet'][key]=scope[key]
        from guard.models import canonical_json,sha256_hex
        value=sha256_hex(canonical_json(cfg));env.update(stdin_sha256=value,
            binding_before_sha256=scope['binding_sha256'],binding_after_sha256=scope['binding_sha256'])
        env['packet']['input_sha256']=value
    box['observer'].close()
    return {'config':cfg,'receipt':receipt,'envelope':env},box['config'],envelope(box['config'],packets,box['observer'].status()),box


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_same_actual_source_call_links_formatter_and_log_filter_by_borrowed_operation_not_just_PID_or_value(tmp_path,monkeypatch,version):
    worker,config,env,box=cause_log_example(tmp_path,monkeypatch,version)
    result=consumer.correlate_worker_error_log(env,config=config,worker_bundle=worker)
    link,=result['correspondences'];record=result['log']['records'][0]['record']
    assert record['active_cause_context_verified'] and record['source_process_operation'] and record['source_cause_operation']
    assert link['unique_source_formatted_error_to_logrecord_filter_correspondence']
    assert link['matching_formatter_operations']==result['distinct_linked_formatter_operations']
    assert not link['same_operation_inferred_from_hmac_or_pid'] and len(box['sink'].records)==1
    assert not result['raw_error_text_collected'] and not result['whole_scope_complete']
    assert 'EXAMPLE-sensitive' not in json.dumps(result)


@pytest.mark.parametrize('damage',['operation','reference-missing','hmac','after-function','target'])
def test_same_PID_or_message_without_exact_source_operation_or_clock_cannot_supply_the_cause_link(tmp_path,monkeypatch,damage):
    worker,config,env,_=cause_log_example(tmp_path,monkeypatch,'0.5.23')
    records=[json.loads(line) for line in env['records_raw'].splitlines()]
    if damage=='operation':records[0]['source_cause_operation']+=100
    if damage=='reference-missing':records[0].update(active_cause_context_verified=False,source_process_operation=None,source_cause_operation=None)
    if damage=='hmac':records[0]['message_hmac_sha256']='0'*64
    if damage=='after-function':
        records[0]['observed_started_ns']+=1000000000;records[0]['observed_finished_ns']+=1000000000
    if damage=='target':env['binding_after_sha256']='0'*64
    env['records_raw']=b''.join(producer.canonical(r)+b'\n' for r in records)
    result=consumer.correlate_worker_error_log(env,config=config,worker_bundle=worker)
    assert not result['correspondences'][0]['unique_source_formatted_error_to_logrecord_filter_correspondence']
    assert result['log']['original_sha256']==producer.sha(env['records_raw']) and not result['whole_scope_complete']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_same_call_hash_only_log_original_and_cause_fact_reach_unmodified_Guard_EVD_RES_report(tmp_path,monkeypatch,version):
    from guard.models import canonical_json,sha256_hex,Evidence,DataOrigin,ExecStatus
    from guard.executors.base import DraftArtifact
    from guard.core.select import select
    from guard.core.run import _normalize
    from guard.core.judge import judge_plan
    from guard.core.report import build_report
    from guard.store import Store
    from tests.builders import T0
    from guard_sglang.native_b import normal_episode
    from guard_sglang.native_b.normal_episode_executor import NormalStartupEpisodeExecutor
    from test_native_b_normal_episode import setup,VALUES
    pack,check,env,pol,old,files=setup(tmp_path,monkeypatch,version)
    selected=json.loads(files['normal-episode-input.json']);prep=selected['preparation']
    cli=json.loads(files['normal-cli-envelope.json']);cli['records_raw']=files['normal-cli-original.jsonl']
    child=tmp_path/'same-call';child.mkdir();worker,config,log,_=cause_log_example(child,monkeypatch,version,scope=prep)
    archived=normal_episode.normal_startup_evidence_files(cli,preparation=prep,worker_bundles=[worker],
        worker_error_log_bundles=[{'config':config,'envelope':log}])
    payloads={normal_episode.RECEIPT:archived['receipt_raw'],**archived['private_files']}
    runtime=NormalStartupEpisodeExecutor(payloads,receipt_sha256=sha256_hex(archived['receipt_raw']),
        expected_scope=old.expected_scope,policy_values_sha256=old.policy_values_sha256)
    def own_io(directory):
        Path(directory).mkdir(parents=True,exist_ok=True);artifacts=[]
        for name,raw in payloads.items():
            path=Path(directory)/name;path.write_bytes(raw);artifacts.append(DraftArtifact(name=name,path=path,collector='EXAMPLE-hash-only-log-IO-double'))
        return artifacts
    monkeypatch.setattr(runtime,'_persist',own_io)
    draft=runtime.run(check,env,VALUES,None,tmp_path/'draft')
    assert draft.status==ExecStatus.ABORTED and draft.data_origin==DataOrigin.EXAMPLE
    steps=draft.observations['activation_steps'].value
    linked=next(s for s in steps if s['component']=='source_worker_hash_only_error_log_records')['observations'][0]
    assert linked['cause_correspondence']['correspondences'][0]['unique_source_formatted_error_to_logrecord_filter_correspondence']
    assert not linked['original_primary_log_sink_write_verified']
    store=Store(tmp_path/'store');store.put(env);store.put(pol);plan=select(pack,[env],pol);store.put(plan);artifacts=[]
    for item in draft.artifacts:
        saved=store.put_artifact(item.path.read_bytes());artifacts.append({'name':item.name,'path':saved.path,'sha256':saved.sha256,
            'bytes':saved.bytes,'collector':item.collector,'collected_at':T0})
    evidence=Evidence(id='EVD-B62-'+version.replace('.',''),created_at=T0,data_origin=draft.data_origin,plan=plan.ref(),check_id=check.id,
        side='single',environment=env.ref(),execution={'status':draft.status,'abort_reason':draft.abort_reason},artifacts=artifacts,**_normalize(check,draft)).seal()
    store.put(evidence);results=judge_plan(store,pack,plan,T0,evidence=[evidence])
    report=build_report(store,pack,plan,T0,evidence=[evidence],judged=results)
    assert report.hash_ok() and evidence.hash_ok() and results[0].verdicts.security.value!='PASS'
    assert 'CONFIRMED_VIOLATION' not in results[0].security_failure_tags
    assert not evidence.observations['activation_scope_complete'].value
    assert 'EXAMPLE-sensitive' not in b''.join(payloads.values()).decode('utf-8')
