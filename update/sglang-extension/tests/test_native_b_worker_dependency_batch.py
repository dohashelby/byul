"""One unchanged B54 callback fan-out; OWN unsupported/success IO examples."""
from copy import deepcopy
from pathlib import Path
import json,os,threading,types,time
import pytest
from guard_sglang.native_b import worker_dependency_batch as host,worker_dependency_batch_observation as producer
from guard_sglang.native_b import loaded_dependencies_observation as dependency,supply
from test_native_b_loaded_dependencies import frame


def world(version='0.5.23'):
    c0,e0=frame(version);c1=deepcopy(c0);c1['module_bindings'][0]['module']='EXAMPLE.second_native'
    configs=[c0,c1];budget=sum(c['artifact_config']['total_file_bytes'] for c in configs)
    base=types.ModuleType('_EXAMPLE_batch_code');exec(compile(supply.lifecycle_base(),'owned-base','exec'),vars(base))
    source=Path(dependency.__file__).read_bytes();primary=[];additional=[];statuses=[]
    args={'dependency_module':dependency,'dependency_source':source,'code_digest':base.code_digest,
        'on_primary_record':primary.append,'on_additional_record':lambda index,raw:additional.append((index,raw)),
        'on_status':statuses.append,'total_file_bytes':budget}
    export={'schema':'guard-sglang-worker-dependency-export/1','input_sha256':dependency.sha(dependency.canonical(c0)),
        'collector_thread_id':threading.get_ident(),'trigger':{'EXAMPLE':'one existing source trigger'},'packet':deepcopy(e0['packet'])}
    export['packet']['input_sha256']=export['input_sha256']
    return configs,args,export,primary,additional,statuses


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_original_64_module_validation_is_unchanged_and_explicit_groups_cover_more(version):
    configs,args,*_=world(version);large=deepcopy(configs[0])
    large['module_bindings']=[{'module':'EXAMPLE.name'+str(i),'artifact_index':0} for i in range(65)]
    with pytest.raises(ValueError):dependency.dependencies(large)
    configs[0]['module_bindings']=large['module_bindings'][:64];configs[1]['module_bindings']=large['module_bindings'][64:]
    prepared=host.prepare_dependency_batch(configs,total_file_bytes=args['total_file_bytes'])
    assert prepared['module_count']==65 and prepared['single_reader_limits_unchanged']
    assert not prepared['all_dependency_scope_authorized']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_actual_unchanged_collector_factory_runs_extra_once_on_the_same_trigger_not_an_engine_call(monkeypatch,version):
    configs,args,export,primary,additional,statuses=world(version);observed=[]
    def observe(config):
        observed.append(dependency.sha(dependency.canonical(config)))
        _,env=frame(version);packet=deepcopy(env['packet']);packet['input_sha256']=dependency.sha(dependency.canonical(config));return packet
    monkeypatch.setattr(dependency,'observe',observe) # OWN IO packet double only
    callback=producer.create_current_worker_batch_sink(configs,**args)
    raw=dependency.canonical(export)+b'\n';assert callback(raw) is None;assert callback(raw) is None
    assert primary==[raw] and len(additional)==1 and len(observed)==1
    assert json.loads(additional[0][1])['trigger']==export['trigger']
    assert callback.status['additional_callback_returned']==[1] and callback.status['shared_trigger_is_one_load']
    assert statuses and not callback.status['whole_scope_complete']


def test_real_default_unsupported_primary_producer_is_retained_and_does_not_create_fake_groups():
    configs,args,_,primary,additional,statuses=world();callback=producer.create_current_worker_batch_sink(configs,**args)
    actual=dependency.create_current_worker_collector(configs[0],callback)
    # On this Windows host the real process preflight returns an explicit gap.
    # No replacement reader or pretend actual module table is supplied.
    packet=actual(None)
    assert primary and json.loads(primary[0])['packet']==packet
    assert not additional and 'primary_export_packet_unverified' in callback.status['gaps']
    assert statuses and not callback.status['whole_scope_complete']


@pytest.mark.parametrize('damage',['scope','image','duplicate','budget','too-many'])
def test_mixed_or_unbounded_or_duplicate_selections_are_not_silently_fixed(damage):
    configs,args,*_=world()
    if damage=='scope':configs[1]['artifact_config']['attempt_sha256']='0'*64
    if damage=='image':configs[1]['artifact_config']['image_proof_sha256']='0'*64
    if damage=='duplicate':configs[1]['module_bindings']=deepcopy(configs[0]['module_bindings'])
    if damage=='budget':args['total_file_bytes']-=1
    if damage=='too-many':configs*=17
    with pytest.raises(ValueError):producer.create_current_worker_batch_sink(configs,**args)


def test_additional_failure_keeps_primary_original_and_exposes_incomplete_group(monkeypatch):
    configs,args,export,primary,additional,statuses=world()
    def unavailable(config):raise ValueError('EXAMPLE-private-do-not-export')
    monkeypatch.setattr(dependency,'observe',unavailable)
    callback=producer.create_current_worker_batch_sink(configs,**args);raw=dependency.canonical(export)+b'\n'
    assert callback(raw) is None and primary==[raw] and not additional
    assert callback.status['gaps']==['additional_dependency_group_1_unconfirmed']
    assert 'EXAMPLE-private' not in repr(callback.status) and statuses


def test_primary_callback_exception_identity_is_preserved_and_batch_is_consumed():
    configs,args,export,*_=world();failure=OSError('EXAMPLE-owned-primary-failure')
    def unavailable(raw):raise failure
    args['on_primary_record']=unavailable;callback=producer.create_current_worker_batch_sink(configs,**args)
    with pytest.raises(OSError) as caught:callback(dependency.canonical(export)+b'\n')
    assert caught.value is failure and callback.status['attempted']
    assert callback(dependency.canonical(export)+b'\n') is None


def joined_world(tmp_path,monkeypatch,version='0.5.23'):
    from test_native_b_worker_dependency_join import example
    from guard.models import sha256_hex
    encoded,args=example(tmp_path,monkeypatch,version)
    configs=[args['config'],deepcopy(args['config'])]
    configs[1]['module_bindings'][0]['module']='EXAMPLE.second_native'
    second=json.loads(encoded);second['input_sha256']=dependency.sha(dependency.canonical(configs[1]))
    second['packet']['input_sha256']=second['input_sha256']
    for point in ('before','after'):second['packet']['modules'][0][point]['module']='EXAMPLE.second_native'
    # This OWN fixture models the real serial callback: the primary read
    # completes before callback start; the second read follows inside it.
    delta=second['packet']['finished_ns']+2-second['packet']['started_ns']
    for key in ('started_ns','finished_ns','before_finished_ns','after_started_ns'):second['packet'][key]+=delta
    for key in ('started_ns','finished_ns'):second['packet']['artifact_packet'][key]+=delta
    second_raw=dependency.canonical(second)+b'\n';env=deepcopy(args['envelope'])
    env['packet']=deepcopy(second['packet']);env['config_sha256']=second['input_sha256']
    collections=[{'index':0,'export_raw':encoded,'export_sha256':sha256_hex(encoded),'envelope':args['envelope']},
        {'index':1,'export_raw':second_raw,'export_sha256':sha256_hex(second_raw),'envelope':env}]
    budget=sum(c['artifact_config']['total_file_bytes'] for c in configs)
    prepared=host.prepare_dependency_batch(configs,total_file_bytes=budget)
    status={'schema':'guard-sglang-worker-dependency-batch-status/1','config_sha256':prepared['config_sha256'],
        'input_sha256':prepared['input_sha256'],'attempted':True,'primary_export_callback_returned':True,
        'additional_callback_returned':[1],'started_ns':args['envelope']['packet']['finished_ns']+1,
        'finished_ns':second['packet']['finished_ns']+1,'gaps':[],
        'status_callback_returned':True,'shared_trigger_is_one_load':True,'whole_scope_complete':False}
    kwargs={k:args[k] for k in ('capture','receipt','environment_ref','target_sha256','capture_attempt_sha256')}
    kwargs.update(total_file_bytes=budget,status=status)
    return configs,collections,kwargs


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_original_wrapper_and_parser_join_two_groups_to_one_return_without_approval(version,tmp_path,monkeypatch):
    configs,collections,kwargs=joined_world(tmp_path,monkeypatch,version)
    result=host.review_dependency_batch(configs,collections,**kwargs)
    assert result['configured_group_correspondence_complete'] and result['distinct_matched_worker_load_returns']==1
    assert len(result['groups'])==2 and not result['approval_or_import_authorized']
    assert not result['whole_check_verified'] and result['declared_selection_is_not_entire_active_dependency_inventory']


@pytest.mark.parametrize('damage',['missing','ambiguous','source','status','status-shape','different-load'])
def test_partial_or_foreign_group_never_erases_the_other_original(damage,tmp_path,monkeypatch):
    configs,collections,kwargs=joined_world(tmp_path,monkeypatch)
    if damage=='missing':collections.pop()
    if damage=='ambiguous':
        other=deepcopy(collections[1]);other['envelope']['binding_after_sha256']='0'*64;collections.append(other)
    if damage=='source':collections[1]['envelope']['sources_after_sha256']={}
    if damage=='status':kwargs['status']=None
    if damage=='status-shape':kwargs['status']['additional_callback_returned']=[[]]
    if damage=='different-load':
        # Same PID/values cannot substitute another source operation.
        value=json.loads(collections[1]['export_raw']);value['trigger']['operation']+=1
        collections[1]['export_raw']=dependency.canonical(value)+b'\n'
        collections[1]['export_sha256']=dependency.sha(collections[1]['export_raw'])
    if damage=='status-shape':
        with pytest.raises(ValueError,match='STATUS_UNVERIFIED'):host.review_dependency_batch(configs,collections,**kwargs)
        return
    result=host.review_dependency_batch(configs,collections,**kwargs)
    assert not result['configured_group_correspondence_complete'] and result['missing']
    first=result['groups'][0]['correspondence']
    assert first['same_sealed_worker_operation_verified'] and first['export_review']['dependency_review']['facts']
    assert not result['whole_check_verified']


def test_identical_export_retries_are_not_new_loads(tmp_path,monkeypatch):
    configs,collections,kwargs=joined_world(tmp_path,monkeypatch);collections+=deepcopy(collections)
    result=host.review_dependency_batch(configs,collections,**kwargs)
    assert result['configured_group_correspondence_complete'] and result['repeated_identical_collection_rows']==2
    assert result['distinct_matched_worker_load_returns']==1 and len(result['originals'])==4


def test_inherited_callback_is_inactive_without_primary_or_additional_write(monkeypatch):
    configs,args,export,primary,additional,statuses=world();callback=producer.create_current_worker_batch_sink(configs,**args)
    monkeypatch.setattr(producer.os,'getpid',lambda:0)
    assert callback(dependency.canonical(export)+b'\n') is None
    assert not primary and not additional and not statuses
    assert callback.status['gaps']==['inherited_dependency_batch_inactive']


def test_late_foreign_factory_preserved_without_calling_it(monkeypatch):
    configs,args,export,primary,additional,statuses=world();callback=producer.create_current_worker_batch_sink(configs,**args)
    def foreign(*args):raise AssertionError('must not invoke a foreign factory')
    monkeypatch.setattr(dependency,'create_current_worker_collector',foreign)
    raw=dependency.canonical(export)+b'\n';assert callback(raw) is None
    assert dependency.create_current_worker_collector is foreign and primary==[raw] and not additional
    assert callback.status['gaps']==['dependency_batch_factory_changed']


def test_producer_status_failure_keeps_primary_and_additional_originals(monkeypatch):
    configs,args,export,primary,additional,statuses=world()
    def observe(config):
        _,env=frame();env['packet']['input_sha256']=dependency.sha(dependency.canonical(config));return env['packet']
    monkeypatch.setattr(dependency,'observe',observe)
    def status_unavailable(raw):raise OSError('EXAMPLE-private-status-path')
    args['on_status']=status_unavailable;callback=producer.create_current_worker_batch_sink(configs,**args)
    assert callback(dependency.canonical(export)+b'\n') is None
    assert primary and additional and not callback.status['status_callback_returned']
    assert callback.status['gaps']==['batch_status_private_export_unconfirmed']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_real_callback_outputs_flow_through_existing_export_parser_and_source_join(version,tmp_path,monkeypatch):
    configs,collections,kwargs=joined_world(tmp_path,monkeypatch,version)
    # The older parser fixture deliberately uses thread_id=1. The producer
    # checks the actual current thread: make this OWN IO example explicit and
    # consistent instead of weakening that installation/trigger boundary.
    for record in kwargs['capture']['projection']['recordings']:
        for call in record['summary']['worker_config_references']:
            call['python_load_body_boundary']['thread_id']=threading.get_ident()
    for collection in collections:
        export=json.loads(collection['export_raw']);export['collector_thread_id']=threading.get_ident()
        export['trigger']['python_load_body_boundary']['thread_id']=threading.get_ident()
        collection['export_raw']=dependency.canonical(export)+b'\n'
        collection['export_sha256']=dependency.sha(collection['export_raw'])
    _,args,_,primary,additional,statuses=world(version)
    args['total_file_bytes']=kwargs['total_file_bytes']
    def observe(config):
        assert config==configs[1]
        packet=deepcopy(collections[1]['envelope']['packet'])
        now=time.monotonic_ns()
        # One zero-duration OWN IO double fits even a coarse platform clock.
        # Do not invent a future +10ns endpoint or relax production ordering.
        for key in ('started_ns','finished_ns','before_finished_ns','after_started_ns'):packet[key]=now
        for key in ('started_ns','finished_ns'):packet['artifact_packet'][key]=now
        return packet
    monkeypatch.setattr(dependency,'observe',observe) # OWN IO only; actual factory and downstream parsers unchanged
    callback=producer.create_current_worker_batch_sink(configs,**args)
    callback(collections[0]['export_raw'])
    assert primary==[collections[0]['export_raw']] and len(additional)==1
    produced=deepcopy(collections)
    produced[1]['export_raw']=additional[0][1];produced[1]['export_sha256']=dependency.sha(additional[0][1])
    produced[1]['envelope']['packet']=json.loads(additional[0][1])['packet']
    kwargs['status']=json.loads(statuses[-1])
    reviewed=host.review_dependency_batch(configs,produced,**kwargs)
    assert reviewed['configured_group_correspondence_complete'] and reviewed['distinct_matched_worker_load_returns']==1, reviewed['missing']
    assert not reviewed['producer_authenticated'] and not reviewed['whole_check_verified']


@pytest.mark.parametrize('damage',['factory','source'])
def test_unknown_factory_or_wrong_fixed_source_is_rejected_before_any_sink_write(monkeypatch,damage):
    configs,args,_,primary,additional,statuses=world()
    if damage=='factory':
        def foreign(*args):raise AssertionError('foreign factory is not an observer')
        monkeypatch.setattr(dependency,'create_current_worker_collector',foreign)
    else:args['dependency_source']+=b'\n'
    with pytest.raises(ValueError,match='UNVERIFIED'):producer.create_current_worker_batch_sink(configs,**args)
    assert not primary and not additional and not statuses
