"""Own source modules + real stdlib parser, never a native SGLang/GPU run."""
import argparse
import contextlib
from copy import deepcopy
from importlib.resources import files
import io
import json
import os
from pathlib import Path
import sys
import time
import types
import subprocess
import pytest
from guard.models import sha256_hex,canonical_json
from guard_sglang.native_b import parser_support as host,parser_support_probe as raw,startup_inputs,supply,inventory
from test_native_b_process import world_process
from test_native_b_startup_inputs import ARGS

SERVER_SOURCE=b'''import argparse
CALLS=0
class ServerArgs:
    @staticmethod
    def add_cli_args(parser):
        parser.add_argument('--model-path',required=True)
        parser.add_argument('--tp-size')
        parser.add_argument('--api-key')
def prepare_server_args(argv):
    global CALLS
    CALLS+=1
    parser=argparse.ArgumentParser(prog='sglang serve')
    ServerArgs.add_cli_args(parser)
    parser.parse_args(argv)
    return RESULT
'''
PLUGIN_SOURCE=b'''_plugins_loaded=False
def load_plugins_by_group(group,excluded_dists=None):return CHOICES
def load_plugins():
    global _plugins_loaded
    if _plugins_loaded:return
    _plugins_loaded=True
    load_plugins_by_group('sglang.srt.plugins')
'''


def world(tmp_path,monkeypatch,version='0.5.23',case='configuration_parse_rejection',*,abort=False,return_abort=False):
    release=deepcopy(startup_inputs.source_candidates(version));release['sources']['sglang/srt/server_args.py']={
        'bytes':len(SERVER_SOURCE),'sha256':sha256_hex(SERVER_SOURCE)}
    monkeypatch.setattr(startup_inputs,'source_candidates',lambda version:deepcopy(release))
    monkeypatch.setitem(inventory.PLUGIN_SOURCES,'sglang/srt/plugins/__init__.py',(len(PLUGIN_SOURCE),sha256_hex(PLUGIN_SOURCE)))
    preparation=startup_inputs.prepare_startup_trial_inputs(version,ARGS,**{key:sha256_hex(key.encode()) for key in startup_inputs.BINDINGS})
    recipe=host.parser_support_contract(preparation,case)
    base=types.ModuleType('_EXAMPLE_cli_base');exec(compile(supply.lifecycle_base(),'owned-cli-base','exec'),vars(base))
    _,process_env,_=world_process();actor=deepcopy(process_env['packet']['observed_identity'])
    ctx={**actor['context'],'pid':os.getpid(),'uid':os.geteuid() if hasattr(os,'geteuid') else actor['context']['uid']}
    actor.update(context=ctx,source_process_context=ctx,namespace_pid_chain=[ctx['pid']])
    lines=[];callbacks=[];sentinel=object();cancel=RuntimeError('EXAMPLE-private-main-control-cancel')
    def source_reader(filename,expected):
        body=Path(filename).read_bytes();assert sha256_hex(body)==expected;return body
    def callback(value):
        check=probe.registration_preconditions(value);callbacks.append(check)
        assert check['same_active_preparse_callback_observed']
        if abort:raise cancel
    def returned(value):
        if return_abort:raise cancel
    probe=raw.ParserSupportProbe(recipe['config'],code_digest=base.code_digest,context_reader=lambda:dict(ctx),
        source_reader=source_reader,on_record=lines.append,on_snapshot=callback,on_prepare_return=returned)
    def load(name,source):
        path=tmp_path/(name.rsplit('.',1)[-1]+'.py');path.write_bytes(source)
        module=types.ModuleType(name);module.__file__=str(path)
        vars(module).update(RESULT=sentinel,CHOICES={'EXAMPLE-entry':(object(),'EXAMPLE-distribution')})
        code=compile(source,str(path),'exec',dont_inherit=True,optimize=sys.flags.optimize)
        exec(code,vars(module));probe.instrument(module)
        info={'source_sha256':sha256_hex(source),'code_sha256':base.code_digest(code)}
        probe.modules[name]=info;probe.emit('MODULE',{'module':name,'verified':True,**info});return module
    plugin=load(raw.PLUGINS,PLUGIN_SOURCE);server=load(raw.SERVER,SERVER_SOURCE)
    plugin.load_plugins()
    return preparation,recipe,probe,server,plugin,actor,callbacks,sentinel,cancel,lines


def envelope(recipe,probe,actor,preparation):
    probe.close();after=deepcopy(actor);after.update(observed_started_ns=time.monotonic_ns()+1,observed_finished_ns=time.monotonic_ns()+2)
    return {'source_before_sha256':recipe['source_sha256'],'source_after_sha256':recipe['source_sha256'],
        'config_sha256':recipe['config_sha256'],'binding_before_sha256':preparation['binding_sha256'],
        'binding_after_sha256':preparation['binding_sha256'],'actor_before':actor,'actor_after':after,
        'records_raw':probe.recording(),'data_origin':'EXAMPLE','transport_report':{'capture_complete':True,'collection_gap':False,'cleanup_errors':[]}}


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('case',['normal_start','configuration_parse_rejection'])
def test_actual_registered_parser_and_natural_plugin_selection_reach_same_attempt_review(tmp_path,monkeypatch,version,case):
    p,r,probe,server,plugin,actor,callbacks,sentinel,cancel,lines=world(tmp_path,monkeypatch,version,case)
    args=startup_inputs.startup_trial_arguments(p,case,ARGS);stderr=io.StringIO();profile=sys.getprofile()
    if case=='configuration_parse_rejection':
        with contextlib.redirect_stderr(stderr),pytest.raises(SystemExit) as error:server.prepare_server_args(args)
        assert error.value.code==2
    else:assert server.prepare_server_args(args) is sentinel
    assert server.CALLS==1 and sys.getprofile() is profile
    assert callbacks and callbacks[0]['selected_parser_input_supported_candidate']
    # A retained snapshot cannot replay the live same-thread callback scope.
    assert not probe.registration_preconditions({})['same_active_preparse_callback_observed']
    result=host.project_parser_support(envelope(r,probe,actor,p),preparation=p,case=case)
    fact,=result['facts']['input_support']
    assert result['collection_usable'] and fact['selected_actual_parser_support_observed']
    assert fact['native_configuration_rejection_observed']==(case=='configuration_parse_rejection')
    selected=next(x for x in result['facts']['actual_plugin_calls'] if x['point']=='load_plugins_by_group')
    assert selected['selected_total']==1 and selected['selected_details_omitted']==0
    assert selected['selected_entries'][0]['name_sha256']==sha256_hex(b'EXAMPLE-entry')
    assert probe.recording()==b''.join(lines)
    registered=next(json.loads(line)['payload'] for line in lines if json.loads(line)['event']=='REGISTRATION')
    assert not probe.registration_preconditions(registered)['same_active_preparse_callback_observed']
    assert 'EXAMPLE-private-never-output' not in repr(result) and 'EXAMPLE-entry' not in repr(result)
    assert not result['whole_check_verified'] and result['observations']['activation_scope_complete']['value'] is False
    assert result['facts']['worker_failure_inferred_from_parent_CLI_rejection'] is False


@pytest.mark.parametrize('return_abort',[False,True])
def test_main_control_cancel_preserves_identity_and_is_not_native_configuration_rejection(tmp_path,monkeypatch,return_abort):
    case='normal_start' if return_abort else 'configuration_parse_rejection'
    p,r,probe,server,_,actor,_,_,cancel,_=world(tmp_path,monkeypatch,case=case,abort=not return_abort,return_abort=return_abort)
    with pytest.raises(RuntimeError) as error:server.prepare_server_args(startup_inputs.startup_trial_arguments(p,case,ARGS))
    assert error.value is cancel
    result=host.project_parser_support(envelope(r,probe,actor,p),preparation=p,case=case)
    assert not result['collection_usable'] and not result['facts']['input_support'][0]['native_configuration_rejection_observed']
    assert ('cli_main_postprepare_return_guard_aborted' if return_abort else 'cli_main_control_callback_aborted') in result['collection_gaps']
    assert 'EXAMPLE-private-main-control-cancel' not in repr(result)


@pytest.mark.parametrize('damage',['source','config','binding','actor','transport','missing-after'])
def test_qualification_or_collection_gap_cannot_be_promoted(tmp_path,monkeypatch,damage):
    p,r,probe,server,_,actor,_,_,_,_=world(tmp_path,monkeypatch)
    with contextlib.redirect_stderr(io.StringIO()),pytest.raises(SystemExit):server.prepare_server_args(startup_inputs.startup_trial_arguments(p,'configuration_parse_rejection',ARGS))
    env=envelope(r,probe,actor,p)
    if damage=='source':env['source_after_sha256']='0'*64
    elif damage=='config':env['config_sha256']='0'*64
    elif damage=='binding':env['binding_after_sha256']='0'*64
    elif damage=='actor':env['actor_after']['context']={**env['actor_after']['context'],'start_ticks':42}
    elif damage=='transport':env['transport_report']['collection_gap']=True
    else:env['actor_after']=None
    if damage in ('source','config','actor'):
        with pytest.raises(ValueError):host.project_parser_support(env,preparation=p,case='configuration_parse_rejection')
    else:
        result=host.project_parser_support(env,preparation=p,case='configuration_parse_rejection')
        assert not result['collection_usable'] and result['collection_gaps']


@pytest.mark.parametrize('damage',['unknown-event','extra','plugin-shape','plugin-pair','prepare-pair','snapshot','raw-private','callback-origin','plugin-count-missing'])
def test_malformed_source_protocol_rejected_cleanly(tmp_path,monkeypatch,damage):
    p,r,probe,server,_,actor,_,_,_,_=world(tmp_path,monkeypatch)
    with contextlib.redirect_stderr(io.StringIO()),pytest.raises(SystemExit):server.prepare_server_args(startup_inputs.startup_trial_arguments(p,'configuration_parse_rejection',ARGS))
    env=envelope(r,probe,actor,p);rows=[json.loads(x) for x in env['records_raw'].splitlines()]
    registration=next(row for row in rows if row['event']=='REGISTRATION')
    ending=next(row for row in rows if row['event']=='PREPARE' and row['payload']['phase']=='RAISE')
    if damage=='unknown-event':registration['event']=[]
    elif damage=='extra':registration['payload']['private']='EXAMPLE-rejected'
    elif damage=='plugin-shape':ending['payload']['latest_plugin_operation']={'raw':'EXAMPLE-private'}
    elif damage=='plugin-pair':next(row for row in rows if row['event']=='PLUGIN' and row['payload']['phase']=='RETURN')['payload']['operation']=999
    elif damage=='prepare-pair':ending['payload']['operation']=999
    elif damage=='snapshot':registration['payload']['snapshot']['option_count']=True
    elif damage=='raw-private':registration['payload']['snapshot']['defaults']={'credential':'EXAMPLE-no'}
    elif damage=='plugin-count-missing':next(row['payload'] for row in rows if row['event']=='PLUGIN' and row['payload']['selected_total'] is not None)['selected_total']=None
    else:ending['payload']['exception_origin']='protected_control_callback'
    previous='0'*64;changed=b''
    for row in rows:
        row['previous_sha256']=previous;line=raw.canonical(row)+b'\n';changed+=line;previous=sha256_hex(line)
    env['records_raw']=changed
    with pytest.raises(ValueError):host.project_parser_support(env,preparation=p,case='configuration_parse_rejection')


def test_post_install_code_change_is_used_unchanged_but_not_qualified_or_sent_to_control(tmp_path,monkeypatch):
    p,r,probe,server,_,actor,callbacks,_,_,_=world(tmp_path,monkeypatch)
    original=vars(server.ServerArgs)['add_cli_args'].__func__.__wrapped__
    def changed(parser):return None
    original.__code__=changed.__code__
    with contextlib.redirect_stderr(io.StringIO()),pytest.raises(SystemExit):
        server.prepare_server_args(startup_inputs.startup_trial_arguments(p,'configuration_parse_rejection',ARGS))
    assert not callbacks
    result=host.project_parser_support(envelope(r,probe,actor,p),preparation=p,case='configuration_parse_rejection')
    assert not result['facts']['input_support'][0]['selected_actual_parser_support_observed']
    assert not result['facts']['input_support'][0]['native_configuration_rejection_observed']


def test_plain_parser_snapshot_does_not_execute_dict_properties_or_actions():
    invoked=[]
    class OwnAction(argparse.Action):
        @property
        def __dict__(self):invoked.append('property');raise AssertionError
        def __call__(self,*args):invoked.append('action');raise AssertionError
    parser=argparse.ArgumentParser();parser.add_argument('--owned',action=OwnAction)
    snapshot=raw._snapshot(parser)
    assert snapshot['bounded_complete'] and snapshot['positional_action_count']==0 and not invoked
    class UnknownParser(argparse.ArgumentParser):
        @property
        def __dict__(self):invoked.append('unknown-property');raise AssertionError
    assert raw._snapshot(UnknownParser())['parser_is_stdlib'] is False and not invoked


@pytest.mark.parametrize('kind',['exact','abbreviation','positional'])
def test_registered_or_ambiguous_control_option_is_not_a_safe_unknown_option_candidate(kind):
    parser=argparse.ArgumentParser()
    if kind=='exact':parser.add_argument(raw.REJECTION)
    elif kind=='abbreviation':parser.add_argument(raw.REJECTION+'-extension')
    else:parser.add_argument('remainder',nargs=argparse.REMAINDER)
    snapshot=raw._snapshot(parser)
    assert snapshot['bounded_complete']
    assert snapshot['rejection_option_conflict'] if kind!='positional' else snapshot['positional_action_count']==1


def test_plugin_details_are_bounded_without_losing_total_or_loading_additional_entrypoints(tmp_path,monkeypatch):
    p,r,probe,server,plugin,actor,_,_,_,_=world(tmp_path,monkeypatch)
    plugin._plugins_loaded=False;plugin.CHOICES={f'EXAMPLE-entry-{index}':(object(),'EXAMPLE-dist') for index in range(100)}
    plugin.load_plugins()
    with contextlib.redirect_stderr(io.StringIO()),pytest.raises(SystemExit):server.prepare_server_args(startup_inputs.startup_trial_arguments(p,'configuration_parse_rejection',ARGS))
    result=host.project_parser_support(envelope(r,probe,actor,p),preparation=p,case='configuration_parse_rejection')
    selected=[p for p in result['facts']['actual_plugin_calls'] if p['point']=='load_plugins_by_group'][-1]
    assert selected['selected_total']==100 and len(selected['selected_entries'])==32 and selected['selected_details_omitted']==68
    assert not result['whole_check_verified']


def test_record_sink_error_does_not_change_original_result_and_remains_explicit_gap(tmp_path,monkeypatch):
    p,r,probe,server,_,actor,_,sentinel,_,_=world(tmp_path,monkeypatch,case='normal_start')
    def failed(line):raise OSError('EXAMPLE-private-sink-error')
    probe.on_record=failed
    assert server.prepare_server_args(ARGS) is sentinel
    result=host.project_parser_support(envelope(r,probe,actor,p),preparation=p,case='normal_start')
    assert 'cli_record_callback_failed' in result['collection_gaps'] and not result['collection_usable']
    assert 'EXAMPLE-private-sink-error' not in repr(result)


def test_unqualified_foreign_registration_callback_is_preserved_and_not_wrapped(tmp_path,monkeypatch):
    p,r,probe,server,_,_,_,_,_,_=world(tmp_path,monkeypatch)
    foreign=lambda parser:None
    server.ServerArgs.add_cli_args=staticmethod(foreign)
    probe.instrument(server)
    assert vars(server.ServerArgs)['add_cli_args'].__func__ is foreign
    assert any(json.loads(line)['event']=='INSTALL' and json.loads(line)['payload']['installed'] is False for line in probe.rows)


@pytest.mark.parametrize('version,commit',[('0.5.22','baa9befa381511cd4d56f83980951e5a45fffc6d'),
    ('0.5.23','297e54fd105e974cdf401e5b4d20253a22c16f90')])
def test_fixed_tag_exact_code_points_qualify_without_executing_tag_modules_or_functions(tmp_path,version,commit):
    from test_native_b_startup_inputs import prepare
    preparation=prepare(version);recipe=host.parser_support_contract(preparation,'configuration_parse_rejection')
    base=types.ModuleType('_EXAMPLE_tag_cli_base');exec(compile(supply.lifecycle_base(),'owned-tag-cli-base','exec'),vars(base))
    _,env,_=world_process();ctx={**env['packet']['observed_identity']['context'],'pid':os.getpid(),
        'uid':os.geteuid() if hasattr(os,'geteuid') else env['packet']['observed_identity']['context']['uid']}
    def read(path,expected):
        value=Path(path).read_bytes();assert sha256_hex(value)==expected;return value
    probe=raw.ParserSupportProbe(recipe['config'],code_digest=base.code_digest,context_reader=lambda:ctx,source_reader=read,on_record=lambda line:None)
    default_repo=Path(__file__).resolve().parents[4]/'output/sglang-source-review-20261130.git'
    root=Path(os.environ.get('SGLANG_TEST_REFERENCE_REPO',default_repo))
    before={k for k in sys.modules if k=='sglang' or k.startswith(('sglang.','torch.','vllm.'))}
    for name,relative,points in [(raw.SERVER,'sglang/srt/server_args.py',('prepare_server_args','ServerArgs.add_cli_args')),
            (raw.PLUGINS,'sglang/srt/plugins/__init__.py',('load_plugins','load_plugins_by_group'))]:
        source=subprocess.check_output(['git','--git-dir',str(root),'show',commit+':python/'+relative])
        filename=tmp_path/(name.rsplit('.',1)[-1]+'.py');filename.write_bytes(source)
        assert sha256_hex(source)==recipe['config']['sources'][name]['sha256']
        tree=compile(source,str(filename),'exec',dont_inherit=True,optimize=sys.flags.optimize)
        work=[tree];selected={}
        while work:
            code=work.pop()
            if code.co_qualname in points:selected[code.co_qualname]=code
            work.extend(value for value in code.co_consts if type(value) is types.CodeType)
        module=types.ModuleType(name);module.__file__=str(filename)
        # Function objects use actual tag code but are never invoked. Module
        # imports/dataclass setup, plugin execution and engine are NOT run.
        for point in points:
            function=types.FunctionType(selected[point],vars(module))
            if '.' in point:module.ServerArgs=type('ServerArgs',(),{'add_cli_args':staticmethod(function)})
            else:vars(module)[point]=function
        probe.instrument(module)
    installs=[json.loads(line)['payload'] for line in probe.rows if json.loads(line)['event']=='INSTALL']
    assert len(installs)==2 and all(row['installed'] for row in installs)
    assert not any(json.loads(line)['event'] in ('PREPARE','PLUGIN','REGISTRATION') for line in probe.rows)
    assert before=={k for k in sys.modules if k=='sglang' or k.startswith(('sglang.','torch.','vllm.'))}


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_existing_combined_loader_executes_fixture_once_with_new_first_delegate(tmp_path,monkeypatch,version):
    import ast
    import importlib.machinery
    p,recipe,_,_,_,actor,_,sentinel,_,_=world(tmp_path,monkeypatch,version)
    base_path=tmp_path/'private-loader.py';base_path.write_bytes(recipe['loader_base_source'])
    base=types.ModuleType('_guard_sglang_cli_loader_direct');base.__file__=str(base_path)
    exec(compile(base_path.read_bytes(),str(base_path),'exec',dont_inherit=True,optimize=sys.flags.optimize),vars(base))
    def reader(path,pin):
        body=Path(path).read_bytes();assert sha256_hex(body)==pin;return body
    probe=raw.ParserSupportProbe(recipe['config'],code_digest=base.code_digest,context_reader=lambda:actor['context'],
        source_reader=reader,on_record=lambda line:None)
    shared=probe.shared_delegate(base)
    assert shared.CheckedLoader is base.CheckedLoader and shared.SOURCE_SHA==base.SOURCE_SHA
    assert not hasattr(shared,'Finder') # never included in old per-base finder count
    main=files('guard_sglang.native_c').joinpath('assets','sglang_combined_bootstrap_v1.py.txt')
    original=main.read_bytes();tree=ast.parse(original)
    selected=ast.Module(body=[node for node in tree.body if type(node) is ast.ClassDef
        and node.name in ('SharedObserver','SharedLoader','SharedFinder')],type_ignores=[])
    scope={'ENGINE_MODULE':'EXAMPLE-unused-engine','HTTP_MODULE':'EXAMPLE-unused-http','importlib':__import__('importlib')}
    exec(compile(selected,'owned-existing-combined-loader-classes','exec'),scope)
    finder=scope['SharedFinder']([shared]);assert finder.sources==shared.SOURCE_SHA
    module=types.ModuleType(raw.SERVER);path=tmp_path/'actual-one-exec.py';path.write_bytes(SERVER_SOURCE)
    vars(module).update(RESULT=sentinel);module.__file__=str(path)
    loader=scope['SharedLoader'](raw.SERVER,importlib.machinery.SourceFileLoader(raw.SERVER,str(path)),[shared])
    loader.exec_module(module)
    assert module.CALLS==0
    with contextlib.redirect_stderr(io.StringIO()),pytest.raises(SystemExit):
        module.prepare_server_args(startup_inputs.startup_trial_arguments(p,'configuration_parse_rejection',ARGS))
    assert module.CALLS==1
    assert probe.modules[raw.SERVER]['source_sha256']==sha256_hex(SERVER_SOURCE)
    probe.close()
    assert all(row['payload']['installed'] for row in map(json.loads,probe.rows) if row['event']=='INSTALL')


@pytest.mark.parametrize('damage',['namespace','foreign-digest','source','loader-code','digest-code'])
def test_shared_delegate_refuses_common_namespace_or_unverified_loader(tmp_path,monkeypatch,damage):
    p,recipe,_,_,_,actor,*_=world(tmp_path,monkeypatch)
    path=tmp_path/'private-base.py';path.write_bytes(recipe['loader_base_source'])
    base=types.ModuleType('_guard_sglang_cli_loader_negative');base.__file__=str(path)
    exec(compile(path.read_bytes(),str(path),'exec',dont_inherit=True,optimize=sys.flags.optimize),vars(base))
    original_pins=deepcopy(base.SOURCE_SHA)
    def read(filename,pin):return Path(filename).read_bytes()
    probe=raw.ParserSupportProbe(recipe['config'],code_digest=base.code_digest,context_reader=lambda:actor['context'],
        source_reader=read,on_record=lambda line:None)
    if damage=='namespace':base.__name__='guard.adapters.vllm_lifecycle_sensor'
    elif damage=='foreign-digest':base.code_digest=lambda code:'0'*64
    elif damage=='source':path.write_bytes(path.read_bytes()+b'\n')
    elif damage=='digest-code':
        code=compile('def code_digest(code):\n    raise RuntimeError("EXAMPLE-unqualified-digest-must-not-run")\n',str(path),'exec')
        base.code_digest.__code__=next(item for item in code.co_consts if type(item) is types.CodeType)
    else:base.CheckedLoader.exec_module=lambda self,module:None
    with pytest.raises(ValueError,match='PRIVATE_LOADER_UNVERIFIED'):probe.shared_delegate(base)
    assert base.SOURCE_SHA==original_pins
