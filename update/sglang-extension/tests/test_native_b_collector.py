"""Owned transport callback boundaries using existing real producer fixtures.

EXAMPLE callbacks do not execute a remote command or establish live provenance.
"""
from copy import deepcopy
import json
import pytest
from guard_sglang.native_b import collector
from test_native_b_live import world as native_world
from test_native_b_model_inputs import world as model_world

LIMITS={'reader_timeout_ms':1000,'metadata_bytes':262144,'recording_bytes':8388608}


class Transport:
    def __init__(self,packets,*,damage=None):
        self.packets=packets;self.damage=damage;self.calls=[];self.finished=0;self.binding='c'*64
    def inspect(self,phase):
        self.calls.append(phase)
        if self.damage=='target-after' and phase=='target_after':return '0'*64
        return self.binding
    def execute(self,request):
        stage=request['stage'];self.calls.append(stage)
        assert request['read_only'] and request['timeout_ms']==1000
        assert type(request['source']) is bytes and not request['stdin']
        if self.damage=='throw' and stage=='sealed_recordings':raise RuntimeError('EXAMPLE-credential-never-retain')
        value={'source_sha256':request['source_sha256'],'stdin_sha256':request['stdin_sha256'],
            'binding_before_sha256':self.binding,'binding_after_sha256':self.binding,'exit_code':0,
            'stdout_complete':True,'stdout':json.dumps(self.packets[stage]).encode(),'cleanup_complete':True}
        if self.damage=='duplicate' and stage=='sealed_recordings':value['stdout']=b'{"x":1,"x":2}'
        if self.damage=='nonfinite' and stage=='sealed_recordings':value['stdout']=b'{"x":NaN}'
        if self.damage=='source' and stage=='sealed_recordings':value['source_sha256']='0'*64
        if self.damage=='truncated' and stage=='sealed_recordings':value['stdout_complete']=False
        if self.damage=='exec-cleanup' and stage=='sealed_recordings':value['cleanup_complete']=False
        if self.damage=='model-source' and stage=='model_model_source':value['exit_code']=1
        return value
    def finish(self):
        self.finished+=1
        if self.damage=='finish-throw':raise RuntimeError('EXAMPLE-credential-never-retain')
        return {'capture_complete':True,'collection_gap':False,
            'cleanup_errors':['OWNED_EXEC_CLEANUP_UNVERIFIED'] if self.damage=='finish-cleanup' else []}
    def mount(self,phase):
        self.calls.append('mount_'+phase)
        if self.damage=='mount-after' and phase=='after':raise RuntimeError('EXAMPLE-private')
        return True


def native_transport(envelope,damage=None):
    return Transport({**{k:envelope[k] for k in ('source_before','source_after','assets_before','assets_after')},
        'sealed_recordings':envelope['packet']},damage=damage)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_exact_source_native_producer_to_orchestrated_collector_and_existing_projector(tmp_path,monkeypatch,version):
    recipe,envelope=native_world(tmp_path,monkeypatch,version);transport=native_transport(envelope)
    result=collector.collect_native_session(recipe,inspect_binding=transport.inspect,execute_readonly=transport.execute,
        finish=transport.finish,limits=LIMITS)
    assert result['candidate']['collection_usable'] and result['candidate']['projection']['recordings']
    assert not result['candidate']['runtime_qualified'] and not result['whole_scope_complete']
    assert transport.finished==1 and result['audit']['reader_invocations']==5
    assert [s['stage'] for s in result['audit']['stages']]==['source_before','assets_before','sealed_recordings','source_after','assets_after']


@pytest.mark.parametrize('damage',['throw','duplicate','nonfinite','source','truncated','exec-cleanup','target-after','finish-throw','finish-cleanup'])
def test_missing_corrupt_or_unfinished_transport_never_promotes_preflight_or_skips_final_checks(tmp_path,monkeypatch,damage):
    recipe,envelope=native_world(tmp_path,monkeypatch,'0.5.23');transport=native_transport(envelope,damage)
    result=collector.collect_native_session(recipe,inspect_binding=transport.inspect,execute_readonly=transport.execute,
        finish=transport.finish,limits=LIMITS)
    assert not result['candidate']['collection_usable'] and transport.finished==1
    assert result['candidate']['source_assessments'][0] and result['preflight']['may_read_recordings']
    assert 'target_after' in transport.calls
    if damage in ('throw','duplicate','nonfinite','source','truncated','exec-cleanup'):
        assert 'source_after' not in transport.calls and result['candidate']['projection'] is None
    assert 'EXAMPLE-credential' not in repr(result)


def test_preflight_source_mismatch_never_reads_a_sealed_session(tmp_path,monkeypatch):
    recipe,envelope=native_world(tmp_path,monkeypatch,'0.5.23')
    envelope['source_before']['sources'][0]['sha256']='0'*64;transport=native_transport(envelope)
    result=collector.collect_native_session(recipe,inspect_binding=transport.inspect,execute_readonly=transport.execute,
        finish=transport.finish,limits=LIMITS)
    assert not result['preflight']['may_read_recordings'] and not result['candidate']['collection_usable']
    assert 'sealed_recordings' not in transport.calls and transport.finished==1


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('check',['SUP-03','SUP-05','SUP-09','SUP-11','SUP-13'])
def test_all_independent_model_reader_variants_keep_existing_consumption_limits(version,check):
    recipe,envelope=model_world(check,version);transport=Transport({'model_'+k:v for k,v in envelope['packets'].items()})
    result=collector.collect_model_inputs(recipe,inspect_binding=transport.inspect,inspect_model_mount=transport.mount,
        execute_readonly=transport.execute,finish=transport.finish,limits=LIMITS)
    assert result['candidate']['collection_complete'] and result['candidate']['independent_inputs_usable']
    assert not result['candidate']['actual_worker_consumption_verified'] and transport.finished==1


@pytest.mark.parametrize('damage',['model-source','mount-after','finish-cleanup'])
def test_independently_read_config_survives_later_optional_transport_failure_unqualified(damage):
    recipe,envelope=model_world('SUP-09');transport=Transport({'model_'+k:v for k,v in envelope['packets'].items()},damage=damage)
    result=collector.collect_model_inputs(recipe,inspect_binding=transport.inspect,inspect_model_mount=transport.mount,
        execute_readonly=transport.execute,finish=transport.finish,limits=LIMITS)
    assert result['candidate']['observations']['config']['approved_config_bytes_match']
    assert result['candidate']['independent_inputs_retained'] and not result['candidate']['independent_inputs_usable']
    assert transport.finished==1 and 'target_after' in transport.calls
    assert 'EXAMPLE-private' not in repr(result)


@pytest.mark.parametrize('damage',[None,{}, {'reader_timeout_ms':1,'metadata_bytes':1024,'recording_bytes':True}])
def test_missing_or_bool_limits_cannot_be_execution_defaults(damage):
    recipe,_=model_world()
    with pytest.raises(ValueError,match='LIMITS_INVALID'):
        collector.collect_model_inputs(recipe,inspect_binding=lambda _:None,inspect_model_mount=lambda _:None,
            execute_readonly=lambda _:None,finish=lambda:None,limits=damage)


def test_collector_refuses_seal_mutation_or_changed_recipe_source(tmp_path,monkeypatch):
    recipe,envelope=native_world(tmp_path,monkeypatch,'0.5.23');transport=native_transport(envelope)
    recipe['frame']['action']='seal'
    with pytest.raises(ValueError,match='SEALED_READ_REQUIRED'):
        collector.collect_native_session(recipe,inspect_binding=transport.inspect,execute_readonly=transport.execute,
            finish=transport.finish,limits=LIMITS)
    assert not transport.calls and not transport.finished
    recipe['frame']['action']='read';recipe['source_inventory']['reader_source']+='\n'
    result=collector.collect_native_session(recipe,inspect_binding=transport.inspect,execute_readonly=transport.execute,
        finish=transport.finish,limits=LIMITS)
    assert result['audit']['reader_invocations']==0 and transport.finished==1
    assert not result['candidate']['collection_usable']


def test_actual_pinned_stdlib_source_reader_unsupported_result_blocks_recording_read(tmp_path,monkeypatch):
    import subprocess,sys
    recipe,envelope=native_world(tmp_path,monkeypatch,'0.5.23')
    # Actual source reader, isolated stdlib process; no SGLang/torch import.
    raw=subprocess.run([sys.executable,'-I','-S','-c',recipe['source_inventory']['reader_source']],
        capture_output=True,check=True,timeout=30).stdout
    envelope['source_before']=json.loads(raw)
    transport=native_transport(envelope)
    result=collector.collect_native_session(recipe,inspect_binding=transport.inspect,execute_readonly=transport.execute,
        finish=transport.finish,limits=LIMITS)
    assert not result['candidate']['collection_usable'] and not result['preflight']['may_read_recordings']
    assert 'sealed_recordings' not in transport.calls and transport.finished==1
