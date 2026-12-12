"""Local independent reader and explicit codec originals, never engine effects."""
import base64
import json
import os
import subprocess
import sys
import tempfile
from copy import deepcopy
from guard.models import canonical_json, sha256_hex
import pytest
from guard_sglang.native_b import ancestry_journal_collection as subject, ancestry_journal, normal_episode
from guard_sglang.native_b import ancestry_journal_observation as raw, termination_ancestry as bridge
from test_native_b_ancestry_journal import base, contract, original_episode
from test_native_b_termination_ancestry import setup, attach


def portable(tmp_path, monkeypatch, version='0.5.23'):
    cli, kwargs, _, _ = original_episode(tmp_path, monkeypatch, version)
    bundle = kwargs['ancestry_journal_bundles'][0]; inputs = bundle['projection_inputs']; c = inputs['contract']['config']
    original = bundle['original_raw']; context = c['expected_context']; config_raw = canonical_json(c)
    recipe = subject.ancestry_journal_collection_contract(config_raw=config_raw, config_sha256=sha256_hex(config_raw))
    metadata = {'sha256':sha256_hex(original), 'collector_before':context, 'collector_after':context,
        'started_ns':1000, 'finished_ns':1001, 'file_identity':[1,2,context['uid'],0o100600,1,len(original),1,1],
        'producer_authenticated':False}
    packet = {'schema':subject.SCHEMA,'config_sha256':recipe['config_sha256'],
        'journal_b64':base64.b64encode(original).decode(),'collector_packet':metadata}
    capture = canonical_json(packet)
    args = dict(config_raw=config_raw, config_sha256=recipe['config_sha256'], capture_raw=capture,
        capture_sha256=sha256_hex(capture), reader_source_sha256=recipe['reader_source_sha256'], projection_inputs=inputs)
    return args, packet, cli, kwargs


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('fail',[False,True])
def test_existing_callback_original_uses_separate_stdlib_reader_without_changing_exit(version,fail,tmp_path,monkeypatch):
    values=setup(tmp_path,monkeypatch,version); m,source=base(tmp_path,'b132_writer')
    context=values[-1]['context_reader']()
    with tempfile.TemporaryDirectory(prefix='owned-b132-') as directory:
        c=contract(context,values[4].config['session'],values[5].config['session'],
            directory if os.name=='posix' else '/owned-not-executed')
        config_raw=canonical_json(c['config']); recipe=subject.ancestry_journal_collection_contract(
            config_raw=config_raw,config_sha256=sha256_hex(config_raw))
        if os.name=='posix':
            writer=raw.open_ancestry_journal(c['config'],base_module=m,base_source=source,observer_source=c['source'])
            hook=attach(values,writer.write); values[6].RELEASE_FAIL=fail
            if fail:
                with pytest.raises(RuntimeError) as caught:values[6].run_scheduler_process(None,None,0,0,0,None)
                assert caught.value is values[8]
            else:assert values[6].run_scheduler_process(None,None,0,0,0,None) is values[9]
            writer.close(hook.close())
        result=subprocess.run([sys.executable,'-I','-B','-'],input=recipe['reader_source'].encode(),capture_output=True,timeout=20)
        if os.name!='posix':
            assert result.returncode!=0 and b'READ_REQUIRES_POSIX' in result.stderr
            return
        assert result.returncode==0,result.stderr.decode(errors='replace')
        ancestry_sha=sha256_hex(__import__('pathlib').Path(bridge.raw.__file__).read_bytes())
        inputs={'contract':ancestry_journal.projection_contract(c),'ancestry_config':{'expected_context':context},
            'binding_before_sha256':'b'*64,'binding_after_sha256':'b'*64,
            'source_before_sha256':c['source_sha256'],'source_after_sha256':c['source_sha256'],
            'ancestry_source_before_sha256':ancestry_sha,'ancestry_source_after_sha256':ancestry_sha,
            'transport_report':{'capture_complete':True,'collection_gap':False,'cleanup_errors':[]},'data_origin':'EXAMPLE'}
        value=subject.project_ancestry_journal_collection(config_raw=config_raw,config_sha256=sha256_hex(config_raw),
            capture_raw=result.stdout,capture_sha256=sha256_hex(result.stdout),
            reader_source_sha256=recipe['reader_source_sha256'],projection_inputs=inputs)
        assert value['review']['records']==2 and value['review']['closed']
        assert not value['whole_check_verified'] and not value['producer_authenticated']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_portable_collection_original_is_preserved_in_existing_episode_replay(version,tmp_path,monkeypatch):
    args,packet,cli,kwargs=portable(tmp_path,monkeypatch,version)
    value=subject.project_ancestry_journal_collection(**args)
    assert value['capture_raw']==args['capture_raw'] and not value['whole_check_verified']
    kwargs['ancestry_journal_bundles']=[value['ancestry_journal_bundle']]
    bundle=normal_episode.normal_startup_evidence_files(cli,**kwargs)
    files={normal_episode.RECEIPT:bundle['receipt_raw'],**bundle['private_files']}
    restored=normal_episode.replay_normal_startup_files(files,receipt_sha256=sha256_hex(bundle['receipt_raw']))
    assert restored['review']==bundle['review']
    assert restored['original_files_verified'] and not restored['whole_check_verified']


@pytest.mark.parametrize('damage',['schema','hash','base64','mode','clock','namespace','selection','reader'])
def test_wrong_collector_original_never_receives_source_or_cleanup_qualification(damage,tmp_path,monkeypatch):
    args,p,_,_=portable(tmp_path,monkeypatch)
    if damage=='schema':p['schema']='wrong'
    elif damage=='hash':args['capture_sha256']='0'*64
    elif damage=='base64':p['journal_b64']='!!'
    elif damage=='mode':p['collector_packet']['file_identity'][3]=0o100644
    elif damage=='clock':p['collector_packet']['started_ns']=0
    elif damage=='namespace':
        p['collector_packet']['collector_before']=dict(p['collector_packet']['collector_before'],time_namespace=123)
        p['collector_packet']['collector_after']=p['collector_packet']['collector_before']
    elif damage=='selection':args['projection_inputs']={**args['projection_inputs'],'contract':[]}
    elif damage=='reader':args['reader_source_sha256']='0'*64
    if damage not in ('hash','selection','reader'):
        args['capture_raw']=canonical_json(p);args['capture_sha256']=sha256_hex(args['capture_raw'])
    with pytest.raises(ValueError):subject.project_ancestry_journal_collection(**args)


@pytest.mark.parametrize('config',[[],{}, {'schema':'wrong'}])
def test_missing_config_is_not_an_armed_writer(config):
    raw=canonical_json(config)
    with pytest.raises(ValueError):subject.ancestry_journal_collection_contract(config_raw=raw,config_sha256=sha256_hex(raw))
