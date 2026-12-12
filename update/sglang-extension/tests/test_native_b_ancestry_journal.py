"""Existing source callbacks and real private Linux IO; no engine/GPU effects."""
import base64,json,os,tempfile,types
from copy import deepcopy
from pathlib import Path
import pytest
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_b import ancestry_journal as subject,ancestry_journal_observation as raw,supply
from guard_sglang.native_b import termination_ancestry as bridge,normal_episode
from test_native_b_termination_ancestry import setup,attach
import test_native_b_termination_ancestry_episode as prior


def base(tmp_path,name):
    source=supply.lifecycle_base();p=tmp_path/(name+'.py');p.write_bytes(source)
    m=types.ModuleType('_guard_sglang_'+name);m.__file__=str(p)
    exec(compile(source,str(p),'exec',dont_inherit=True,optimize=0),vars(m));return m,source


def contract(context,startup,termination,directory,config=None):
    config={'expected_context':context} if config is None else config
    return subject._contract(config,sha256_hex(canonical_json(config)),
        {'journal':'a'*32,'startup':startup,'termination':termination},str(directory))


def project(original,c,config):
    return subject.project_ancestry_journal(original,contract=c,ancestry_config=config,
        source_before_sha256=c['source_sha256'],source_after_sha256=c['source_sha256'],
        ancestry_source_before_sha256=sha256_hex(Path(bridge.raw.__file__).read_bytes()),
        ancestry_source_after_sha256=sha256_hex(Path(bridge.raw.__file__).read_bytes()),
        binding_before_sha256=config.get('binding_sha256','b'*64),binding_after_sha256=config.get('binding_sha256','b'*64),
        transport_report={'capture_complete':True,'collection_gap':False,'cleanup_errors':[]},data_origin='EXAMPLE')


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('fail',[False,True])
def test_genuine_callback_uses_existing_writer_and_current_actor_reader_without_changing_result(version,fail,tmp_path,monkeypatch):
    values=setup(tmp_path,monkeypatch,version);m,source=base(tmp_path,'journal_writer');context=values[-1]['context_reader']()
    with tempfile.TemporaryDirectory(prefix='owned-b126-') as directory:
        c=contract(context,values[4].config['session'],values[5].config['session'],directory if os.name=='posix' else '/owned-not-executed')
        args=dict(base_module=m,base_source=source,observer_source=c['source'])
        if os.name!='posix':
            with pytest.raises(ValueError,match='CURRENT_ACTOR_UNVERIFIED'):raw.open_ancestry_journal(c['config'],**args)
            return
        journal=raw.open_ancestry_journal(c['config'],**args);hook=attach(values,journal.write);values[6].RELEASE_FAIL=fail
        if fail:
            with pytest.raises(RuntimeError) as caught:values[6].run_scheduler_process(None,None,0,0,0,None)
            assert caught.value is values[8]
        else:assert values[6].run_scheduler_process(None,None,0,0,0,None) is values[9]
        status=hook.close();journal.close(status);assert journal.close(status)==journal.status()
        reader,source=base(tmp_path,'journal_reader');packet=raw.collect_ancestry_journal(c['config'],base_module=reader,base_source=source)
        view=project(packet['raw'],c,{'expected_context':context})
        assert view['closed'] and view['records']==2 and not view['missing']
        assert view['ancestry_bundle']['envelope']['observer_status']==status
        assert not view['whole_check_verified'] and not view['writer_authenticated']
        assert journal.status()['published']==2 and not packet['producer_authenticated']
        assert b'OWN-private-error' not in packet['raw'] and b'OWN-never-exported' not in packet['raw']


@pytest.mark.parametrize('damage',['base-code','base-global','derived-writer','foreign-context','untyped-context','symlink'])
def test_source_or_actor_or_owned_path_failure_does_not_open_a_replacement_journal(damage,tmp_path):
    m,source=base(tmp_path,'boundary');context=m._context() if os.name=='posix' else {'pid':1,'uid':1,'start_ticks':1,'pid_namespace':1,'time_namespace':1,'boot_sha256':'b'*64,'time_offsets_sha256':'c'*64}
    with tempfile.TemporaryDirectory(prefix='owned-b126-boundary-') as directory:
        selected=directory if os.name=='posix' else '/owned-not-executed'
        if damage=='base-code':m.Writer.write=lambda *args:None
        elif damage=='base-global':m.os=object()
        elif damage=='derived-writer':
            # Same method functions do not qualify a different class layout.
            parent=type('OwnedDifferentBase',(),{})
            m.Writer=type('Writer',(parent,),{k:v for k,v in vars(m.Writer).items() if k not in ('__dict__','__weakref__')})
        elif damage=='foreign-context':context['start_ticks']+=1
        elif damage=='untyped-context':context['pid']=True
        elif os.name=='posix':
            link=tmp_path/'selected-link';link.symlink_to(directory,target_is_directory=True);selected=str(link)
        c=contract(context,'b'*32,'c'*32,selected) if damage!='untyped-context' else None
        if c is None:
            with pytest.raises(ValueError,match='CONTEXT_UNVERIFIED'):contract(context,'b'*32,'c'*32,selected)
        else:
            with pytest.raises((ValueError,OSError)):raw.open_ancestry_journal(c['config'],base_module=m,base_source=source,observer_source=c['source'])
        assert not list(Path(directory).iterdir())


def journal_bytes(c,records,status,*,closed=True):
    # Portable codec fixture only. Real producer/readback is tested above.
    rows=[('START',{'schema':raw.SCHEMA,'profile':raw.PROFILE,'commit':'sideband-not-engine-commit','session':c['config']['session'],
        'settings_sha256':c['config_sha256'],'sensor_sha256':c['source_sha256'],'context':c['config']['expected_context'],'producer_authenticated':False})]
    rows.extend(('ANCESTRY',{'raw_base64':base64.b64encode(item).decode(),'sha256':sha256_hex(item)}) for item in records)
    if closed:rows += [('FINAL',{'observer_status':status,'publication_status':{'attempted':len(records),'published':len(records),'last_gap':None,'closed':False}}),('END',{'reason':'OBSERVER_CLOSED'})]
    previous='0'*64;out=b''
    for seq,(event,payload) in enumerate(rows):
        line=raw.canonical({'seq':seq,'event':event,'monotonic_ns':seq,'previous_sha256':previous,'payload':payload})+b'\n';out+=line;previous=sha256_hex(line)
    return out


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_exact_sideband_bytes_reenter_existing_normal_episode_and_Guard(version,tmp_path,monkeypatch):
    cli,kwargs,_,_=prior.example(tmp_path,monkeypatch,version);b=kwargs['termination_ancestry_bundles'][0];config=b['config']
    c=contract(config['expected_context'],kwargs['worker_bundles'][0]['receipt']['session'],kwargs['termination_bundles'][0]['receipt']['session'],'/owned-not-executed',config)
    original=journal_bytes(c,b['envelope']['records_raw'].splitlines(keepends=True),b['envelope']['observer_status'])
    view=project(original,c,config);assert view['ancestry_bundle']==b
    kwargs['termination_ancestry_bundles']=[view['ancestry_bundle']]
    result=normal_episode.normal_startup_evidence_files(cli,**kwargs)
    assert result['review']['facts']['termination_execution_ancestry'][0]['records']
    assert not result['review']['whole_check_verified']


def original_episode(tmp_path,monkeypatch,version='0.5.23',components=True):
    cli,kwargs,_,_=prior.example(tmp_path,monkeypatch,version);b=kwargs.pop('termination_ancestry_bundles')[0];config=b['config']
    c=contract(config['expected_context'],kwargs['worker_bundles'][0]['receipt']['session'],kwargs['termination_bundles'][0]['receipt']['session'],'/owned-not-executed',config)
    original=journal_bytes(c,b['envelope']['records_raw'].splitlines(keepends=True),b['envelope']['observer_status'])
    inputs={'contract':subject.projection_contract(c),'ancestry_config':config,
        'binding_before_sha256':config['binding_sha256'],'binding_after_sha256':config['binding_sha256'],
        'source_before_sha256':c['source_sha256'],'source_after_sha256':c['source_sha256'],
        'ancestry_source_before_sha256':b['envelope']['source_before_sha256'],'ancestry_source_after_sha256':b['envelope']['source_after_sha256'],
        'transport_report':b['envelope']['transport_report'],'data_origin':'EXAMPLE'}
    kwargs['ancestry_journal_bundles']=[{'original_raw':original,'projection_inputs':inputs}]
    bundle=normal_episode.normal_startup_evidence_files(cli,**kwargs)
    return cli,kwargs,bundle,{normal_episode.RECEIPT:bundle['receipt_raw'],**bundle['private_files']}


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_raw_journal_is_retained_revalidated_and_consumed_by_original_Guard_report(version,tmp_path,monkeypatch):
    monkeypatch.setattr(prior.normal,'example',original_episode)
    prior.normal.test_normal_originals_reach_unmodified_guard_EVD_RES_report_as_partial_not_normal_control_success(tmp_path,monkeypatch,version)
    saved=json.loads((tmp_path/'draft/ancestry-journal-000-original.json').read_bytes())
    original=base64.b64decode(saved['original_raw']['base64'],validate=True)
    assert sha256_hex(original)==saved['original_raw']['sha256']
    view=json.loads((tmp_path/'draft/normal-episode-review.json').read_bytes())
    assert view['facts']['termination_ancestry_journal'][0]['original_sha256']==sha256_hex(original)
    assert view['facts']['termination_execution_ancestry'][0]['records'] and not view['whole_check_verified']


@pytest.mark.parametrize('damage',['drop-original','wire-change','different-attempt'])
def test_complete_original_archive_never_accepts_a_missing_changed_or_foreign_journal(damage,tmp_path,monkeypatch):
    cli,kwargs,bundle,files=original_episode(tmp_path,monkeypatch)
    if damage=='different-attempt':
        b=kwargs['ancestry_journal_bundles'][0];c=b['projection_inputs']['ancestry_config'];c['attempt_sha256']='0'*64
        b['projection_inputs']['contract']['config']['ancestry_input_sha256']=sha256_hex(canonical_json(c))
        with pytest.raises(ValueError):normal_episode.normal_startup_evidence_files(cli,**kwargs)
    else:
        if damage=='drop-original':files.pop('ancestry-journal-000-original.json')
        else:files['ancestry-journal-000-original.json']+=b' '
        with pytest.raises(ValueError):normal_episode.replay_normal_startup_files(files,receipt_sha256=sha256_hex(bundle['receipt_raw']))


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_unfinalized_journal_original_and_gap_survive_both_review_and_EVD_input(version,tmp_path,monkeypatch):
    cli,kwargs,_,_=original_episode(tmp_path,monkeypatch,version)
    b=kwargs['ancestry_journal_bundles'][0];b['original_raw']=b'\n'.join(b['original_raw'].splitlines()[:-2])+b'\n'
    bundle=normal_episode.normal_startup_evidence_files(cli,**kwargs);files={normal_episode.RECEIPT:bundle['receipt_raw'],**bundle['private_files']}
    replay=normal_episode.replay_normal_startup_files(files,receipt_sha256=sha256_hex(bundle['receipt_raw']))
    gap='ancestry_sideband_finalization_unobserved';review=replay['review']
    assert gap in review['missing'] and gap in review['observations']['activation_missing']['value']
    assert review['facts']['termination_ancestry_journal'][0]['original_sha256']==sha256_hex(b['original_raw'])
    assert not review['facts']['termination_ancestry_journal'][0]['closed']
    assert any(v['component']=='source_termination_ancestry_journal_originals' for v in review['observations']['activation_steps']['value'])
    assert not review['whole_check_verified']


@pytest.mark.parametrize('damage',['truncated','foreign-source','ancestry-source','binding','chain','extra-final'])
def test_missing_or_mismatched_original_is_not_a_cleanup_or_authority_witness(damage,tmp_path,monkeypatch):
    _,kwargs,_,_=prior.example(tmp_path,monkeypatch);b=kwargs['termination_ancestry_bundles'][0];config=b['config']
    c=contract(config['expected_context'],kwargs['worker_bundles'][0]['receipt']['session'],kwargs['termination_bundles'][0]['receipt']['session'],'/owned-not-executed',config)
    data=journal_bytes(c,b['envelope']['records_raw'].splitlines(keepends=True),b['envelope']['observer_status'],closed=damage!='truncated')
    if damage=='truncated':
        v=project(data,c,config);assert not v['closed'] and v['ancestry_bundle'] is None and v['missing'];return
    if damage=='chain':data=data.replace(b'"previous_sha256":"',b'"previous_sha256":"0',1)
    elif damage=='foreign-source':c['source_sha256']='0'*64
    elif damage=='ancestry-source':
        monkeypatch.setattr(bridge.raw,'CAUSE_SOURCE','0'*64) # not a journal source claim; actual B124 consumer remains authoritative
        v=project(data,c,config)
        with pytest.raises(ValueError):bridge.review_termination_ancestry(v['ancestry_bundle'],worker_bundle=kwargs['worker_bundles'][0],termination_bundle=kwargs['termination_bundles'][0])
        return
    elif damage=='binding':
        v=project(data,c,config);v['ancestry_bundle']['envelope']['binding_after_sha256']='0'*64
        v=bridge.review_termination_ancestry(v['ancestry_bundle'],worker_bundle=kwargs['worker_bundles'][0],termination_bundle=kwargs['termination_bundles'][0]);assert not any(r['qualified_same_source_invocation_correspondence'] for r in v['records']);return
    else:data+=data.splitlines(keepends=True)[-1]
    with pytest.raises(ValueError):project(data,c,config)
