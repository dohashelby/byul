"""Independent journal collection -> protected v3 bundle -> original Guard.

EXAMPLE source/actor inputs are owned fixtures. Only the POSIX disk test uses
real private-file IO; Windows preserves the existing unsupported boundary.
"""
from copy import deepcopy
from pathlib import Path
import json,os,tempfile
import pytest
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_b import normal_episode as archive,normal_episode_executor as runtime,episode_files
from test_native_b_ancestry_collection_archive import episode
from test_native_b_episode_executor import posix_double
import test_native_b_normal_episode as prior


def private_double(payloads):
    fake,fds,closed=posix_double(payloads);open_=fake.open
    def checked_open(name,flags,dir_fd=None):
        if dir_fd is not None and name not in payloads:raise FileNotFoundError(name)
        return open_(name,flags,dir_fd=dir_fd)
    fake.open=checked_open
    return fake,fds,closed


def selected(tmp_path,monkeypatch,version):
    original={}
    def capture(*args,**kwargs):
        value=episode(*args,**kwargs);original.update(cli=value[0],kwargs=value[1]);return value
    monkeypatch.setattr(prior,'example',capture)
    setup=prior.setup(tmp_path,monkeypatch,version)
    executor=setup[4]
    settings={'directory':'/owned-codec-fixture','receipt_sha256':executor.receipt_sha256,
        'expected_scope':deepcopy(executor.expected_scope),'policy_values_sha256':executor.policy_values_sha256}
    return setup,original,{'observation_state':{'normal_startup_episode':settings}}


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_v3_protected_reader_factory_preserves_raw_and_existing_Guard_path(version,tmp_path,monkeypatch):
    setup,_,config=selected(tmp_path,monkeypatch,version)
    fake,_,closed=private_double(setup[-1]);monkeypatch.setattr(episode_files,'os',fake)
    restored=runtime.normal_startup_episode_factory(config)
    assert restored.payloads==setup[-1] and closed
    setup=(*setup[:4],restored,setup[-1])
    monkeypatch.setattr(prior,'setup',lambda *a,**kw:setup)
    prior.test_normal_originals_reach_unmodified_guard_EVD_RES_report_as_partial_not_normal_control_success(tmp_path,monkeypatch,version)
    raw=(tmp_path/'draft/ancestry-collection-000-stdout.json').read_bytes()
    review=json.loads((tmp_path/'draft/normal-episode-review.json').read_bytes())
    assert sha256_hex(raw)==review['facts']['termination_ancestry_collection'][0]['capture_sha256']
    assert not review['whole_check_verified']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_real_private_write_read_and_factory_are_not_in_memory_replay_only(version,tmp_path,monkeypatch):
    setup,original,config=selected(tmp_path,monkeypatch,version)
    with tempfile.TemporaryDirectory(prefix='owned-b147-journal-') as directory:
        target=Path(directory)/'archive'
        if os.name!='posix':
            with pytest.raises(ValueError,match='PRIVATE_OUTPUT_REQUIRES_POSIX'):
                archive.write_normal_startup_evidence(original['cli'],directory=target,**original['kwargs'])
            with pytest.raises(ValueError,match='PRIVATE_READ_REQUIRES_POSIX'):
                runtime.normal_startup_episode_factory(config)
            assert not target.exists();return
        receipt=archive.write_normal_startup_evidence(original['cli'],directory=target,**original['kwargs'])
        assert receipt['schema']==archive.COLLECTION_SCHEMA
        config['observation_state']['normal_startup_episode'].update(directory=str(target),
            receipt_sha256=sha256_hex(canonical_json(receipt)))
        restored=runtime.normal_startup_episode_factory(config)
        pack,check,env,pol,_,_=setup
        result=restored.prepare(check,env,prior.VALUES)
        assert result['review']['facts']['termination_ancestry_collection']
        draft=restored.run(check,env,prior.VALUES,None,Path(directory)/'run')
        by_name={a.name:a for a in draft.artifacts}
        raw=by_name['ancestry-collection-000-stdout.json'].path.read_bytes()
        assert raw==(target/'ancestry-collection-000-stdout.json').read_bytes()
        assert draft.config['originals_persisted'] and not draft.config['whole_check_verified']
        assert draft.normal_control.succeeded is None


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('damage',['missing-raw','raw-hash','implementation','attempt','version','policy'])
def test_missing_or_foreign_originals_never_qualify_same_selected_episode(version,damage,tmp_path,monkeypatch):
    setup,_,config=selected(tmp_path,monkeypatch,version)
    payloads=deepcopy(setup[-1]);settings=config['observation_state']['normal_startup_episode']
    if damage=='missing-raw':payloads.pop('ancestry-collection-000-stdout.json')
    elif damage=='raw-hash':payloads['ancestry-collection-000-stdout.json']+=b' '
    elif damage=='implementation':
        receipt=json.loads(payloads[archive.RECEIPT]);receipt['implementation_pins']['ancestry_journal_collection.py']='0'*64
        payloads[archive.RECEIPT]=canonical_json(receipt);settings['receipt_sha256']=sha256_hex(payloads[archive.RECEIPT])
    else:
        key={'attempt':'attempt_sha256','version':'version','policy':'policy_sha256'}[damage]
        settings['expected_scope'][key]=('0.5.22' if version=='0.5.23' else '0.5.23') if damage=='version' else '0'*64
    fake,_,_=private_double(payloads);monkeypatch.setattr(episode_files,'os',fake)
    with pytest.raises(ValueError):
        restored=runtime.normal_startup_episode_factory(config)
        restored.prepare(setup[1],setup[2],prior.VALUES)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_existing_v2_stderr_bundle_keeps_its_non_collection_source_pins(version,tmp_path,monkeypatch):
    from test_native_b_episode_stderr_originals import selected as pipe_inputs
    cli,kwargs=pipe_inputs(tmp_path,monkeypatch,version,'normal_start')
    bundle=archive.normal_startup_evidence_files(cli,**kwargs)
    payloads={archive.RECEIPT:bundle['receipt_raw'],**bundle['private_files']}
    assert bundle['receipt']['schema']==archive.PIPE_SCHEMA
    assert 'ancestry_journal_collection.py' not in bundle['receipt']['implementation_pins']
    fake,_,_=private_double(payloads);monkeypatch.setattr(episode_files,'os',fake)
    result=episode_files.read_normal_startup_directory('/owned-v2-codec',receipt_sha256=sha256_hex(bundle['receipt_raw']))
    assert result['payloads']==payloads and not result['replay']['whole_check_verified']
