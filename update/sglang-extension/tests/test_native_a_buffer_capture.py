"""Local actual Writer/protected reader, inert buffer and own callback specimens.

No server, connection, engine, network, GPU, client delay or resource return.
"""
import asyncio,functools,json,subprocess,sys,types
from pathlib import Path
from copy import deepcopy
import pytest
from guard.models import canonical_json,sha256_hex
from guard.adapters import vllm_lifecycle_sensor as immutable
from guard_sglang.native_a.sglang_reuse_a_buffer_capture import (
    prepare_buffer_session,validate_buffer_session,parse_buffer_recording,buffer_capture_contract)
from guard_sglang.native_a.sglang_reuse_a_buffer_session import SglangReuseABufferSession
from test_native_a_buffer_sensor import specimen
from test_native_a_identity_collection import template

VERSIONS=['0.5.22','0.5.23']


def setup(tmp_path,version,*,empty=False):
    observer,site,native,parent,owner,events,active,originals,kw,prepared=specimen(tmp_path,version,'054')
    assets,receipt=prepare_buffer_session(prepared,sites=observer.sites,source_receipt_sha256='a'*64)
    root=tmp_path/'root';directory=root/'data'/receipt['session'];directory.mkdir(parents=True,mode=0o700)
    for name,raw in assets.items():
        p=root/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(raw)
    base=types.ModuleType('_owned_buffer_base');base.__file__=immutable.__file__
    exec(compile(Path(base.__file__).read_bytes(),base.__file__,'exec',dont_inherit=True,optimize=0),vars(base))
    original_open=base._open_directory;original_writer=base.Writer
    base._open_directory=lambda path:original_open(str(directory))  # Private test module path only.
    session=SglangReuseABufferSession(base,receipt=receipt,scopes=prepared['cohort_selection_scopes'])
    observer.emit=session.emit
    if not empty:
        assert asyncio.run(observer.wrap(parent,native_original=native,site=site)(owner,{'type':'http.response.body'})) is None
    return prepared,receipt,session,root,directory,base,original_writer,assets,observer,site,native,owner,active


def wire(directory):return next(directory.glob('pid-*.jsonl')).read_bytes()


def rechain(rows):
    previous='0'*64;parts=[]
    for i,row in enumerate(rows):
        row['seq']=i;row['previous_sha256']=previous;raw=canonical_json(row)+b'\n';parts.append(raw);previous=sha256_hex(raw)
    return b''.join(parts)


@pytest.mark.parametrize('version',VERSIONS)
def test_separate_buffer_sink_and_protected_fd_reader_bind_samples_without_release_or_receiver(tmp_path,version):
    prepared,receipt,session,root,directory,base,writer,*_=setup(tmp_path,version);session.close()
    raw=wire(directory);rows,summary=parse_buffer_recording(raw,receipt=receipt,prepared=prepared)
    assert summary['sample_count']==2 and summary['terminal_parent_call_count']==1 and summary['gaps']==[]
    assert summary['case_samples']=={'0-before':2} and not summary['resource_return_verified']
    assert not summary['actual_client_recipient_verified'] and not summary['complete_request_work_verified']
    assert base.Writer is writer and b'http.response.body' not in raw
    contract=buffer_capture_contract(receipt,prepared,reader_template=template())
    reader=contract['reader_source'].replace("ROOT = Path('/guard-lifecycle')",'ROOT = Path('+repr(str(root))+')')
    done=subprocess.run([sys.executable,'-I','-c',reader],capture_output=True,check=True)
    projection=contract['project'](json.loads(done.stdout));record=projection['recordings'][0]
    assert record['sha256']==sha256_hex(raw) and record['summary']['physical_process_binding_verified']
    assert not projection['source_target_actor_qualified'] and not projection['whole_scope_complete']


@pytest.mark.parametrize('version',VERSIONS)
@pytest.mark.parametrize('damage',['raw-field','site','sequence','request','metric','clock','context','parent'])
def test_original_shape_source_request_clock_and_metric_changes_are_not_accepted(tmp_path,version,damage):
    prepared,receipt,session,_,directory,*_=setup(tmp_path,version);session.close()
    rows=[json.loads(line) for line in wire(directory).splitlines()];sample=rows[1]['payload']
    if damage=='raw-field':sample['body']='OWN-NEVER-EXPORT'
    elif damage=='site':sample['source_sha256']='0'*64
    elif damage=='sequence':sample['sequence']=2
    elif damage=='request':sample['external_request_hmac_sha256']='0'*64
    elif damage=='metric':sample['metrics']['write_buffer_bytes']=-1
    elif damage=='clock':sample['observed_ns']=rows[1]['monotonic_ns']+1
    elif damage=='context':sample['context']['pid']+=1
    else:sample['parent_operation_hmac_sha256']='0'*64
    with pytest.raises(ValueError):parse_buffer_recording(rechain(rows),receipt=receipt,prepared=prepared)


@pytest.mark.parametrize('version',VERSIONS)
@pytest.mark.parametrize('cutoff',['unsealed','unfinished','empty'])
def test_absent_seal_terminal_or_selected_observation_remains_a_gap(tmp_path,version,cutoff):
    prepared,receipt,session,_,directory,*_=setup(tmp_path,version,empty=cutoff=='empty');session.close()
    rows=[json.loads(line) for line in wire(directory).splitlines()]
    if cutoff=='unsealed':rows.pop()
    elif cutoff=='unfinished':rows.pop(2)
    _,summary=parse_buffer_recording(rechain(rows),receipt=receipt,prepared=prepared)
    expected={'unsealed':'buffer_sealed_cutoff_unverified','unfinished':'selected_parent_call_unfinished','empty':'selected_buffer_cases_uncollected'}
    assert expected[cutoff] in summary['gaps']
    assert not summary['resource_return_verified'] and not summary['whole_scope_complete']


@pytest.mark.parametrize('version',VERSIONS)
def test_concurrent_parent_returns_retain_their_own_connection_membership_snapshot(tmp_path,version):
    prepared,receipt,session,_,directory,_,_,_,observer,site,native,owner,active=setup(tmp_path,version,empty=True)
    @functools.wraps(native)
    async def parent(self,message):
        entered[message].set();await release.wait();return message
    wrapped=observer.wrap(parent,native_original=native,site=site)
    async def run():
        nonlocal entered,release
        entered=[asyncio.Event(),asyncio.Event()];release=asyncio.Event()
        a=asyncio.create_task(wrapped(owner,0));await entered[0].wait()
        active['request']='c'*64
        b=asyncio.create_task(wrapped(owner,1));await entered[1].wait()
        release.set();assert await a==0 and await b==1
    entered=release=None;asyncio.run(run());session.close()
    _,summary=parse_buffer_recording(wire(directory),receipt=receipt,prepared=prepared)
    assert summary['sample_count']==4 and summary['terminal_parent_call_count']==2 and not summary['gaps']


@pytest.mark.parametrize('version',VERSIONS)
def test_rejected_sink_payload_is_not_exported_and_target_closure_requires_no_Guard_or_engine(tmp_path,version):
    prepared,receipt,session,_,directory,_,_,assets,*_=setup(tmp_path,version)
    session.emit('UNSUPPORTED',dict(body='OWN-NEVER-EXPORT'));session.close()
    raw=wire(directory);_,summary=parse_buffer_recording(raw,receipt=receipt,prepared=prepared)
    assert b'OWN-NEVER-EXPORT' not in raw and 'buffer_session_event_rejected' in summary['gaps']
    target=tmp_path/'target'
    for name,data in assets.items():
        p=target/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(data)
    script="import sys,importlib.util;sys.path.insert(0,sys.argv[1]);assert importlib.util.find_spec('guard') is None;prior=[sys.monitoring.get_tool(n) for n in range(6)];import owned_a.sglang_reuse_a_buffer_session;assert prior==[sys.monitoring.get_tool(n) for n in range(6)];assert not any(n in sys.modules for n in ('guard','guard_sglang','sglang','torch','vllm','uvicorn'))"
    done=subprocess.run([sys.executable,'-I','-S','-c',script,str(target)],capture_output=True)
    assert done.returncode==0,done.stderr.decode(errors='replace')
    bad=deepcopy(receipt);bad['sites'][0]['source_sha256']='0'*64
    with pytest.raises(ValueError):validate_buffer_session(bad,prepared)


@pytest.mark.parametrize('version',VERSIONS)
def test_metadata_byte_cutoff_matches_existing_reader_file_limit_and_keeps_parent_return(tmp_path,version):
    prepared,receipt,session,_,directory,_,_,_,observer,site,native,owner,_=setup(tmp_path,version)
    session.recorded_bytes=1024**2  # Own local counter boundary specimen, not a runtime fault.
    @functools.wraps(native)
    async def parent(self,message):return 23
    assert asyncio.run(observer.wrap(parent,native_original=native,site=site)(owner,None))==23
    session.close();raw=wire(directory)
    _,summary=parse_buffer_recording(raw,receipt=receipt,prepared=prepared)
    assert len(raw)<2*1024**2 and summary['sample_count']==2
    assert 'buffer_session_recording_bound' in summary['gaps']
    assert not summary['resource_return_verified'] and not summary['whole_scope_complete']
