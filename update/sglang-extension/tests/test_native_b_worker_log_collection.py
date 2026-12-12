"""Real independent stdlib readout; record content is OWN schema calibration.

No scheduler/engine runs. Empty manifests use the actual store producer;
nonempty packets are explicitly constructed test data, never native evidence.
"""
from pathlib import Path
from copy import deepcopy
import json,logging,os,subprocess,sys,tempfile,threading,time,types
import pytest
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_b import worker_log_collection as host,worker_log_session_observation as store_reader
from guard_sglang.native_b import initialization,worker_error_log,worker_error_log_observation as observer
from guard_sglang.native_b import startup_exit_observation as files,process_observation,supply
from test_native_b_initialization import CONTEXT

ROOT=Path(__file__).resolve().parents[4]
WORK=ROOT/'byul-sglang-dev-first-b-20261203/update'


def config(version):
    receipt=initialization.prepare_initialization_session(version,cause_identity=True)[2]
    context=process_observation.inspect_process(os.getpid())['context'] if os.name=='posix' else {**CONTEXT,'pid':os.getpid()}
    source=Path(logging.__file__).read_bytes()
    return worker_error_log.prepare_worker_error_log_input(receipt,expected_context=context,
        environment_sha256='a'*64,target_sha256='b'*64,binding_sha256='c'*64,attempt_sha256='d'*64,
        logging_source_sha256=sha256_hex(source),logging_source_bytes=len(source))


def scope(recipe,c):
    # Explicit EXAMPLE transport/source inputs; no claim these are remote
    # installed-file measurements or authenticated current target receipts.
    return {'source_before_sha256':recipe['expected_session_asset_sha256'],
        'source_after_sha256':recipe['expected_session_asset_sha256'],
        'binding_before_sha256':c['binding_sha256'],'binding_after_sha256':c['binding_sha256'],
        'transport_report':{'capture_complete':True,'collection_gap':False,'cleanup_errors':[]},'data_origin':'EXAMPLE'}


def read(c,directory):
    raw=canonical_json(c);recipe=host.worker_log_collection_contract(config_raw=raw,config_sha256=sha256_hex(raw),directory=directory)
    result=subprocess.run([sys.executable,*recipe['reader_arguments']],input=recipe['reader_source'].encode(),
        stdout=subprocess.PIPE,stderr=subprocess.PIPE,cwd=str(WORK),timeout=25,check=False)
    assert result.returncode==0,result.stderr[-1000:]
    kwargs={'config_raw':raw,'config_sha256':sha256_hex(raw),'directory':directory,'capture_raw':result.stdout,
        'capture_sha256':sha256_hex(result.stdout),'reader_source_sha256':recipe['reader_source_sha256'],
        'returncode':result.returncode,'envelope_inputs':scope(recipe,c)}
    return kwargs,host.project_worker_log_collection(**kwargs)


def produce(c,directory,detail):
    base=types.ModuleType('_OWN-store-base');exec(compile(supply.lifecycle_base(),'owned-base','exec'),vars(base))
    session=store_reader.open_worker_log_store(c,directory=directory,observer_module=observer,
        observer_source=Path(observer.__file__).read_bytes(),files_module=files,files_source=Path(files.__file__).read_bytes(),
        code_digest=base.code_digest,context_reader=base._context)
    if detail:
        # A closed-schema metadata fixture, NOT a real scheduler LogRecord.
        source,_,line=observer.SOURCES[c['version']];now=time.monotonic_ns()
        packet={'schema':'guard-sglang-worker-error-log-observation/1',**{k:c[k] for k in observer.SCOPE},
            'session':c['session'],'input_sha256':sha256_hex(canonical_json(c)),'sequence':1,
            'context':deepcopy(c['expected_context']),'thread_id':threading.get_ident(),
            'observed_started_ns':now,'observed_finished_ns':now,'native_source_sha256':source,
            'native_function_code_sha256':sha256_hex(b'OWN-format-calibration-not-native-code-proof'),
            'statement_line':line,'key_file_sha256':c['key_file_sha256'],
            'message_hmac_sha256':sha256_hex(b'OWN-format-calibration-no-message'),
            'active_cause_context_verified':False,'source_process_operation':None,'source_cause_operation':None,
            'source_logger_filter_observed':True,**{k:False for k in store_reader.EFFECTS}}
        session.write(packet)
    session.close(None) # Actual producer records absent observer status explicitly.


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('detail',[False,True])
def test_independent_process_reads_exact_originals_without_inventing_live_writer_or_native_log(version,detail):
    c=config(version)
    if os.name!='posix':
        args,result=read(c,'/OWN-unavailable-private-store')
        assert not result['collection_usable'] and result['missing']
        assert not result['collector_and_writer_different_contexts_observed']
        assert result['worker_log_session_bundle']['envelope']['packet']['collector_before'] is None
        return
    with tempfile.TemporaryDirectory(prefix='owned-b157-writer-') as folder:
        produce(c,folder,detail);before={p.name:p.read_bytes() for p in Path(folder).iterdir()}
        args,result=read(c,folder);packet=result['worker_log_session_bundle']['envelope']['packet']
        assert result['collector_and_writer_different_contexts_observed']
        assert packet['collector_before']['pid']!=c['expected_context']['pid']
        assert packet['manifest']['context']==c['expected_context'] and len(packet['records'])==int(detail)
        assert result['originals']['capture_raw']==args['capture_raw']
        assert before=={p.name:p.read_bytes() for p in Path(folder).iterdir()}
        assert not result['collection_usable'] # No observer status/cause was invented.
        assert not result['reader_exit_is_native_worker_failure'] and not result['producer_authenticated']
        assert not result['resource_reclamation_verified'] and not result['whole_check_verified']


@pytest.mark.parametrize('damage',['config-hash','config-extra','config-version','directory','directory-relative'])
def test_bad_selected_config_or_directory_is_rejected_before_reader_execution(damage):
    c=config('0.5.23');directory='/OWN-selected';pin=None
    if damage=='config-extra':c['raw_message']='OWN-must-not-accept'
    elif damage=='config-version':c['version']='0.5.24'
    elif damage=='directory':directory='/OWN/../other'
    elif damage=='directory-relative':directory='OWN-relative'
    raw=canonical_json(c);pin='0'*64 if damage=='config-hash' else sha256_hex(raw)
    with pytest.raises(ValueError):host.worker_log_collection_contract(config_raw=raw,config_sha256=pin,directory=directory)


@pytest.mark.parametrize('damage',['stdout-hash','reader-hash','returncode-type','extra-source-input'])
def test_bad_transport_originals_fail_before_packet_parsing(damage):
    c=config('0.5.23');raw=canonical_json(c);recipe=host.worker_log_collection_contract(config_raw=raw,config_sha256=sha256_hex(raw),directory='/OWN-selected')
    args={'config_raw':raw,'config_sha256':sha256_hex(raw),'directory':'/OWN-selected','capture_raw':b'{}',
        'capture_sha256':sha256_hex(b'{}'),'reader_source_sha256':recipe['reader_source_sha256'],
        'returncode':0,'envelope_inputs':scope(recipe,c)}
    if damage=='stdout-hash':args['capture_sha256']='0'*64
    elif damage=='reader-hash':args['reader_source_sha256']='0'*64
    elif damage=='returncode-type':args['returncode']=True
    else:args['envelope_inputs']['invented_source_authority']=True
    with pytest.raises(ValueError,match='CAPTURE_UNVERIFIED'):host.project_worker_log_collection(**args)


@pytest.mark.parametrize('stdout',[b'',b'OWN-controlled-reader-error'])
def test_nonzero_reader_exit_retains_even_empty_stdout_as_collection_failure(stdout):
    c=config('0.5.23');raw=canonical_json(c);recipe=host.worker_log_collection_contract(config_raw=raw,config_sha256=sha256_hex(raw),directory='/OWN-selected')
    result=host.project_worker_log_collection(config_raw=raw,config_sha256=sha256_hex(raw),directory='/OWN-selected',
        capture_raw=stdout,capture_sha256=sha256_hex(stdout),reader_source_sha256=recipe['reader_source_sha256'],
        returncode=2,envelope_inputs=scope(recipe,c))
    assert result['originals']['capture_raw']==stdout and result['worker_log_session_bundle'] is None
    assert result['collection_review'] is None and not result['reader_exit_is_native_worker_failure']
    assert not result['collection_usable'] and not result['whole_check_verified']
