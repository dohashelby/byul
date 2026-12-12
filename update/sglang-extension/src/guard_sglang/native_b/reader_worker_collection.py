"""Fixed private export file recipe -> existing sealed worker/body join.

No arbitrary raw file or well-formed trigger alone qualifies a header trial.
Public metadata is checked by the standalone reader before readback, then
checked again here. Original source/target/actor/transport gaps remain gaps.
"""
import base64
from copy import deepcopy
from functools import partial
from importlib.resources import files
import json,stat,zlib
from guard.models import sha256_hex
from . import reader_worker_file as raw,reader_trial_wire as wire,reader_trials,reader_trial_analysis
from . import process_analysis,process_observation,worker_dependency_join,sensor,supply

SOURCE_SHA256='9336a1ec6d5183b78dc146993f86d23c539cda54d4f65c66337d009bdef7401c'
MODULES={'process':'process_observation.py','reader':'reader_trials.py','sensor':'sensor.py','wire':'reader_trial_wire.py'}


def prepare_worker_header_file_collection(identity,header_config,*,dependency_config_sha256):
    if not process_analysis._metadata(identity):raise ValueError('SGLANG_READER_FILE_ACTOR_UNVERIFIED')
    reader_trials.validate_input(header_config);c=header_config
    watch=process_observation.prepare_watch_input(identity,version=c['version'],
        environment_sha256=c['environment_ref']['sha256'],target_sha256=c['target_sha256'],
        binding_sha256=c['binding_sha256'],attempt_sha256=c['attempt_sha256'],timeout_ms=1)
    config={'schema':'guard-sglang-worker-reader-file-input/1','watch':watch,'header_config':deepcopy(c),
        'dependency_config_sha256':dependency_config_sha256,
        'expected_model_source_sha256':supply.release(c['version'])['sources'][sensor.MODEL_RUNNER.replace('.','/')+'.py']['sha256'],
        'sources':{}}
    for name,filename in MODULES.items():
        # This fixed reader authenticates its own exact decoder source. The
        # installed package's default observer can belong to a different,
        # preserved generation; select the already-pinned historical asset
        # rather than substitute its digest or replace that active observer.
        body=(files(__package__).joinpath('assets','sglang_reader_body_validator_c1ba1192c943.py.txt').read_bytes() if name=='sensor'
            else files(__package__).joinpath(filename).read_bytes())
        if sha256_hex(body)!=raw.SOURCES[name]:raise ValueError('SGLANG_READER_FILE_DEPENDENCY_CHANGED')
        config['sources'][name]=base64.b64encode(zlib.compress(body,9)).decode()
    raw.dependencies(config)
    return config


def worker_header_file_recipe(config):
    raw.dependencies(config);source=files(__package__).joinpath('reader_worker_file.py').read_bytes()
    if sha256_hex(source)!=SOURCE_SHA256:raise ValueError('SGLANG_READER_FILE_SOURCE_CHANGED')
    stdin=raw.canonical(config)
    if len(stdin)>262144:raise ValueError('SGLANG_READER_FILE_INPUT_BOUND')
    return {'schema':'guard-sglang-worker-reader-file-recipe/1','source':source,'source_sha256':SOURCE_SHA256,
        'stdin':stdin,'stdin_sha256':sha256_hex(stdin),'project':partial(project_worker_header_file,config=deepcopy(config)),
        'function':'collect_worker_header_file','new_engine_or_GPU_calls':False,
        'requires':['Source-pinned read-only exec in the same approved Pod/process namespace and UID',
            'Fresh target/binding before and after, actor identity and closed private file/worker source proof',
            'Original dependency export and its own native sealed body source capture for controller join',
            'A private original/status sink separate from native sensor JSONL; absence is never success'],
        'whole_check_verified':False}


def _stamp(value,uid,regular):
    return (type(value) is list and len(value)==8 and all(type(v) is int and 0<=v<2**64 for v in value)
        and value[2]==uid and stat.S_IMODE(value[3])==(0o600 if regular else 0o700)
        and (stat.S_ISREG(value[3]) and value[4]==1 and 0<value[5]<=raw.MAX_BYTES
            if regular else stat.S_ISDIR(value[3]) and value[4]>=1))


def project_worker_header_file(envelope,*,config):
    raw.dependencies(config);watch=config['watch'];expected=watch['expected'];c=config['header_config']
    fields={'source_before_sha256','source_after_sha256','stdin_sha256','binding_before_sha256','binding_after_sha256','packet','transport_report'}
    if (type(envelope) is not dict or set(envelope)!=fields
            or any(envelope[k]!=SOURCE_SHA256 for k in ('source_before_sha256','source_after_sha256'))
            or envelope['stdin_sha256']!=sha256_hex(raw.canonical(config))):
        raise ValueError('SGLANG_READER_FILE_ENVELOPE_UNVERIFIED')
    packet=envelope['packet'];keys={'schema','input_sha256','started_ns','finished_ns','observer_before','observer_after',
        'actor_before','actor_after','worker_source_before_sha256','worker_source_after_sha256','directory_before','directory_after',
        'file_before','file_after','filename','original_bytes','original_sha256','original_base64','gaps','last_stage',
        'EXAMPLE_private_path_override','writer_authenticated','whole_check_verified'}
    stages=('platform','observer_before','actor_before','worker_source_before','private_directory','private_file',
        'public_metadata_validation','directory_after','actor_after','worker_source_after','observer_after',
        'final_named_file_and_directory','complete')
    if (type(packet) is not dict or set(packet)!=keys or packet['schema']!='guard-sglang-worker-reader-export-file/1'
            or packet['input_sha256']!=envelope['stdin_sha256'] or packet['last_stage'] not in stages
            or any(not raw_integer(packet[k]) for k in ('started_ns','finished_ns')) or packet['started_ns']>packet['finished_ns']
            or type(packet['EXAMPLE_private_path_override']) is not bool
            or any(packet[k] is not False for k in ('writer_authenticated','whole_check_verified'))
            or type(packet['gaps']) is not list or len(packet['gaps'])>4
            or any(type(g) is not str or g not in ('linux_private_reader_support_unavailable',
                'private_header_export_collection_unverified','private_header_export_close_unconfirmed') for g in packet['gaps'])):
        raise ValueError('SGLANG_READER_FILE_PACKET_UNVERIFIED')
    report=envelope['transport_report']
    if (type(report) is not dict or set(report)!={'capture_complete','collection_gap','cleanup_errors'}
            or any(type(report[k]) is not bool for k in ('capture_complete','collection_gap'))
            or type(report['cleanup_errors']) is not list or len(report['cleanup_errors'])>32
            or any(type(g) is not str or not 0<len(g)<=256 for g in report['cleanup_errors'])):
        raise ValueError('SGLANG_READER_FILE_TRANSPORT_UNVERIFIED')
    gaps=set(packet['gaps']);context=expected['source_process_context'];uid=context['uid']
    if packet['last_stage']!='complete':gaps.add('private_export_read_incomplete')
    if packet['EXAMPLE_private_path_override']:gaps.add('EXAMPLE_private_path_override')
    if any(envelope[k]!=c['binding_sha256'] for k in ('binding_before_sha256','binding_after_sha256')):
        gaps.add('private_export_target_binding_unverified')
    for key in ('actor_before','actor_after','observer_before','observer_after'):
        value=packet[key]
        if value is not None and not process_analysis._metadata(value):raise ValueError('SGLANG_READER_FILE_PROCESS_METADATA_UNVERIFIED')
        if value is None:gaps.add('private_export_'+key+'_unavailable');continue
        if not packet['started_ns']<=value['observed_started_ns']<=value['observed_finished_ns']<=packet['finished_ns']:
            gaps.add('private_export_process_sample_order_unverified')
        if key.startswith('actor') and any(value[k]!=v for k,v in expected.items()):gaps.add('private_export_actor_generation_unverified')
    before,after=packet['observer_before'],packet['observer_after']
    if (before is None or after is None or before['context']!=after['context']
            or any(before['context'][k]!=context[k] for k in ('uid','boot_sha256','time_namespace','time_offsets_sha256'))):
        gaps.add('private_export_observer_or_clock_unverified')
    if any(packet[k]!=raw.WORKER_SOURCE for k in ('worker_source_before_sha256','worker_source_after_sha256')):
        gaps.add('private_export_worker_asset_source_unverified')
    for prefix,regular in [('directory',False),('file',True)]:
        values=[packet[prefix+'_'+x] for x in ('before','after')]
        if any(not _stamp(v,uid,regular) for v in values) or values[0]!=values[1]:gaps.add('private_export_'+prefix+'_identity_unverified')
    wanted=f"pid-{context['pid']}-{context['start_ticks']}.jsonl"
    if packet['filename']!=wanted:raise ValueError('SGLANG_READER_FILE_NAME_UNVERIFIED')
    original=value=None
    components=[packet[k] for k in ('original_bytes','original_sha256','original_base64')]
    if any(v is not None for v in components):
        if (type(packet['original_bytes']) is not int or not 0<packet['original_bytes']<=raw.MAX_BYTES
                or not reader_trials._hash(packet['original_sha256']) or type(packet['original_base64']) is not str
                or len(packet['original_base64'])>87384):raise ValueError('SGLANG_READER_FILE_ORIGINAL_BOUND')
        try:original=base64.b64decode(packet['original_base64'],validate=True)
        except (ValueError,TypeError):raise ValueError('SGLANG_READER_FILE_ORIGINAL_UNVERIFIED') from None
        if len(original)!=packet['original_bytes'] or sha256_hex(original)!=packet['original_sha256']:
            raise ValueError('SGLANG_READER_FILE_ORIGINAL_UNVERIFIED')
        value=json.loads(original,object_pairs_hook=raw.unique)
        if raw.canonical(value)+b'\n'!=original:raise ValueError('SGLANG_READER_FILE_ORIGINAL_UNVERIFIED')
        wire.validate_worker_export(value,c,trial=reader_trials,_context=process_observation._context,
            body_receipt=sensor.sglang_reuse_b_load_body_receipt,dependency_config_sha256=config['dependency_config_sha256'],
            expected_model_source_sha256=config['expected_model_source_sha256'],expected_context=context)
        if value['finished_ns']>packet['started_ns']:gaps.add('private_export_not_finished_before_collection')
        if packet['file_before'] is not None and packet['file_before'][5]!=len(original):gaps.add('private_export_file_byte_count_unverified')
    else:gaps.add('private_export_original_unavailable')
    if not report['capture_complete'] or report['collection_gap'] or report['cleanup_errors']:
        gaps.add('private_export_transport_or_cleanup_unverified')
    return {'schema':'guard-sglang-bound-worker-reader-file/1','version':c['version'],'environment_ref':deepcopy(c['environment_ref']),
        'target_sha256':c['target_sha256'],'binding_sha256':c['binding_sha256'],'capture_attempt_sha256':c['attempt_sha256'],
        'collection_usable':not gaps,'collection_gaps':sorted(gaps),'packet':deepcopy(packet),
        'original_raw':original,'worker_export':value,'producer_authenticated':False,'whole_check_verified':False}


def raw_integer(value):return type(value) is int and 0<=value<2**63


def join_worker_header_originals(file_envelope,*,file_config,dependency_export_raw,dependency_join_inputs):
    """Recompute the existing full native/source join, never a supplied review."""
    file=project_worker_header_file(file_envelope,config=file_config)
    required={'export_sha256','envelope','config','capture','receipt','environment_ref','target_sha256','capture_attempt_sha256'}
    if type(dependency_join_inputs) is not dict or set(dependency_join_inputs)!=required:
        raise ValueError('SGLANG_READER_WORKER_JOIN_INPUT_UNVERIFIED')
    joined=worker_dependency_join.correlate_worker_dependency_export(dependency_export_raw,**dependency_join_inputs)
    c=file_config['header_config'];a=dependency_join_inputs['config']['artifact_config']
    if (a['version']!=c['version'] or a['environment_sha256']!=c['environment_ref']['sha256']
            or dependency_join_inputs['environment_ref']!=c['environment_ref']
            or dependency_join_inputs['target_sha256']!=c['target_sha256']
            or any(a[k]!=c[k] for k in ('target_sha256','binding_sha256','attempt_sha256'))
            or dependency_join_inputs['capture_attempt_sha256']!=c['attempt_sha256']):
        raise ValueError('SGLANG_READER_WORKER_JOIN_SCOPE_UNVERIFIED')
    value=file['worker_export'];gaps=set(file['collection_gaps']);corresponds=False
    if value is not None:
        trigger=joined['export_review']['original_trigger'];dep=dependency_join_inputs['envelope']['packet']
        corresponds=bool(joined['same_sealed_worker_operation_verified'] and trigger==value['body_trigger']
            and value['dependency_export_sha256']==sha256_hex(dependency_export_raw)
            and value['dependency_config_sha256']==sha256_hex(raw.canonical(dependency_join_inputs['config']))
            and dep['context_before']==dep['context_after']==value['source_context']
            and dep['finished_ns']<=value['started_ns'])
    if not corresponds:gaps.add('same_sealed_worker_body_and_dependency_export_correspondence_unverified')
    trial_envelope=None
    if value is not None:
        ok=file['collection_usable'] and corresponds
        trial_envelope={'source_before_sha256':reader_trial_analysis.SOURCE_SHA256,
            'source_after_sha256':reader_trial_analysis.SOURCE_SHA256,
            'stdin_sha256':sha256_hex(reader_trial_analysis.canonical(c)),
            'binding_before_sha256':file_envelope['binding_before_sha256'],
            'binding_after_sha256':file_envelope['binding_after_sha256'],
            'observer_before':deepcopy(value['source_context']),'observer_after':deepcopy(value['source_context']),
            'same_observer_executable_before_after':ok,'packet':deepcopy(value['packet']),
            'transport_report':{'capture_complete':ok,'collection_gap':not ok,'cleanup_errors':[]}}
        # Existing packet qualification still governs unsupported contexts,
        # actual native dependency/format controls, policies and side effects.
        reader_trial_analysis.project_header_trial(trial_envelope,config=c)
    return {'schema':'guard-sglang-worker-reader-original-join/1','file_collection':file,'dependency_join':joined,
        'same_sealed_worker_operation_and_file_correspondence_verified':file['collection_usable'] and corresponds,
        'trial_envelope':trial_envelope,'collection_gaps':sorted(gaps),'originals_must_be_retained':True,
        'producer_authenticated':False,'whole_check_verified':False}
