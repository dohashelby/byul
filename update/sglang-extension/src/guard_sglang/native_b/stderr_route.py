"""Selected pipe endpoints and same-attempt original correspondence only."""
import base64,zlib
from copy import deepcopy
from functools import partial
from importlib.resources import files
from guard.models import canonical_json,sha256_hex
from . import stderr_route_observation as raw,stderr_pipe,process_analysis,process_observation
SOURCE_SHA256='a4c2a431fd61b37ca83069b0ac5cacb2fc89408e2893e5ba5e044f57623345a7'


def _ready(config,value):
    if (type(value) is not dict or set(value)!={'schema','input_sha256','pipe_identity','registered_ns','pidfd_armed','execution_authorized'}
            or value['schema']!='guard-sglang-stderr-pipe-ready/1' or value['input_sha256']!=sha256_hex(canonical_json(config))
            or value['pipe_identity']!=config['pipe_identity'] or not raw.integer(value['registered_ns'])
            or value['pidfd_armed'] is not False or value['execution_authorized'] is not False):
        raise ValueError('SGLANG_STDERR_ROUTE_READY_UNVERIFIED')


def prepare_stderr_route(preparation,*,case,writer,reader,read_fd,stderr_config,stderr_ready):
    if not process_analysis._metadata(writer) or not process_analysis._metadata(reader):
        raise ValueError('SGLANG_STDERR_ROUTE_ACTOR_INPUT_UNVERIFIED')
    expected=stderr_pipe.prepare_stderr_pipe(preparation,case=case,context=writer['source_process_context'],
        pipe_identity=stderr_config.get('pipe_identity') if type(stderr_config) is dict else None,
        timeout_ms=stderr_config.get('timeout_ms') if type(stderr_config) is dict else None)
    if stderr_config!=expected:raise ValueError('SGLANG_STDERR_ROUTE_PIPE_SELECTION_UNVERIFIED')
    _ready(stderr_config,stderr_ready)
    scope={k:preparation[k] for k in ('version','environment_sha256','target_sha256','binding_sha256','attempt_sha256')}
    watches=[process_observation.prepare_watch_input(value,**scope,timeout_ms=1) for value in (writer,reader)]
    source=files(__package__).joinpath('process_observation.py').read_bytes()
    if sha256_hex(source)!=raw.PROCESS_SHA256:raise ValueError('SGLANG_STDERR_ROUTE_PROCESS_SOURCE_CHANGED')
    config={'schema':'guard-sglang-stderr-route-input/1',**{k:preparation[k] for k in raw.SCOPE},'case':case,
        'stderr_input_sha256':sha256_hex(canonical_json(stderr_config)),'ready_sha256':sha256_hex(canonical_json(stderr_ready)),
        'registered_ns':stderr_ready['registered_ns'],'pipe_identity':deepcopy(stderr_config['pipe_identity']),'read_fd':read_fd,
        'writer_expected':watches[0]['expected'],'reader_expected':watches[1]['expected'],
        'process_source_zlib_base64':base64.b64encode(zlib.compress(source,9)).decode()}
    raw.validate_input(config,process_observation);return config


def stderr_route_contract(config):
    process=raw.dependency(config);raw.validate_input(config,process)
    source=files(__package__).joinpath('stderr_route_observation.py').read_bytes()
    if sha256_hex(source)!=SOURCE_SHA256:raise ValueError('SGLANG_STDERR_ROUTE_SOURCE_CHANGED')
    stdin=raw.canonical(config)
    if len(stdin)>32768:raise ValueError('SGLANG_STDERR_ROUTE_INPUT_BOUND')
    return {'schema':'guard-sglang-stderr-route-recipe/1','source':source,'source_sha256':SOURCE_SHA256,
        'stdin':stdin,'stdin_sha256':sha256_hex(stdin),'stdout_byte_limit':65536,
        'project':partial(project_stderr_route,config=deepcopy(config)),
        'requires':'Owned selected writer and independent reader in the same procfs view, UID/clock; after original poll-ready and before approved release. Metadata only: no stream reads/control/wait/GPU query.',
        'embedded_process_source_sha256':raw.PROCESS_SHA256,'producer_authenticated':False,'whole_check_verified':False}


def _same(value,expected):
    return value is not None and all(value[k]==v for k,v in expected.items()) and all(value[k] not in ('Z','X','x') for k in ('process_state','process_state_before'))


def project_stderr_route(envelope,*,config):
    recipe=stderr_route_contract(config)
    fields={'source_before_sha256','source_after_sha256','stdin_sha256','binding_before_sha256','binding_after_sha256','packet','transport_report','data_origin'}
    if (type(envelope) is not dict or set(envelope)!=fields
            or any(envelope[k]!=SOURCE_SHA256 for k in ('source_before_sha256','source_after_sha256'))
            or envelope['stdin_sha256']!=recipe['stdin_sha256'] or type(envelope['data_origin']) is not str
            or envelope['data_origin'] not in ('EXAMPLE','FIELD_CANDIDATE')):raise ValueError('SGLANG_STDERR_ROUTE_ENVELOPE_UNVERIFIED')
    p=envelope['packet'];metas=('observer_before','observer_after','writer_before','writer_after','reader_before','reader_after')
    endpoints=('writer_endpoint_before','writer_endpoint_after','reader_endpoint_before','reader_endpoint_after')
    false_flags=('exclusive_pipe_writer_verified','raw_stderr_writer_authenticated','process_exit_verified','resource_cleanup_verified','whole_check_verified')
    keys={'schema','input_sha256','started_ns','finished_ns',*metas,*endpoints,'gaps','point_in_time_only',*false_flags}
    if (type(p) is not dict or set(p)!=keys or p['schema']!='guard-sglang-stderr-route-observation/1'
            or p['input_sha256']!=recipe['stdin_sha256'] or not raw.integer(p['started_ns']) or not raw.integer(p['finished_ns'])
            or p['started_ns']>p['finished_ns'] or p['point_in_time_only'] is not True or any(p[k] is not False for k in false_flags)
            or type(p['gaps']) is not list or len(p['gaps'])>2 or any(type(g) is not str or g not in raw.GAPS for g in p['gaps'])):
        raise ValueError('SGLANG_STDERR_ROUTE_PACKET_UNVERIFIED')
    for key in metas:
        v=p[key]
        if v is not None and (not process_analysis._metadata(v) or not p['started_ns']<=v['observed_started_ns']<=v['observed_finished_ns']<=p['finished_ns']):
            raise ValueError('SGLANG_STDERR_ROUTE_METADATA_UNVERIFIED')
    gaps=set(p['gaps'])
    writer_ok=all(_same(p[k],config['writer_expected']) for k in ('writer_before','writer_after'))
    reader_ok=all(_same(p[k],config['reader_expected']) for k in ('reader_before','reader_after'))
    if not writer_ok or not reader_ok:gaps.add('stderr_route_selected_generation_unverified')
    first,last=p['observer_before'],p['observer_after'];expected=config['writer_expected']['context']
    observer_ok=bool(first is not None and last is not None and all(first[k]==last[k] for k in raw.IDENTITY)
        and first['context']['pid']!=expected['pid'] and all(first['context'][k]==expected[k] for k in ('uid','boot_sha256','time_namespace','time_offsets_sha256'))
        and all(v[k] not in ('Z','X','x') for v in (first,last) for k in ('process_state','process_state_before')))
    if not observer_ok:gaps.add('stderr_route_observer_generation_or_clock_unverified')
    # Replay must respect the pinned producer's inspection order, not merely
    # place individually valid samples somewhere inside one wide packet.
    sequence=[p[k] for k in ('observer_before','writer_before','reader_before',
        'writer_after','reader_after','observer_after')]
    if (any(v is None for v in sequence) or any(a['observed_finished_ns']>b['observed_started_ns']
            for a,b in zip(sequence,sequence[1:]) if a is not None and b is not None)):
        gaps.add('stderr_route_metadata_sequence_unverified')
    observed=[]
    for key in endpoints:
        # These are Linux fdinfo wire values, including during offline replay
        # on Windows, where os.O_ACCMODE is unavailable.
        v=p[key];fd=2 if key.startswith('writer') else config['read_fd'];access=1 if key.startswith('writer') else 0
        if v is not None and (type(v) is not dict or set(v)!={'fd','identity_before','identity_after','flags','access_mode'}
                or type(v['fd']) is not int or v['fd']!=fd or not raw.integer(v['flags']) or type(v['access_mode']) is not int
                or v['access_mode']!=(v['flags']&3)
                or any(type(v[k]) is not list or len(v[k])!=5 or any(not raw.integer(n) for n in v[k]) for k in ('identity_before','identity_after'))):
            raise ValueError('SGLANG_STDERR_ROUTE_ENDPOINT_UNVERIFIED')
        matched=bool(v is not None and v['identity_before']==v['identity_after']==config['pipe_identity'] and v['access_mode']==access)
        observed.append({'endpoint':key,'fd':fd,'metadata':deepcopy(v),'matches_selected_pipe_and_access_mode':matched})
    if not all(row['matches_selected_pipe_and_access_mode'] for row in observed):gaps.add('stderr_route_selected_pipe_or_access_mode_unverified')
    if p['started_ns']<config['registered_ns']:gaps.add('stderr_route_before_poll_registration')
    report=envelope['transport_report']
    if (type(report) is not dict or set(report)!={'capture_complete','collection_gap','cleanup_errors'}
            or any(type(report[k]) is not bool for k in ('capture_complete','collection_gap')) or type(report['cleanup_errors']) is not list
            or len(report['cleanup_errors'])>32 or any(type(v) is not str or not 0<len(v)<=128 for v in report['cleanup_errors'])):
        raise ValueError('SGLANG_STDERR_ROUTE_TRANSPORT_UNVERIFIED')
    if any(envelope[k]!=config['binding_sha256'] for k in ('binding_before_sha256','binding_after_sha256')) or not report['capture_complete'] or report['collection_gap'] or report['cleanup_errors']:
        gaps.add('stderr_route_target_transport_or_cleanup_unverified')
    return {'schema':'guard-sglang-stderr-route-review/1','input_sha256':recipe['stdin_sha256'],'packet_sha256':sha256_hex(canonical_json(p)),
        'writer_source_context':deepcopy(config['writer_expected']['source_process_context']),
        'reader_source_context':deepcopy(config['reader_expected']['source_process_context']),
        'observed_started_ns':p['started_ns'],'observed_finished_ns':p['finished_ns'],'endpoints':observed,
        'selected_endpoint_correspondence_observed':not gaps,'missing':sorted(gaps),'point_in_time_only':True,
        'exclusive_pipe_writer_verified':False,'raw_stderr_writer_authenticated':False,'collector_execution_authenticated':False,
        'actual_termination_cause_verified':False,'resource_cleanup_verified':False,'whole_check_verified':False}


def correlate_stderr_route(bundle,*,stderr_config,stderr_envelope):
    if type(bundle) is not dict or set(bundle)!={'config','envelope','ready'}:raise ValueError('SGLANG_STDERR_ROUTE_BUNDLE_UNVERIFIED')
    config,envelope,ready=(bundle[k] for k in ('config','envelope','ready'))
    _ready(stderr_config,ready);review=project_stderr_route(envelope,config=config)
    original,gaps=stderr_pipe._packet(stderr_envelope,stderr_config)
    if (config['stderr_input_sha256']!=sha256_hex(canonical_json(stderr_config)) or config['pipe_identity']!=stderr_config['pipe_identity']
            or config['ready_sha256']!=sha256_hex(canonical_json(ready)) or config['registered_ns']!=ready['registered_ns']
            or config['writer_expected']['source_process_context']!=stderr_config['context']
            or any(config[k]!=stderr_config[k] for k in raw.SCOPE)
            or envelope['data_origin']!=stderr_envelope['data_origin']):raise ValueError('SGLANG_STDERR_ROUTE_PIPE_CORRESPONDENCE_UNVERIFIED')
    reader_matches=all(_same(stderr_envelope[k],config['reader_expected']) for k in ('reader_before','reader_after'))
    capture=stderr_envelope['packet'];ordered=capture['started_ns']<=ready['registered_ns']<=review['observed_started_ns']<=review['observed_finished_ns']<=capture['finished_ns']
    missing=set(review['missing'])|set(gaps)
    if not reader_matches:missing.add('stderr_route_pipe_reader_generation_unverified')
    if not ordered:missing.add('stderr_route_pipe_capture_window_unverified')
    return {**review,'same_selected_pipe_reader_and_writer_route_observed':not missing,'missing':sorted(missing),
        'original_route_bundle_sha256':sha256_hex(canonical_json(bundle)),
        'pipe_original_sha256':sha256_hex(original),'ready_original_sha256':sha256_hex(canonical_json(ready)),
        'original_pipe_capture_is_one_observation':True}
