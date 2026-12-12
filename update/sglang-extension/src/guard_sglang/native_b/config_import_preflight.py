"""Prepare/review the exact existing-worker source-binding preflight."""
import base64,zlib
from copy import deepcopy
from importlib.resources import files
from guard.models import canonical_json,sha256_hex
from . import config_import_observation as raw,supply,process_analysis,source_provenance

SOURCE_SHA256='8cb6abd485460e441ede7ac12ff0cb0b6d0221bce13891e6fb2909f14240d6f8'


def _dependencies():
    values={'base':supply.lifecycle_base(),**{name:files(__package__).joinpath(path).read_bytes()
        for name,path in [('provenance','source_provenance.py'),('reader','renderer_provenance.py'),('process','process_observation.py')]}}
    if any((sha256_hex(value),len(value))!=raw.PINS[name] for name,value in values.items()):
        raise ValueError('SGLANG_CONFIG_IMPORT_DEPENDENCY_CHANGED')
    return {name:base64.b64encode(zlib.compress(value,9)).decode() for name,value in values.items()}


def prepare_config_import_preflight(export_raw,*,primary_kwargs,worker_metadata,expected_image_proof_sha256,auto_config_source_sha256=None):
    from .worker_dependency_join import correlate_worker_dependency_export
    joined=correlate_worker_dependency_export(export_raw,**primary_kwargs);c=primary_kwargs['config']['artifact_config']
    if (not raw.digest(expected_image_proof_sha256) or expected_image_proof_sha256!=c['image_proof_sha256']
            or auto_config_source_sha256 is not None and not raw.digest(auto_config_source_sha256)
            or not process_analysis._metadata(worker_metadata) or worker_metadata['source_process_context']!=c['expected_context']
            or worker_metadata['observed_started_ns']<primary_kwargs['envelope']['packet']['finished_ns']):
        raise ValueError('SGLANG_CONFIG_IMPORT_APPROVAL_UNVERIFIED')
    config={'schema':'guard-sglang-config-import-preflight-input/1',**{key:deepcopy(c[key]) for key in raw.SCOPE},
        'expected_context':deepcopy(c['expected_context']),
        'expected_identity':{key:deepcopy(worker_metadata[key]) for key in raw.IDENTITY},
        'selection_observed_finished_ns':worker_metadata['observed_finished_ns'],
        'hf_source_sha256':supply.release(c['version'])['sources'][raw.HF.replace('.','/')+'.py']['sha256'],
        'auto_config_source_sha256':auto_config_source_sha256,'dependencies':_dependencies()}
    raw.validate(config,raw.dependencies(config)['process'])
    ready=joined['same_sealed_worker_operation_verified']
    return {'schema':'guard-sglang-config-import-preflight-preparation/1','worker_join':joined,
        'worker_input_ready':ready,'config':config if ready else None,
        'auto_config_source_approval_supplied':auto_config_source_sha256 is not None,
        'actual_method_called':False,'whole_check_verified':False}


def config_import_preflight_contract(config):
    raw.validate(config,raw.dependencies(config)['process'])
    source=files(__package__).joinpath('config_import_observation.py').read_bytes()
    if sha256_hex(source)!=SOURCE_SHA256:raise ValueError('SGLANG_CONFIG_IMPORT_OBSERVER_CHANGED')
    return {'schema':'guard-sglang-config-import-preflight-recipe/1','source':source,'source_sha256':SOURCE_SHA256,
        'config':deepcopy(config),'input_sha256':sha256_hex(canonical_json(config)),'stdout_byte_limit':131072,
        'entry':'observe(config,module_table=None)','inside_selected_existing_worker_required':True,
        'cannot_invoke_selected_method':True,'whole_check_verified':False}


def project_config_import_preflight(envelope,*,config):
    recipe=config_import_preflight_contract(config)
    fields={'source_before_sha256','source_after_sha256','input_sha256','binding_before_sha256','binding_after_sha256',
        'packet','transport_report','data_origin'}
    if (type(envelope) is not dict or set(envelope)!=fields
            or any(envelope[k]!=SOURCE_SHA256 for k in ('source_before_sha256','source_after_sha256'))
            or envelope['input_sha256']!=recipe['input_sha256']
            or envelope['data_origin']!=('EXAMPLE' if config['input_kind']=='EXAMPLE' else 'FIELD_CANDIDATE')):
        raise ValueError('SGLANG_CONFIG_IMPORT_ENVELOPE_UNVERIFIED')
    p=envelope['packet'];flags=('actual_method_called','import_authorization_verified','producer_authenticated','whole_check_verified')
    keys={'schema','input_sha256','started_ns','finished_ns','observer_before','observer_after','hf_parser_source',
        'auto_config_source','selected_callable','binding_stable','probe_fields_present','python_runtime','module_table_scope','gaps',*flags}
    integer=lambda v:type(v) is int and 0<=v<2**63
    if (type(p) is not dict or set(p)!=keys or p['schema']!='guard-sglang-config-import-preflight/1'
            or p['input_sha256']!=recipe['input_sha256'] or not integer(p['started_ns']) or not integer(p['finished_ns'])
            or p['started_ns']>p['finished_ns'] or type(p['binding_stable']) is not bool
            or p['module_table_scope'] not in ('current_worker_sys_modules','EXAMPLE_explicit_module_table')
            or type(p['gaps']) is not list or len(p['gaps'])>len(raw.GAPS)
            or any(type(g) is not str or g not in raw.GAPS for g in p['gaps']) or p['gaps']!=sorted(set(p['gaps']))
            or type(p['probe_fields_present']) is not dict or set(p['probe_fields_present'])!=set(raw.LOCALS)
            or any(type(v) is not bool for v in p['probe_fields_present'].values()) or any(p[k] is not False for k in flags)):
        raise ValueError('SGLANG_CONFIG_IMPORT_PACKET_UNVERIFIED')
    runtime=p['python_runtime']
    if (type(runtime) is not dict or set(runtime)!={'implementation','major','minor','micro','optimize'}
            or type(runtime['implementation']) is not str or not 0<len(runtime['implementation'])<=64
            or any(not integer(runtime[k]) or runtime[k]>1048576 for k in ('major','minor','micro','optimize'))):
        raise ValueError('SGLANG_CONFIG_IMPORT_RUNTIME_UNVERIFIED')
    supported=runtime['implementation']=='cpython' and (runtime['major'],runtime['minor'])==(3,12) and runtime['optimize'] in (0,1)
    gaps=set(p['gaps']);a,b=p['observer_before'],p['observer_after']
    if not supported:gaps.add('python_runtime_or_mode_unsupported')
    if config['auto_config_source_sha256'] is None:gaps.add('auto_config_source_approval_unavailable')
    selected=p['selected_callable'];hint_fields={'descriptor_kind','code_filename_sha256','code_qualname_sha256',
        'declared_qualname_sha256','body_code_sha256'}
    if selected is not None and (type(selected) is not dict or set(selected)!=hint_fields
            or selected['descriptor_kind']!='classmethod' or any(not raw.digest(selected[k]) for k in hint_fields-{'descriptor_kind'})):
        raise ValueError('SGLANG_CONFIG_IMPORT_CALLABLE_HINT_UNVERIFIED')
    for value in (a,b):
        if value is not None and (not process_analysis._metadata(value)
                or not p['started_ns']<=value['observed_started_ns']<=value['observed_finished_ns']<=p['finished_ns']):
            raise ValueError('SGLANG_CONFIG_IMPORT_ACTOR_UNVERIFIED')
    actor=bool(a is not None and b is not None and all(a[k]==b[k] for k in raw.IDENTITY)
        and all(a[k]==v for k,v in config['expected_identity'].items())
        and a['source_process_context']==b['source_process_context']==config['expected_context']
        and all(value[k] not in ('Z','X','x') for value in (a,b) for k in ('process_state','process_state_before'))
        and a['observed_finished_ns']<=b['observed_started_ns'])
    if not actor:gaps.add('selected_worker_context_unverified')
    if p['started_ns']<config['selection_observed_finished_ns']:gaps.add('selected_worker_context_unverified')
    for key,module,qualname,expected in [('hf_parser_source',raw.HF,'HfModelConfigParser.parse',config['hf_source_sha256']),
            ('auto_config_source',raw.AUTO,'AutoConfig.from_pretrained',config['auto_config_source_sha256'])]:
        value=p[key]
        if value is not None and (expected is None or not source_provenance.valid_snapshot(value,module_name=module,
                qualname=qualname,source_sha256=expected,body_code_sha256=value.get('body_code_sha256') if type(value) is dict else None,
                context=config['expected_context'],latest_ns=p['finished_ns'])
                or value['started_ns']<p['started_ns']):
            raise ValueError('SGLANG_CONFIG_IMPORT_SOURCE_SNAPSHOT_UNVERIFIED')
    timeline=[] if a is None else [(a['observed_started_ns'],a['observed_finished_ns'])]
    timeline.extend((p[k]['started_ns'],p[k]['finished_ns']) for k in ('hf_parser_source','auto_config_source') if p[k] is not None)
    if b is not None:timeline.append((b['observed_started_ns'],b['observed_finished_ns']))
    if any(first[1]>last[0] for first,last in zip(timeline,timeline[1:])):
        gaps.add('config_import_snapshot_sequence_unverified')
    qualified=bool(supported and actor and p['binding_stable'] and all(p['probe_fields_present'].values())
        and all(p[k] is not None and p[k]['selected_current_body_file_correspondence'] for k in ('hf_parser_source','auto_config_source'))
        and selected is not None and selected['body_code_sha256']==p['auto_config_source']['body_code_sha256'])
    if not qualified:gaps.add('actual_selected_import_source_binding_or_probe_fields_unverified')
    report=envelope['transport_report']
    if (type(report) is not dict or set(report)!={'capture_complete','collection_gap','cleanup_errors'}
            or type(report['capture_complete']) is not bool or type(report['collection_gap']) is not bool
            or type(report['cleanup_errors']) is not list or len(report['cleanup_errors'])>32
            or any(type(v) is not str or not 0<len(v)<=128 for v in report['cleanup_errors'])):
        raise ValueError('SGLANG_CONFIG_IMPORT_TRANSPORT_UNVERIFIED')
    if (any(envelope[k]!=config['binding_sha256'] for k in ('binding_before_sha256','binding_after_sha256'))
            or not report['capture_complete'] or report['collection_gap'] or report['cleanup_errors']):
        gaps.add('config_import_target_transport_or_cleanup_unverified')
    if config['input_kind']!='EXAMPLE' and p['module_table_scope']!='current_worker_sys_modules':
        gaps.add('explicit_module_table_not_field_input')
    return {'schema':'guard-sglang-config-import-preflight-review/1','version':config['version'],
        'input_sha256':recipe['input_sha256'],'packet_sha256':sha256_hex(canonical_json(p)),
        'hf_parser_source':deepcopy(p['hf_parser_source']),'auto_config_source':deepcopy(p['auto_config_source']),
        'selected_callable':deepcopy(selected),
        'probe_fields_present':deepcopy(p['probe_fields_present']),'module_table_scope':p['module_table_scope'],
        'python_runtime':deepcopy(runtime),
        'selected_source_binding_preflight_qualified':bool(qualified and not gaps),'missing':sorted(gaps),
        'actual_method_called':False,'resolved_trust_decision_observed':False,'import_authorization_verified':False,
        'original_import_open_inode_verified':False,'whole_check_verified':False}
