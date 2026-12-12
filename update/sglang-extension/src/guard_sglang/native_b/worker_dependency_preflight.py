"""Approved static dependency policy -> separately bound current actor input."""
import base64
from copy import deepcopy
from importlib.resources import files
from . import worker_dependency_preflight_observation as raw,loaded_dependencies,process_analysis

SOURCE_SHA256='b8627bcfded6ec80d89d636a8aa462c673f4a8834929630c6b7381c42595b442'


def prepare_worker_dependency_template(artifact_config,module_bindings):
    # Reuse the original complete planning input validator, then explicitly
    # discard its old runtime identity rather than presenting it as current.
    config=loaded_dependencies.prepare_loaded_dependencies(artifact_config,module_bindings)
    policy=deepcopy(config['artifact_config']);del policy['expected_context'];del policy['expected_mount_namespace']
    observer=files(__package__).joinpath('loaded_dependencies_observation.py').read_bytes()
    template={'schema':'guard-sglang-current-worker-dependency-template/1','artifact_policy':policy,
        'module_bindings':config['module_bindings'],'sources':config['sources'],
        'observer_source_base64':base64.b64encode(observer).decode()}
    raw.dependencies(template)
    return template


def worker_dependency_preflight_contract(template):
    raw.dependencies(template)
    source=files(__package__).joinpath('worker_dependency_preflight_observation.py').read_bytes()
    if raw.sha(source)!=SOURCE_SHA256:raise ValueError('SGLANG_WORKER_PREFLIGHT_SOURCE_CHANGED')
    return {'schema':'guard-sglang-current-worker-preflight-recipe/1','source':source,'source_sha256':SOURCE_SHA256,
        'template':deepcopy(template),'template_sha256':raw.sha(raw.canonical(template)),
        'entry':'prepare(template)','requires_current_interpreter':True,'helper_installed':False,
        'requires':['Invoke before vendor import in each actual selected interpreter, not once in the launcher parent',
            'Main independently approves static image/entrypoint/dependency and target/PLAN/attempt fields; template does not authenticate approval',
            'Archive exact current preflight/derived config and source hashes; independently revalidate physical worker against native recording before EVD use']}


def project_worker_preflight(envelope,*,template):
    raw.dependencies(template)
    keys={'source_before_sha256','source_after_sha256','template_sha256','binding_before_sha256','binding_after_sha256','packet','transport_report'}
    if (type(envelope) is not dict or set(envelope)!=keys
            or any(envelope[k]!=SOURCE_SHA256 for k in ('source_before_sha256','source_after_sha256'))
            or envelope['template_sha256']!=raw.sha(raw.canonical(template))):
        raise ValueError('SGLANG_WORKER_PREFLIGHT_ENVELOPE_UNVERIFIED')
    p=envelope['packet'];fields={'schema','template_sha256','started_ns','finished_ns','actor_before','actor_after','mount_before','mount_after',
        'runtime_config','runtime_config_sha256','gaps','last_stage','dependency_observer_installed','approved_policy_origin_authenticated','whole_check_verified'}
    integer=lambda value:type(value) is int and 0<=value<2**63
    if (type(p) is not dict or set(p)!=fields or p['schema']!='guard-sglang-current-worker-dependency-preflight/1'
            or p['template_sha256']!=envelope['template_sha256'] or not integer(p['started_ns']) or not integer(p['finished_ns'])
            or p['started_ns']>p['finished_ns'] or type(p['gaps']) is not list or len(p['gaps'])>1
            or type(p['last_stage']) is not str or p['last_stage'] not in
                ('actor_before','mount_before','resolved_input_validation','actor_after','mount_after','ready')
            or any(g!='current_worker_identity_mount_or_resolved_input_unverified' for g in p['gaps'])
            or any(p[k] is not False for k in ('dependency_observer_installed','approved_policy_origin_authenticated','whole_check_verified'))):
        raise ValueError('SGLANG_WORKER_PREFLIGHT_PACKET_UNVERIFIED')
    for name in ('actor_before','actor_after'):
        if p[name] is not None and not process_analysis._metadata(p[name]):raise ValueError('SGLANG_WORKER_PREFLIGHT_ACTOR_UNVERIFIED')
    for name in ('mount_before','mount_after'):
        if p[name] is not None and (not integer(p[name]) or p[name]<=0):raise ValueError('SGLANG_WORKER_PREFLIGHT_MOUNT_UNVERIFIED')
    gaps=set(p['gaps']);c=p['runtime_config']
    if c is not None:
        if p['last_stage']!='ready':raise ValueError('SGLANG_WORKER_PREFLIGHT_RESOLVED_INPUT_UNVERIFIED')
        if p['actor_before'] is None or p['actor_after'] is None:raise ValueError('SGLANG_WORKER_PREFLIGHT_ACTOR_UNVERIFIED')
        expected={'schema':'guard-sglang-loaded-dependency-input/1','artifact_config':{**template['artifact_policy'],
            'expected_context':p['actor_before']['context'],'expected_mount_namespace':p['mount_before']},
            'module_bindings':template['module_bindings'],'sources':template['sources']}
        if c!=expected or p['runtime_config_sha256']!=raw.sha(raw.canonical(c)):
            raise ValueError('SGLANG_WORKER_PREFLIGHT_RESOLVED_INPUT_UNVERIFIED')
        loaded_dependencies.raw.dependencies(c)
        if (any(p['actor_before'][k]!=p['actor_after'][k] for k in raw.FIELDS) or p['mount_before']!=p['mount_after']
                or any(a['process_state'] in ('Z','X','x') for a in (p['actor_before'],p['actor_after']))
                or not p['started_ns']<=p['actor_before']['observed_started_ns']<=p['actor_before']['observed_finished_ns']
                    <=p['actor_after']['observed_started_ns']<=p['actor_after']['observed_finished_ns']<=p['finished_ns']):
            gaps.add('current_worker_preflight_generation_or_clock_unverified')
    else:
        if p['runtime_config_sha256'] is not None:raise ValueError('SGLANG_WORKER_PREFLIGHT_RESOLVED_INPUT_UNVERIFIED')
        gaps.add('current_worker_runtime_config_unavailable')
    report=envelope['transport_report']
    if (type(report) is not dict or set(report)!={'capture_complete','collection_gap','cleanup_errors'}
            or any(type(report[k]) is not bool for k in ('capture_complete','collection_gap'))
            or type(report['cleanup_errors']) is not list or len(report['cleanup_errors'])>32
            or any(type(g) is not str or not 0<len(g)<=256 for g in report['cleanup_errors'])):
        raise ValueError('SGLANG_WORKER_PREFLIGHT_TRANSPORT_UNVERIFIED')
    if (not report['capture_complete'] or report['collection_gap'] or report['cleanup_errors']
            or any(envelope[k]!=template['artifact_policy']['binding_sha256'] for k in ('binding_before_sha256','binding_after_sha256'))):
        gaps.add('current_worker_preflight_target_transport_or_cleanup_unverified')
    return {'schema':'guard-sglang-bound-current-worker-preflight/1','version':template['artifact_policy']['version'],
        'data_scope':template['artifact_policy']['input_kind'],'runtime_input_ready':not gaps,
        'runtime_config':deepcopy(c) if not gaps else None,'original_packet':deepcopy(p),'missing':sorted(gaps),
        'worker_role_or_approval_authenticated':False,'observer_installed':False,'whole_check_verified':False}


def worker_dependency_sensor_inputs(envelope,*,template,dependency_module,sink):
    """Current-worker preflight -> the unchanged supconsumption install ABI.

    Main invokes the original prepare in each fresh selected interpreter,
    before vendor import. A parent planning actor is never substituted here.
    The existing sensor still authenticates mounted module bytes/code and the
    original helper, and invokes the collector only after a qualified body.
    """
    import types
    if (type(dependency_module) is not types.ModuleType or not callable(sink)
            or type(vars(dependency_module).get('__file__')) is not str):
        raise ValueError('SGLANG_WORKER_PREFLIGHT_SENSOR_INPUT_UNVERIFIED')
    reviewed=project_worker_preflight(envelope,template=template)
    kwargs=None
    if reviewed['runtime_input_ready']:
        kwargs={'worker_dependency_module':dependency_module,
            'expected_worker_dependency_sha256':raw.OBSERVER_SHA256,
            'worker_dependency_config':deepcopy(reviewed['runtime_config']),
            'worker_dependency_sink':sink}
    return {'schema':'guard-sglang-current-worker-sensor-inputs/1','preflight':reviewed,
        'sensor_kwargs':kwargs,'runtime_input_ready':kwargs is not None,
        'existing_sensor_source_code_and_sink_checks_required':True,
        'same_source_load_return_and_export_binding_required':True,
        'observer_installed':False,'approval_origin_authenticated':False,'whole_check_verified':False}
