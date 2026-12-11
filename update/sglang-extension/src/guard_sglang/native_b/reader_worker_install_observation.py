"""Current worker's existing dependency config -> optional status/header sink.

Standalone stdlib only. No vendor import/hook, directory/write/permission
change or GPU call. Main retains the existing model-body probe and supplies
the original protected sinks. Returned kwargs do not authenticate the role.
"""
import hashlib,json,os,sys,types

STATUS_SOURCE='d075bce8e8380ea87682ab6d4076b3c0855acb56600f3275ad7f5eaadcc9670f'
WORKER_SOURCE='9bd7e0a71b32db914e6f7516c0064f24537b94e0243234d338537b25e98dab96'
DEPENDENCY_SOURCE='fb4c1339254f57ad527068403895a1b80fa469e77cfd0763b34d1cefaf31fa3a'
MODEL_SOURCES={'0.5.22':'0192531598c05e5fc5316a634ba291b81b6bc1572694fb6b303abc26690a3899',
               '0.5.23':'2ef478a3c5093c476e606c46d182184722350dd87e3e84284ef421eb4cf624f0'}


def sha(raw):return hashlib.sha256(raw).hexdigest()
def canonical(value):return json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode()


def qualified(module,source,pin):
    if type(module) is not types.ModuleType or type(source) is not bytes or sha(source)!=pin:
        raise ValueError('SGLANG_READER_INSTALL_SOURCE_UNVERIFIED')
    # Check each source-defined top-level function BEFORE invoking one; no
    # supplied code_digest callback authenticates itself or unknown code.
    first=next((v for v in vars(module).values() if type(v) is types.FunctionType and v.__globals__ is vars(module)),None)
    if first is None:raise ValueError('SGLANG_READER_INSTALL_BODY_UNVERIFIED')
    tree=compile(source,first.__code__.co_filename,'exec',dont_inherit=True,optimize=sys.flags.optimize)
    for code in tree.co_consts:
        if type(code) is not types.CodeType:continue
        fn=vars(module).get(code.co_name)
        if type(fn) is not types.FunctionType or fn.__globals__ is not vars(module) or fn.__code__!=code:
            raise ValueError('SGLANG_READER_INSTALL_BODY_UNVERIFIED')


def install_current_worker_header(config,runtime_config,*,status_module,status_source,worker_module,worker_source,
        dependency_module,dependency_source,reader_module,sensor_module,context_reader,read_source,code_digest,
        dependency_sink,header_sink,on_status):
    """Call after existing per-worker preflight, before ModelRunner starts.

    Pass only the returned sensor_kwargs to EXISTING supconsumption install;
    the existing positive model-body producer is still mandatory there.
    Nothing is installed here if actual current generation/mount disagrees.
    """
    qualified(status_module,status_source,STATUS_SOURCE)
    qualified(worker_module,worker_source,WORKER_SOURCE)
    qualified(dependency_module,dependency_source,DEPENDENCY_SOURCE)
    dependency_module.dependencies(runtime_config)
    fields={'schema','header_config','runtime_config_sha256','policy_values_sha256','expected_model_source_sha256'}
    if type(config) is not dict or set(config)!=fields or config['schema']!='guard-sglang-worker-reader-installation-input/1':
        raise ValueError('SGLANG_READER_INSTALL_INPUT_UNVERIFIED')
    c=config['header_config'];a=runtime_config['artifact_config']
    if (type(c) is not dict or config['runtime_config_sha256']!=sha(dependency_module.canonical(runtime_config))
            or c.get('version')!=a['version'] or c.get('input_kind')!=a['input_kind']
            or type(c.get('environment_ref')) is not dict or c['environment_ref'].get('sha256')!=a['environment_sha256']
            or any(c.get(k)!=a[k] for k in ('target_sha256','binding_sha256','attempt_sha256'))
            or config['expected_model_source_sha256']!=MODEL_SOURCES.get(a['version'])
            or config['policy_values_sha256']!=sha(json.dumps({'supply_allowed_readers':c.get('supply_allowed_readers')},
                sort_keys=True,separators=(',',':'),ensure_ascii=False).encode())):
        raise ValueError('SGLANG_READER_INSTALL_SCOPE_OR_POLICY_UNVERIFIED')
    # The fixed B116/B113 factory authenticates base context/code_digest and
    # exact reader/sensor source functions before we call the context reader.
    sink=status_module.create_status_exporting_header_sink(c,worker_module=worker_module,on_status=on_status,
        dependency_config_sha256=config['runtime_config_sha256'],expected_model_source_sha256=config['expected_model_source_sha256'],
        reader_module=reader_module,sensor_module=sensor_module,context_reader=context_reader,read_source=read_source,
        code_digest=code_digest,dependency_sink=dependency_sink,header_sink=header_sink)
    try:
        current=context_reader()
        if (sys.platform!='linux' or current!=a['expected_context'] or current['pid']!=os.getpid()
                or current['uid']!=os.geteuid() or os.stat('/proc/self/ns/mnt').st_ino!=a['expected_mount_namespace']):raise ValueError
    except (OSError,ValueError,TypeError,KeyError):raise ValueError('SGLANG_READER_INSTALL_CURRENT_WORKER_UNVERIFIED') from None
    return {'schema':'guard-sglang-current-worker-reader-installation/1','sensor_kwargs':{
        'worker_dependency_module':dependency_module,'expected_worker_dependency_sha256':DEPENDENCY_SOURCE,
        'worker_dependency_config':json.loads(canonical(runtime_config)),'worker_dependency_sink':sink},
        'header_config_sha256':sha(canonical(c)),'runtime_config_sha256':config['runtime_config_sha256'],
        'inside_current_interpreter':True,'sensor_installed':False,'requires_existing_positive_model_body_probe':True,
        'worker_role_authenticated':False,'private_writer_authenticated':False,'whole_check_verified':False}
