"""Already selected HF/AutoConfig source binding only; never import/invoke it."""
import base64,hashlib,json,os,re,sys,time,types,zlib

PINS={
    'base':('e537d1d1b19813f171aa30b9344c1dbb49139eed3dea60bfa6dc71744d0d4f39',57586),
    'provenance':('8e580a4c1e68f54a3c5b527ceaf8f1e54a51a76e80d91039a81cbd2034fc4f45',10165),
    'reader':('d306fb5fbe04bffa9dc239b59f1c99832d2c61702558f1a34bbc6eaf9982bfb2',8958),
    'process':('1c88c6ebf93cdd451c5c17c3145d3181ab5f8f721b748ecc18826923342193b1',12199)}
HF='sglang.srt.utils.hf_transformers.config'
AUTO='transformers.models.auto.configuration_auto'
LOCALS=('trust_remote_code','has_remote_code','has_local_code')
SCOPE=('version','environment_sha256','target_sha256','binding_sha256','attempt_sha256','image_proof_sha256','input_kind')
IDENTITY=('context','source_process_context','namespace_pid_chain','executable_link_sha256','executable_device','executable_inode','network_namespace')
GAPS={'observer_or_source_inspection_unavailable','selected_worker_context_unverified','selected_worker_generation_changed',
    'selected_hf_parser_unavailable','selected_hf_parser_source_unverified','selected_auto_config_class_or_method_unavailable',
    'auto_config_source_approval_unavailable','selected_auto_config_source_unverified','selected_binding_changed',
    'auto_config_probe_fields_unavailable','explicit_module_table_not_field_input','python_runtime_or_mode_unsupported'}


def canonical(value):return json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False).encode()
def sha(value):return hashlib.sha256(value).hexdigest()
def digest(value):return type(value) is str and re.fullmatch('[0-9a-f]{64}',value) is not None


def dependencies(config):
    modules={}
    try:
        blobs=config['dependencies']
        if type(blobs) is not dict or set(blobs)!=set(PINS):raise ValueError
        for name,(expected,size) in PINS.items():
            text=blobs[name]
            if type(text) is not str or len(text)>2*size:raise ValueError
            decoder=zlib.decompressobj();raw=decoder.decompress(base64.b64decode(text,validate=True),size+1)
            if len(raw)!=size or not decoder.eof or decoder.unconsumed_tail or decoder.unused_data or sha(raw)!=expected:raise ValueError
            module=types.ModuleType('_owned_config_preflight_'+name);module.__file__='<verified-'+name+'-'+expected+'>'
            exec(compile(raw,module.__file__,'exec',dont_inherit=True,optimize=0),vars(module));modules[name]=module
    except (KeyError,TypeError,ValueError,zlib.error):raise ValueError('SGLANG_CONFIG_IMPORT_DEPENDENCY_UNVERIFIED') from None
    return modules


def validate(config,process):
    keys={'schema',*SCOPE,'expected_context','expected_identity','selection_observed_finished_ns',
        'hf_source_sha256','auto_config_source_sha256','dependencies'}
    if (type(config) is not dict or set(config)!=keys or config['schema']!='guard-sglang-config-import-preflight-input/1'
            or type(config['version']) is not str or config['version'] not in ('0.5.22','0.5.23')
            or type(config['input_kind']) is not str or config['input_kind'] not in ('EXAMPLE','FIELD')
            or any(not digest(config[k]) for k in (*SCOPE[1:-1],'hf_source_sha256'))
            or config['auto_config_source_sha256'] is not None and not digest(config['auto_config_source_sha256'])
            or type(config['selection_observed_finished_ns']) is not int or not 0<=config['selection_observed_finished_ns']<2**63
            or not process._context(config['expected_context']) or len(canonical(config))>131072):
        raise ValueError('SGLANG_CONFIG_IMPORT_PREFLIGHT_INPUT_UNVERIFIED')
    try:
        expected=config['expected_identity']
        if type(expected) is not dict or expected.get('source_process_context')!=config['expected_context']:raise ValueError
        watch=process.prepare_watch_input({'schema':'guard-sglang-current-process-metadata/1',
            'current_generation_stable':True,**expected},**{k:config[k] for k in
                ('version','environment_sha256','target_sha256','binding_sha256','attempt_sha256')},timeout_ms=1)
        if watch['expected']!=expected:raise ValueError
    except (KeyError,TypeError,ValueError):raise ValueError('SGLANG_CONFIG_IMPORT_PREFLIGHT_INPUT_UNVERIFIED') from None


def _class_function(klass,name,kind):
    if not isinstance(klass,type):raise ValueError
    descriptor=type.__dict__['__dict__'].__get__(klass,type(klass)).get(name)
    if kind=='classmethod':
        if type(descriptor) is not classmethod:raise ValueError
        descriptor=object.__getattribute__(descriptor,'__func__')
    if type(descriptor) is not types.FunctionType:raise ValueError
    return descriptor


def observe(config,module_table=None):
    modules=dependencies(config);process=modules['process'];validate(config,process)
    p={'schema':'guard-sglang-config-import-preflight/1','input_sha256':sha(canonical(config)),
        'started_ns':time.monotonic_ns(),'finished_ns':None,'observer_before':None,'observer_after':None,
        'hf_parser_source':None,'auto_config_source':None,'selected_callable':None,'binding_stable':False,
        'probe_fields_present':{name:False for name in LOCALS},
        'python_runtime':{'implementation':sys.implementation.name,'major':sys.version_info.major,
            'minor':sys.version_info.minor,'micro':sys.version_info.micro,'optimize':sys.flags.optimize},
        'module_table_scope':'current_worker_sys_modules' if module_table is None else 'EXAMPLE_explicit_module_table',
        'gaps':[],'actual_method_called':False,'import_authorization_verified':False,'producer_authenticated':False,'whole_check_verified':False}
    gaps=set();table=sys.modules if module_table is None else module_table
    try:
        runtime=p['python_runtime']
        if (runtime['implementation']!='cpython' or (runtime['major'],runtime['minor'])!=(3,12) or runtime['optimize'] not in (0,1)):
            gaps.add('python_runtime_or_mode_unsupported');return p
        if module_table is not None and config['input_kind']!='EXAMPLE':gaps.add('explicit_module_table_not_field_input');return p
        before=process.inspect_process(os.getpid());p['observer_before']=before
        if (any(before[k]!=v for k,v in config['expected_identity'].items())
                or p['started_ns']<config['selection_observed_finished_ns']):
            gaps.add('selected_worker_context_unverified');return p
        if type(table) is not dict:raise ValueError
        module=table.get(HF)
        if type(module) is not types.ModuleType:gaps.add('selected_hf_parser_unavailable');return p
        hf_class=vars(module).get('HfModelConfigParser')
        try:body=_class_function(hf_class,'parse','function')
        except ValueError:gaps.add('selected_hf_parser_unavailable');return p
        def snapshot(fn,name,qualname,expected):
            return modules['provenance'].inspect_selected_source_body(fn,module_name=name,qualname=qualname,
                expected_source_sha256=expected,code_digest=modules['base'].code_digest,
                context_reader=lambda:process.inspect_process(os.getpid())['source_process_context'],
                file_reader=modules['reader'],module_table=module_table)
        p['hf_parser_source']=snapshot(body,HF,'HfModelConfigParser.parse',config['hf_source_sha256'])
        if not p['hf_parser_source']['selected_current_body_file_correspondence']:
            gaps.add('selected_hf_parser_source_unverified');return p
        if config['auto_config_source_sha256'] is None:gaps.add('auto_config_source_approval_unavailable')
        klass=body.__globals__.get('AutoConfig')
        auto_module=table.get(AUTO)
        try:method=_class_function(klass,'from_pretrained','classmethod')
        except ValueError:gaps.add('selected_auto_config_class_or_method_unavailable');return p
        p['selected_callable']={'descriptor_kind':'classmethod',
            'code_filename_sha256':sha(method.__code__.co_filename.encode('utf8','surrogatepass')),
            'code_qualname_sha256':sha(method.__code__.co_qualname.encode('utf8','surrogatepass')),
            'declared_qualname_sha256':sha(method.__qualname__.encode('utf8','surrogatepass')),
            'body_code_sha256':modules['base'].code_digest(method.__code__)}
        p['probe_fields_present']={name:name in method.__code__.co_varnames for name in LOCALS}
        if config['auto_config_source_sha256'] is None:return p # No unapproved source-file read.
        p['auto_config_source']=snapshot(method,AUTO,'AutoConfig.from_pretrained',config['auto_config_source_sha256'])
        if not p['auto_config_source']['selected_current_body_file_correspondence']:
            gaps.add('selected_auto_config_source_unverified');return p
        if not all(p['probe_fields_present'].values()):gaps.add('auto_config_probe_fields_unavailable')
        p['binding_stable']=bool(table.get(HF) is module and vars(module).get('HfModelConfigParser') is hf_class
            and _class_function(vars(module)['HfModelConfigParser'],'parse','function') is body
            and table.get(AUTO) is auto_module and body.__globals__.get('AutoConfig') is klass
            and _class_function(klass,'from_pretrained','classmethod') is method)
        if not p['binding_stable']:gaps.add('selected_binding_changed')
    except (OSError,ValueError,TypeError,KeyError):gaps.add('observer_or_source_inspection_unavailable')
    finally:
        try:
            after=process.inspect_process(os.getpid());p['observer_after']=after
            if p['observer_before'] is None or any(after[k]!=p['observer_before'][k] for k in IDENTITY):
                gaps.add('selected_worker_generation_changed')
        except (OSError,ValueError):gaps.add('observer_or_source_inspection_unavailable')
        p.update(finished_ns=time.monotonic_ns(),gaps=sorted(gaps))
    return p
