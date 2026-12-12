"""Passive child events for an existing OWNED ModelConfig profile callback.

No profile installation, imports of selected code, native dispatch or policy
decision is performed. The enclosing source wrapper must qualify this exact
module before supplying the immutable B89 inspector. Not an installed sensor
until the optional configure/recording/consumer connection is completed.
"""
import ast,base64,hashlib,json,os,re,sys,threading,time,types,zlib

PREFLIGHT_SOURCE_SHA256='8cb6abd485460e441ede7ac12ff0cb0b6d0221bce13891e6fb2909f14240d6f8'
RESOLVER_MODULE='transformers.dynamic_module_utils'
RESOLVER_POINT='resolve_trust_remote_code'
MAX_DETAILS=8
MAX_ACTIVE=16
MAX_PACKET_BYTES=65536
MAX_COMPRESSED_TEXT=8192


def canonical(value):return json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False).encode()
def sha(value):return hashlib.sha256(value).hexdigest()


def encode_packet(packet):
    raw=canonical(packet)
    encoded=base64.b64encode(zlib.compress(raw,9)).decode('ascii') if len(raw)<=MAX_PACKET_BYTES else None
    if encoded is None or len(encoded)>MAX_COMPRESSED_TEXT:
        return {'status':'packet_bound_reached','packet_sha256':sha(raw),'packet_bytes':len(raw),'zlib_base64':None}
    return {'status':'observed','packet_sha256':sha(raw),'packet_bytes':len(raw),'zlib_base64':encoded}


def validate_source_probe(module,artifact_reader,code_digest):
    """Use an exact mounted B89 module, never caller-submitted Python."""
    if type(module) is not types.ModuleType or type(vars(module).get('__file__')) is not str:
        raise ValueError('SGLANG_CONFIG_DECISION_PREFLIGHT_MODULE_UNVERIFIED')
    source=artifact_reader(module.__file__,PREFLIGHT_SOURCE_SHA256)
    if type(source) is not bytes or sha(source)!=PREFLIGHT_SOURCE_SHA256:
        raise ValueError('SGLANG_CONFIG_DECISION_PREFLIGHT_SOURCE_UNVERIFIED')
    compiled=compile(source,module.__file__,'exec',dont_inherit=True,optimize=0)
    functions={c.co_name:c for c in compiled.co_consts if type(c) is types.CodeType}
    for name,code in functions.items():
        fn=vars(module).get(name)
        if (type(fn) is not types.FunctionType or fn.__globals__ is not vars(module)
                or code_digest(fn.__code__)!=code_digest(code)):
            raise ValueError('SGLANG_CONFIG_DECISION_PREFLIGHT_CODE_UNVERIFIED')
    for name,value in (('base64',base64),('hashlib',hashlib),('json',json),('os',os),('re',re),('sys',sys),('time',time),('types',types),('zlib',zlib)):
        if vars(module).get(name) is not value:raise ValueError('SGLANG_CONFIG_DECISION_PREFLIGHT_GLOBALS_UNVERIFIED')
    def literal_equal(actual,expected):
        if type(actual) is not type(expected):return False
        if type(expected) in (str,int,bool):return actual==expected
        if type(expected) is tuple:return len(actual)==len(expected) and all(literal_equal(a,b) for a,b in zip(actual,expected))
        if type(expected) is set:return all(type(v) is str for v in actual) and actual==expected
        if type(expected) is dict:
            return (all(type(k) is str for k in actual) and set(actual)==set(expected)
                and all(literal_equal(actual[k],v) for k,v in expected.items()))
        return False
    constants={}
    for node in ast.parse(source).body:
        if isinstance(node,ast.Assign) and len(node.targets)==1 and isinstance(node.targets[0],ast.Name):
            name=node.targets[0].id
            if name in ('PINS','HF','AUTO','LOCALS','SCOPE','IDENTITY','GAPS'):constants[name]=ast.literal_eval(node.value)
    if set(constants)!={'PINS','HF','AUTO','LOCALS','SCOPE','IDENTITY','GAPS'} or any(
            not literal_equal(vars(module).get(k),v) for k,v in constants.items()):
        raise ValueError('SGLANG_CONFIG_DECISION_PREFLIGHT_CONSTANTS_UNVERIFIED')
    return module


def bind_current_policy(policy,source_probe):
    """Bind static approval inside an already source-qualified callback.

    This is deliberately independent of the AFTER-load B55 preparation. It
    observes current actor metadata; it does not establish a worker role or
    authenticate an image/approval/PLAN by copying their declared hashes.
    """
    keys={'schema',*source_probe.SCOPE,'hf_source_sha256','auto_config_source_sha256',
        'resolver_source_sha256','dependencies'}
    if (type(policy) is not dict or set(policy)!=keys or policy['schema']!='guard-sglang-config-decision-policy/1'
            or policy['resolver_source_sha256'] is not None and not source_probe.digest(policy['resolver_source_sha256'])):
        raise ValueError('SGLANG_CONFIG_DECISION_POLICY_UNVERIFIED')
    process=source_probe.dependencies(policy)['process'];actor=process.inspect_process(os.getpid())
    config={k:policy[k] for k in keys-{'schema','resolver_source_sha256'}}
    config.update(schema='guard-sglang-config-import-preflight-input/1',expected_context=actor['source_process_context'],
        expected_identity={k:actor[k] for k in source_probe.IDENTITY},selection_observed_finished_ns=actor['observed_finished_ns'])
    source_probe.validate(config,process)
    return config


class DecisionProbe:
    """Feed only from the previously qualified B-owned profile callback.

    Integer frame IDs, code objects and fixed control booleans only. No live
    frame/argument/result/owner objects are stored or exported. References to
    selected function globals are cleared on close, including exceptional exits.
    """
    def __init__(self,policy,root_body,owner,source_probe,*,module_table=None):
        self.source_probe=source_probe;self.policy=policy;self.table=module_table
        self.context=None;self.config=None;self.before=None;self.after=None;self.resolver_before=None;self.resolver_after=None
        self.root_code=None;self.root_globals=None;self.owner_id=id(owner);self.auto=None;self.resolver=None
        self.root_frame_id=None;self.root_entered=False;self.root_exited=False
        self.actor_pid=os.getpid();self.thread=threading.get_ident();self.started_ns=time.monotonic_ns()
        self.gaps=set();self.active={};self.details=[];self.total={'auto_calls':0,'auto_exits':0,'resolver_calls':0,'resolver_exits':0}
        self.serial=0;self.omitted=0;self.closed=False;self.base=None;self.root_digest=None
        try:
            if type(root_body) is not types.FunctionType:raise ValueError
            self.config=bind_current_policy(policy,source_probe);self.context=self.config['expected_context']
            self.before=source_probe.observe(self.config,module_table=module_table)
            if self.before['gaps'] or not self.before['binding_stable']:
                self.gaps.add('selected_import_source_preflight_unqualified');return
            table=sys.modules if module_table is None else module_table
            hf=table.get(source_probe.HF);hf_class=vars(hf).get('HfModelConfigParser')
            hf_body=source_probe._class_function(hf_class,'parse','function')
            self.auto=source_probe._class_function(hf_body.__globals__.get('AutoConfig'),'from_pretrained','classmethod')
            deps=source_probe.dependencies(self.config);self.base=deps['base']
            self.root_code=root_body.__code__;self.root_globals=root_body.__globals__;self.root_digest=self.base.code_digest(self.root_code)
            resolver=self.auto.__globals__.get(RESOLVER_POINT)
            if policy['resolver_source_sha256'] is None:
                self.gaps.add('resolver_source_approval_unavailable');return
            if type(resolver) is not types.FunctionType:
                self.gaps.add('selected_resolver_function_unavailable');return
            def inspect(fn):
                return deps['provenance'].inspect_selected_source_body(fn,module_name=RESOLVER_MODULE,qualname=RESOLVER_POINT,
                    expected_source_sha256=policy['resolver_source_sha256'],code_digest=self.base.code_digest,
                    context_reader=lambda:deps['process'].inspect_process(os.getpid())['source_process_context'],
                    file_reader=deps['reader'],module_table=module_table)
            self.inspect_resolver=inspect;self.resolver_before=inspect(resolver)
            if not self.resolver_before['selected_current_body_file_correspondence']:
                self.gaps.add('selected_resolver_source_unqualified');return
            self.resolver=resolver
        except (OSError,ValueError,TypeError,KeyError,AttributeError):
            self.gaps.add('config_decision_preparation_unavailable')

    def _parent(self,frame):
        parent=frame.f_back
        try:
            for _ in range(64):
                if parent is None:return False
                if parent.f_code is self.root_code and parent.f_globals is self.root_globals:
                    # Match the nearest actual invocation, not an outer
                    # same-object constructor receiving cooperative events.
                    return id(parent)==self.root_frame_id and id(parent.f_locals.get('self'))==self.owner_id
                parent=parent.f_back
            self.gaps.add('config_decision_parent_depth_bound_reached');return False
        finally:del parent

    def feed(self,frame,event,result):
        try:
            if (self.closed or self.auto is None or self.root_code is None or event not in ('call','return')
                    or os.getpid()!=self.actor_pid or threading.get_ident()!=self.thread):return
            if (frame.f_code is self.root_code and frame.f_globals is self.root_globals
                    and id(frame.f_locals.get('self'))==self.owner_id):
                if event=='call' and self.root_frame_id is None:
                    self.root_frame_id=id(frame);self.root_entered=True
                elif event=='return' and id(frame)==self.root_frame_id:self.root_exited=True
                return
            if not self.root_entered or self.root_exited:return
            point=('auto' if frame.f_code is self.auto.__code__ and frame.f_globals is self.auto.__globals__ else
                'resolver' if self.resolver is not None and frame.f_code is self.resolver.__code__
                and frame.f_globals is self.resolver.__globals__ else None)
            if point is None or not self._parent(frame):return
            key=id(frame)
            if event=='call':
                self.total[point+'_calls']+=1;self.serial+=1
                if len(self.active)>=MAX_ACTIVE:
                    self.gaps.add('config_decision_active_bound_reached');return
                # A resolver must belong to an actual selected AutoConfig frame.
                parent=frame.f_back;auto_parent=None
                try:
                    for _ in range(64):
                        if parent is None:break
                        saved=self.active.get(id(parent))
                        if saved is not None and saved['point']=='auto':auto_parent=saved['operation'];break
                        parent=parent.f_back
                finally:del parent
                if point=='resolver' and auto_parent is None:
                    self.gaps.add('resolver_auto_parent_unobserved');return
                self.active[key]={'operation':self.serial,'point':point,'parent_auto_operation':auto_parent,
                    'started_ns':time.monotonic_ns(),'body_code_sha256':self.base.code_digest(frame.f_code)}
            else:
                start=self.active.pop(key,None)
                if start is None:
                    self.gaps.add('config_decision_entry_unobserved');return
                self.total[point+'_exits']+=1
                row={**start,'finished_ns':time.monotonic_ns(),
                    'control_booleans':{k:v if type(v) is bool else None for k in self.source_probe.LOCALS
                        for v in (frame.f_locals.get(k),)},
                    'literal_return_bool':result if point=='resolver' and type(result) is bool else None,
                    'python_exit_event_is_not_general_success':True,'import_authorization_verified':False}
                if len(self.details)<MAX_DETAILS:self.details.append(row)
                else:self.omitted+=1
        except Exception:self.gaps.add('config_decision_observation_unavailable')

    def close(self,*,owned_hook_active,previous_callback_preserved):
        if self.closed:raise ValueError('SGLANG_CONFIG_DECISION_ALREADY_CLOSED')
        self.closed=True
        try:
            if type(owned_hook_active) is not bool or type(previous_callback_preserved) is not bool:raise ValueError
            if not owned_hook_active:self.gaps.add('config_decision_owned_hook_unavailable')
            if not previous_callback_preserved:self.gaps.add('config_decision_previous_callback_changed')
            if self.config is not None:
                try:
                    self.after=self.source_probe.observe(self.config,module_table=self.table)
                    if (self.after['gaps'] or not self.after['binding_stable'] or self.before is None
                            or self.after['observer_before']['source_process_context']!=self.context):
                        self.gaps.add('config_decision_source_or_actor_after_unqualified')
                    if self.auto is not None:
                        table=sys.modules if self.table is None else self.table
                        hf_class=vars(table[self.source_probe.HF])['HfModelConfigParser']
                        hf_body=self.source_probe._class_function(hf_class,'parse','function')
                        current=self.source_probe._class_function(hf_body.__globals__.get('AutoConfig'),'from_pretrained','classmethod')
                        if current is not self.auto or (self.resolver is not None
                                and current.__globals__.get(RESOLVER_POINT) is not self.resolver):
                            self.gaps.add('config_decision_selected_function_identity_changed')
                except (OSError,ValueError,TypeError,KeyError,AttributeError):
                    self.gaps.add('config_decision_source_or_actor_after_unqualified')
            if self.resolver is not None:
                try:self.resolver_after=self.inspect_resolver(self.resolver)
                except (OSError,ValueError,TypeError,KeyError,AttributeError):
                    self.gaps.add('config_decision_resolver_after_unqualified')
            if self.resolver_before is not None and (self.resolver_after is None
                    or not self.resolver_after['selected_current_body_file_correspondence']
                    or self.resolver_before['body_code_sha256']!=self.resolver_after['body_code_sha256']
                    or self.resolver_before['source_file_identity']!=self.resolver_after['source_file_identity']):
                self.gaps.add('config_decision_resolver_after_unqualified')
            if self.active:self.gaps.add('config_decision_call_unfinished')
            if self.omitted:self.gaps.add('config_decision_detail_bound_reached')
            if not any(r['point']=='resolver' and r['literal_return_bool'] is not None for r in self.details):
                self.gaps.add('resolver_literal_boolean_return_unobserved')
            return {'schema':'guard-sglang-config-decision-events/1','policy_sha256':sha(canonical(self.policy)),
                'initial_identity':None if self.config is None else self.config['expected_identity'],
                'selection_finished_ns':None if self.config is None else self.config['selection_observed_finished_ns'],
                'source_context':self.context,'root_body_code_sha256':self.root_digest,'started_ns':self.started_ns,
                'root_frame_entry_observed':self.root_entered,'root_frame_python_exit_observed':self.root_exited,
                'finished_ns':time.monotonic_ns(),'source_before':self.before,'source_after':self.after,
                'resolver_source_before':self.resolver_before,'resolver_source_after':self.resolver_after,
                'totals':dict(self.total),'unfinished_calls':len(self.active),'details':list(self.details),'details_omitted':self.omitted,
                'owned_hook_active':owned_hook_active,'previous_callback_preserved':previous_callback_preserved,'gaps':sorted(self.gaps),
                'actual_import_or_policy_effect_verified':False,'producer_authenticated':False,'whole_check_verified':False}
        finally:
            self.active.clear();self.auto=None;self.resolver=None;self.root_code=None;self.root_globals=None
            self.table=None;self.base=None;self.inspect_resolver=None;self.source_probe=None
