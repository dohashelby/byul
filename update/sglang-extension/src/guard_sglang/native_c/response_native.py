"""Control-plane adapter for the standalone SGLang response observer assets."""
from pathlib import Path
from guard.adapters import vllm_lifecycle_sensor as base
from guard.runtime import bounded
from ..native_b import source_provenance,renderer_provenance
from . import native_handler_monitor,response_native_sensor,response_native_agent,native_role_launch_agent,response_native_mailbox,response_native_hook
from guard.models import canonical_json,sha256_hex

ARTIFACT=response_native_sensor.ARTIFACT
_API=response_native_sensor.build(base=base,bounded=bounded,provenance=source_provenance,renderer=renderer_provenance,
    field_helper=native_handler_monitor,http_catalog_raw=(Path(__file__).parent/'assets/sglang_audit_auth_sources.json').read_bytes(),
    input_catalog_raw=(Path(__file__).parent/'assets/sglang_input_path_sources.json').read_bytes())
response_native_preparation=_API['preparation']
ResponseNativeMonitor=_API['Monitor']
ResponseNativeMiddleware=_API['Middleware']
publish_native_response=_API['publish']
_points=_API['points']


def native_response_assets():
    modules={'response-native-base.py':base,'response-native-bounded.py':bounded,'response-native-provenance.py':source_provenance,
        'response-native-reader.py':renderer_provenance,'response-native-fields.py':native_handler_monitor,
        'response-native-sensor.py':response_native_sensor,'response-native-agent.py':response_native_agent,
        'response-native-loader.py':native_role_launch_agent}
    return {**{name:Path(module.__file__).read_bytes() for name,module in modules.items()},
        'response-native-http-sources.json':(Path(__file__).parent/'assets/sglang_audit_auth_sources.json').read_bytes(),
        'response-native-input-sources.json':(Path(__file__).parent/'assets/sglang_input_path_sources.json').read_bytes()}


def prepare_native_response_launch(prepared,*,output_directory,window_seconds=120,max_requests=32):
    import re
    if (type(output_directory) is not str or re.fullmatch('/guard-lifecycle/data/[0-9a-f]{32}',output_directory) is None
            or type(window_seconds) is not int or not 1<=window_seconds<=300
            or type(max_requests) is not int or not 1<=max_requests<=64):
        raise ValueError('C_RESPONSE_NATIVE_APPROVED_PRIVATE_OUTPUT_REQUIRED')
    _API['validate_case'](prepared)
    assets=native_response_assets()
    request={'schema':'guard-sglang-response-native-launch/1','case_preparation':prepared,
        'case_preparation_sha256':sha256_hex(canonical_json(prepared)),'window_seconds':window_seconds,'max_requests':max_requests,
        'output_directory':output_directory,'assets':{name:{'sha256':sha256_hex(raw),'bytes':len(raw)} for name,raw in assets.items()},
        'issues_credentials':False,'dispatch_performed':False,'producer_authenticated':False}
    return assets,request


def prepare_native_response_bootstrap(env,*,endpoint,output_directory,window_seconds=120,bootstrap_wait_seconds=600,max_requests=32):
    """Preinstall before serving; bind exact PLAN/attempt later via one ARM."""
    import re
    from .trial_scope import _scope
    _scope(env)
    if (endpoint not in response_native_sensor.POINTS or type(output_directory) is not str
            or re.fullmatch('/guard-lifecycle/data/[0-9a-f]{32}',output_directory) is None
            or type(window_seconds) is not int or not 1<=window_seconds<=300
            or type(bootstrap_wait_seconds) is not int or not 1<=bootstrap_wait_seconds<=600
            or type(max_requests) is not int or not 1<=max_requests<=64):
        raise ValueError('C_RESPONSE_NATIVE_BOOTSTRAP_SCOPE_REQUIRED')
    assets={**native_response_assets(),'response-native-mailbox.py':Path(response_native_mailbox.__file__).read_bytes(),
        'response-native-hook.py':Path(response_native_hook.__file__).read_bytes()}
    request={'schema':'guard-sglang-response-native-bootstrap/1','version':env.engine.version,
        'environment_ref':env.ref().model_dump(mode='json'),'endpoint':endpoint,'output_directory':output_directory,
        'window_seconds':window_seconds,'bootstrap_wait_seconds':bootstrap_wait_seconds,'max_requests':max_requests,
        'input_kind':'FIELD_CANDIDATE','assets':{name:{'sha256':sha256_hex(raw),'bytes':len(raw)} for name,raw in assets.items()},
        'issues_credentials':False,'dispatch_performed':False,'producer_authenticated':False}
    return assets,request


def open_native_session(prepared,*,bootstrap,read,write,timeout=30):
    from .candidate_recording_files import _context
    return response_native_mailbox.open_native_mailbox(prepared,bootstrap=bootstrap,read=read,write=write,
        validate_preparation=response_native_preparation,strict_json=bounded.strict_json,context_valid=_context,timeout=timeout)


def recipe_files():
    from .response_wire_report import recipe_files as parent
    return parent()|{Path(__file__),*[Path(m.__file__) for m in (base,bounded,source_provenance,renderer_provenance,
        native_handler_monitor,response_native_sensor,response_native_agent,native_role_launch_agent,response_native_mailbox,response_native_hook)],Path(__file__).parent/'assets/sglang_audit_auth_sources.json',
        Path(__file__).parent/'assets/sglang_input_path_sources.json'}
