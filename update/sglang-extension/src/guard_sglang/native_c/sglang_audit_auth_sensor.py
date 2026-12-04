"""Independent owned auth-decision witnesses, not audit or copy completion."""
import hashlib
import importlib.metadata
import json
from pathlib import Path
import types

PROFILE='sglang-native-audit-auth-candidate/1'
SCHEMA='guard-sglang-native-audit-auth-events/1'
CATALOG_SHA256='8582cdf46f7e6c3152262a058d2e085e505565da0fa2b6cd6d4f4d9ea759000d'
AUTH='sglang.srt.utils.auth'
HTTP='sglang.srt.entrypoints.http_server'
ROOT=Path('/guard-lifecycle')
SLOTS=('obs01','plt12')
_BASE=Middleware=None


def paths(slot):
    if type(slot) is not str or slot not in SLOTS:raise ValueError('SGLANG_AUDIT_AUTH_SLOT_INVALID')
    return (slot+'-audit-auth-settings.json',slot+'-audit-auth-key.json','byul-'+slot+'-auth-')


def configure(base,release,private,helper,model_sensor,slot):
    settings,_,prefix=paths(slot)
    if set(release.get('sources',{}))!={AUTH.replace('.','/')+'.py',HTTP.replace('.','/')+'.py'}:
        raise ValueError('SGLANG_AUDIT_AUTH_SOURCE_SCOPE_INVALID')
    writer_parent=base.Writer
    _,_,key_sha=helper.decode_key(private)
    model_sensor.configure(base,release,private,helper)
    base.PROFILE,base.SCHEMA,base.CONFIG_PATH=PROFILE,SCHEMA,str(ROOT/settings)
    base.POINTS,base.FUNCTION_POINTS,base.HANDLER_POINTS={},{AUTH:('decide_request_auth','add_api_key_middleware')},{}
    base.request_header_prefix=prefix.encode()
    base.__file__=__file__
    parent=base.Observer

    class Writer(writer_parent):
        def write(self,event,payload):
            if event=='START':payload={**payload,'audit_slot':slot,'key_sha256':key_sha,'catalog_sha256':CATALOG_SHA256}
            return super().write(event,payload)

    class Observer(parent):
        def emit(self,event,payload):
            if event in {'SG_MODEL_CALL','SG_IDENTITY_ASGI'} and payload.get('asgi_request_hmac_sha256') is None:return
            if event=='SG_MODEL_CALL':
                if payload.get('point')!='auth.decide_request_auth':return
                payload={k:payload[k] for k in ('operation','phase','source_verified','asgi_request_hmac_sha256',
                    'asgi_invocation_hmac_sha256','auth_allowed')}
                payload.update(point='auth.decide_request_auth',source_module=AUTH,audit_slot=slot,
                    principal_identity_verified=False,audit_record_delivery_verified=False,
                    copy_treatment_verified=False,producer_authenticated=False,whole_scope_complete=False)
                event='SG_AUDIT_AUTH'
            return super().emit(event,payload)

    base.Writer,base.Observer=Writer,Observer
    helper._BASE=base
    return base


def install(*,slot,expected_key_sha256,expected_model_sensor_sha256,helper,model_sensor,allow_sealed=False):
    global _BASE,Middleware
    if _BASE is not None or type(allow_sealed) is not bool:return False
    try:
        settings,keyfile,_=paths(slot)
        helper._dependency(model_sensor.__file__,expected_model_sensor_sha256)
        helper._dependency(helper.__file__,model_sensor.HELPER_SHA256)
        catalog=json.loads(helper._dependency(ROOT/'sglang_audit_auth_sources.json',CATALOG_SHA256))
        if catalog.get('schema')!='guard-sglang-audit-auth-source-candidates/1':return False
        release,=[r for r in catalog['releases'] if r['version']==importlib.metadata.version('sglang')]
        raw=helper._dependency(ROOT/'guard_lifecycle_base.py',model_sensor.BASE_SHA256)
        base=types.ModuleType('_guard_sglang_audit_auth_base8_'+slot);base.__file__=str(ROOT/'guard_lifecycle_base.py')
        exec(compile(raw,base.__file__,'exec',dont_inherit=True,optimize=0),vars(base))
        private=helper._read_key(base,keyfile)
        if hashlib.sha256(private).hexdigest()!=expected_key_sha256:return False
        configure(base,release,private,helper,model_sensor,slot)
        if allow_sealed:
            filename=ROOT/'guard_sealed_session.py';sealed=types.ModuleType('_guard_sglang_audit_auth_sealed_'+slot)
            exec(compile(helper._dependency(filename,model_sensor.SEALED_HELPER_SHA256),str(filename),'exec',dont_inherit=True,optimize=0),vars(sealed))
            installed=sealed.install_observer(base,str(ROOT/settings))
        else:
            installed=base.install(str(ROOT/settings),open_sink=True);base.SESSION_SEALED=False
        if not installed:return False
        _BASE,Middleware=base,helper.Middleware
        return True
    except Exception:return False
