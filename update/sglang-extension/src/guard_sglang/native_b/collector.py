"""Additive B reader orchestration over an explicitly supplied owned transport.

No remote command, deployment, engine import or global transport replacement.
The selected-Pod transport belongs to Main. Each invocation must attest its
actual source/stdin and physical binding before/after, not merely echo labels.
Only the existing strict projectors can turn the collected packets into facts.
"""
from copy import deepcopy
import hashlib
import json
import re


def _sha(value):return hashlib.sha256(value).hexdigest()
def _hash(value):return type(value) is str and re.fullmatch('[0-9a-f]{64}',value) is not None
def _unique(pairs):
    result=dict(pairs)
    if len(result)!=len(pairs):raise ValueError('duplicate_json_key')
    return result


class CollectionError(ValueError):
    """Fixed stage/reason only; never retain transport exception text or stdout."""
    def __init__(self,stage,reason):
        self.stage,self.reason=stage,reason
        super().__init__('SGLANG_OWNED_COLLECTION_'+stage.upper()+'_'+reason.upper())


def _limits(limits):
    if (type(limits) is not dict or set(limits)!={'reader_timeout_ms','metadata_bytes','recording_bytes'}
            or any(type(v) is not int for v in limits.values())
            or not 1<=limits['reader_timeout_ms']<=30000
            or not 1024<=limits['metadata_bytes']<=1048576
            or not 1024<=limits['recording_bytes']<=67108864):
        raise ValueError('SGLANG_OWNED_COLLECTION_LIMITS_INVALID')
    return deepcopy(limits)


def _recipe(recipe,schema):
    if type(recipe) is not dict or recipe.get('schema')!=schema or not callable(recipe.get('project')):
        raise ValueError('SGLANG_OWNED_COLLECTION_RECIPE_INVALID')
    if not _hash(recipe.get('expected',{}).get('binding_sha256')):
        raise ValueError('SGLANG_OWNED_COLLECTION_BINDING_INVALID')


class _Run:
    def __init__(self,expected,inspect_binding,execute_readonly,finish,limits):
        if not all(callable(c) for c in (inspect_binding,execute_readonly,finish)):
            raise ValueError('SGLANG_OWNED_COLLECTION_CALLBACK_INVALID')
        self.expected=expected;self.inspect=inspect_binding;self.execute=execute_readonly;self.finish=finish
        self.limits=_limits(limits);self.gaps=[];self.stages=[];self.binding_before=None;self.binding_after=None
        self.stopped=False;self.invocations=0

    def gap(self,stage,reason):
        self.gaps.append(stage+'_'+reason);self.stopped=True

    def binding(self,phase):
        try:
            value=self.inspect(phase)
            if not _hash(value):raise CollectionError(phase,'unverified')
            if value!=self.expected:raise CollectionError(phase,'mismatch')
            return value
        except CollectionError as error:self.gap(error.stage,error.reason)
        except Exception:self.gap(phase,'unavailable')
        return None

    def read(self,stage,reader,*,recording=False):
        if self.stopped:return None
        source=reader.get('source',reader.get('reader_source'))
        expected=reader.get('source_sha256',reader.get('reader_source_sha256'))
        if type(source) is str:
            try:source=source.encode('utf8')
            except UnicodeError:source=None
        stdin=reader.get('stdin',b'')
        if (type(source) is not bytes or not 0<len(source)<=262144 or _sha(source)!=expected
                or type(stdin) is not bytes or len(stdin)>16384):
            self.gap(stage,'recipe_source_invalid');return None
        before=self.binding(stage+'_before')
        if before is None:return None
        cap=self.limits['recording_bytes' if recording else 'metadata_bytes']
        request={'schema':'guard-sglang-owned-readonly-request/1','stage':stage,'source':source,
            'source_sha256':expected,'stdin':stdin,'stdin_sha256':_sha(stdin),
            'expected_binding_sha256':self.expected,'stdout_bytes_limit':cap,
            'timeout_ms':self.limits['reader_timeout_ms'],'read_only':True}
        result=None
        try:
            self.invocations+=1;result=self.execute(request)
            fields={'source_sha256','stdin_sha256','binding_before_sha256','binding_after_sha256',
                'exit_code','stdout_complete','stdout','cleanup_complete'}
            if (type(result) is not dict or set(result)!=fields
                    or result['source_sha256']!=expected or result['stdin_sha256']!=request['stdin_sha256']
                    or any(result[k]!=self.expected for k in ('binding_before_sha256','binding_after_sha256'))
                    or type(result['exit_code']) is not int or result['exit_code']!=0
                    or result['stdout_complete'] is not True or result['cleanup_complete'] is not True
                    or type(result['stdout']) is not bytes or not 0<len(result['stdout'])<=cap):
                raise CollectionError(stage,'transport_unverified')
            packet=json.loads(result['stdout'].decode('utf8'),object_pairs_hook=_unique,
                parse_constant=lambda _:(_ for _ in ()).throw(ValueError('nonfinite_json')))
            if type(packet) is not dict:raise ValueError('packet_not_object')
            after=self.binding(stage+'_after')
            if after is None:return None
            self.stages.append({'stage':stage,'source_sha256':expected,'stdin_sha256':request['stdin_sha256'],
                'stdout_sha256':_sha(result['stdout']),'stdout_bytes':len(result['stdout']),
                'binding_before_sha256':before,'binding_after_sha256':after})
            return packet
        except CollectionError as error:self.gap(error.stage,error.reason)
        except Exception:self.gap(stage,'execution_or_packet_unavailable')
        finally:
            # A failed exec/parse still requires a final target check and the
            # whole-session finish callback below. No raw exception is retained.
            if self.stopped:self.binding(stage+'_failed_after')
        return None

    def complete(self):
        self.binding_after=self.binding('target_after')
        report={'capture_complete':not self.gaps,'collection_gap':bool(self.gaps),'cleanup_errors':[]}
        try:
            value=self.finish()
            if (type(value) is not dict or set(value)!={'capture_complete','collection_gap','cleanup_errors'}
                    or type(value['capture_complete']) is not bool or type(value['collection_gap']) is not bool
                    or type(value['cleanup_errors']) is not list or len(value['cleanup_errors'])>32
                    or any(type(s) is not str or re.fullmatch('[A-Z0-9_]{1,128}',s) is None for s in value['cleanup_errors'])):
                raise ValueError('report_invalid')
            report['capture_complete']=report['capture_complete'] and value['capture_complete']
            report['collection_gap']=report['collection_gap'] or value['collection_gap']
            report['cleanup_errors']=list(value['cleanup_errors'])
        except Exception:
            report.update(capture_complete=False,collection_gap=True,cleanup_errors=['OWNED_TRANSPORT_FINALIZATION_UNVERIFIED'])
        return report

    def audit(self,report):
        return {'schema':'guard-sglang-owned-collection-audit/1','reader_invocations':self.invocations,
            'stages':deepcopy(self.stages),'collection_gaps':sorted(set(self.gaps)),
            'transport_report':deepcopy(report),'producer_authenticated':False,'whole_scope_complete':False}


def collect_native_session(recipe,*,inspect_binding,execute_readonly,finish,limits,retain_originals=False):
    """Collect exactly one *already sealed* native session, never seal it here.

    A missing/failed final read is preserved as incomplete, never synthesized
    into a valid packet. Prior independently checked preflight facts survive.
    """
    if type(retain_originals) is not bool:raise ValueError('SGLANG_NATIVE_ORIGINAL_RETENTION_SELECTION_INVALID')
    _recipe(recipe,'guard-sglang-live-native-capture-recipe/1')
    if not callable(recipe.get('preflight')) or recipe.get('frame',{}).get('action')!='read':
        raise ValueError('SGLANG_OWNED_COLLECTION_SEALED_READ_REQUIRED')
    expected=recipe['expected'];run=_Run(expected['binding_sha256'],inspect_binding,execute_readonly,finish,limits)
    values={name:None for name in ('source_before','source_after','assets_before','assets_after','packet')}
    preflight=None;report=None
    try:
        run.binding_before=run.binding('target_before')
        values['source_before']=run.read('source_before',recipe['source_inventory'])
        values['assets_before']=run.read('assets_before',recipe['asset_inventory'])
        preflight=recipe['preflight'](values['source_before'],values['assets_before'],run.binding_before)
        if preflight['may_read_recordings'] is not True:run.gap('preflight','unverified')
        values['packet']=run.read('sealed_recordings',recipe['frame'],recording=True)
        values['source_after']=run.read('source_after',recipe['source_inventory'])
        values['assets_after']=run.read('assets_after',recipe['asset_inventory'])
    except Exception:run.gap('collection','preflight_or_recipe_unavailable')
    finally:report=run.complete()
    envelope={'schema':'guard-sglang-live-native-envelope/1','environment_ref':deepcopy(expected['environment_ref']),
        'target_sha256':expected['target_sha256'],'receipt_sha256':expected['receipt_sha256'],
        'binding_before_sha256':run.binding_before,'binding_after_sha256':run.binding_after,
        'reader_source_sha256':recipe['frame']['reader_source_sha256'],
        'source_inventory_reader_sha256':expected['source_inventory_reader_sha256'],
        'asset_inventory_reader_sha256':expected['asset_inventory_reader_sha256'],**values,'transport_report':report}
    # Snapshot before projection. This explicit opt-in contains private raw
    # bytes, not a JSON logging payload or a replacement authenticated capture.
    original_raw=json.dumps(envelope,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False).encode() if retain_originals else None
    result={'schema':'guard-sglang-owned-native-collection/1','candidate':recipe['project'](envelope),
        'preflight':preflight,'audit':run.audit(report),'whole_scope_complete':False}
    if retain_originals:
        result['private_originals']={'envelope_raw':original_raw,'envelope_sha256':_sha(original_raw),
            'receipt_canonical_sha256':expected['receipt_sha256'],'requires_private_storage':True}
    return result


def collect_model_inputs(recipe,*,inspect_binding,inspect_model_mount,execute_readonly,finish,limits):
    """Independent file facts survive an optional reader failure, unqualified.

    The transport must inspect the actual selected model mount, not a submitted
    YAML readOnly label. Whole-session cleanup and final binding are mandatory.
    """
    _recipe(recipe,'guard-sglang-model-input-recipe/1')
    if not callable(inspect_model_mount):raise ValueError('SGLANG_OWNED_COLLECTION_MOUNT_CALLBACK_INVALID')
    expected=recipe['expected'];run=_Run(expected['binding_sha256'],inspect_binding,execute_readonly,finish,limits)
    packets={name:None for name in recipe['readers']};mount_before=mount_after=False
    try:
        run.binding_before=run.binding('target_before')
        if run.binding_before is not None:
            mount_before=inspect_model_mount('before') is True
            if not mount_before:run.gap('model_mount_before','unverified')
        for name,reader in recipe['readers'].items():
            value=run.read('model_'+name,reader)
            if value is not None:packets[name]=value
    except Exception:run.gap('model_mount_before','unavailable')
    finally:
        # Mount failure cannot prevent the independent final physical target
        # recheck or transport cleanup. No recovery or retry is attempted here.
        try:mount_after=inspect_model_mount('after') is True
        except Exception:run.gap('model_mount_after','unavailable')
        if not mount_after:run.gap('model_mount_after','unverified')
        report=run.complete()
    envelope={'environment_ref':deepcopy(expected['environment_ref']),'target_sha256':expected['target_sha256'],
        'model_inventory_sha256':expected['model_inventory_sha256'],'binding_before_sha256':run.binding_before,
        'binding_after_sha256':run.binding_after,'reader_sha256':deepcopy(expected['readers']),
        'packets':packets,'model_mount_readonly_before':mount_before,'model_mount_readonly_after':mount_after,
        'transport_report':report}
    return {'schema':'guard-sglang-owned-model-input-collection/1','candidate':recipe['project'](envelope),
        'audit':run.audit(report),'whole_scope_complete':False}
