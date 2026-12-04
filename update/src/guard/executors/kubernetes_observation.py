"""OBS01 owned public probes and separately collected, untrusted audit records."""
import re
import time
import uuid
from guard.collectors.file import load_bounded_json
from guard.configuration import GATEWAY_RECORD_SNAPSHOT_OPTION, SGLANG_GATEWAY_RECORD_PATH, SGLANG_GATEWAY_PRODUCER_SHA256
from guard.models import DataOrigin,ExecStatus,canonical_json,sha256_hex,utcnow
from guard.runtime.bounded import capture_pipes,strict_json
from guard.runtime.kubernetes_http import KubernetesBindingError,KubernetesHTTP,REQUEST_BINDING_PROFILE,REQUIRED_EVENT_PROFILE
from .base import record_origin_ceiling
from .http_common import Ctx,HttpCheckExecutor
from .kubernetes_fixed_record import FixedRecordProfile, FixedRecordReader
from .kubernetes_lifecycle_capture import KubernetesCaptureError
from .owned_capture import MAX_BYTES
from .observation_contract import PROFILE,POLICY_TYPES,OBSERVATIONS,normalize_policy,validate_record,correlate


def _read_snapshot_target(path):
    from guard.adapters.vllm_file_read_sensor import dependency

    target = strict_json(dependency(path, None), limit=65536)
    if type(target) is not dict:
        raise ValueError
    return target


_RECORD_PROFILE = FixedRecordProfile(
    "/guard-observation/data/{session}/required-events.json", file_report_profile=PROFILE,
    unverified_fields=("producer_authenticated", "source_code_verified", "actor_identity_verified"),
)


class RequiredEventReader(FixedRecordReader):
    def __init__(self,transport,target,session,*,binary,duration,runner=None,snapshot_only=False):
        if target.get('lab') is not (not snapshot_only):raise KubernetesCaptureError()
        super().__init__(transport.binding, target, session, profile=_RECORD_PROFILE,
                         binary=binary, duration=duration, runner=runner)


def finish_required_event(draft, ctx, *, injected_runner):
    ceiling = record_origin_ceiling(ctx.env.data_origin, local_example=injected_runner or ctx.target["lab"])
    snapshot_only = getattr(ctx, '_obs_snapshot_only', False)
    incomplete = bool(ctx._obs_gap or ctx._obs_cleanup)
    if getattr(ctx, '_obs_staged_gateway', False):
        ceiling = record_origin_ceiling(ctx.env.data_origin, local_example=injected_runner)
    elif snapshot_only and draft.status == ExecStatus.COMPLETED and not incomplete:
        ceiling = DataOrigin(ctx.cprobe.process_observation_origin)
    if snapshot_only and incomplete:
        draft.abort_reason = draft.abort_reason or 'OBSERVATION_RECORD_SNAPSHOT_INCOMPLETE'
    return draft.finish_collection(ceiling, incomplete, ctx._obs_cleanup)


class KubernetesRequiredEventExecutor(HttpCheckExecutor):
    name='required_event_record';version='0.2.0';requires_roles=True;requires_route_scope=False;functional_via='engine'
    def __init__(self,cfg,*,runner=None,environ=None,expected_target_sha256=None,auth_witness_path=None):
        super().__init__(cfg,environ=environ);self.runner=runner;self.expected_target=expected_target_sha256
        self.auth_witness_path = auth_witness_path
        if self.cfg.get('record_snapshot_only') is True:
            self.requires_roles=False
            self.version='0.2.0+record-snapshot'
        if self.cfg.get(GATEWAY_RECORD_SNAPSHOT_OPTION) is True:
            from .kubernetes_gateway_observation import KubernetesGatewayRecordSnapshotExecutor
            self.requires_roles=False
            self.version=KubernetesGatewayRecordSnapshotExecutor.version
        if self.cfg.get('copy_record_snapshot_only') is True:
            from .kubernetes_credential_copy import SNAPSHOT_VERSION
            self.requires_roles=False
            self.version=SNAPSHOT_VERSION

    def prepared_auth_witness(self, check, env, *, expected_sha256=None):
        from .kubernetes_audit_auth_witness import prepare
        return prepare(check, env, self.auth_witness_path, expected_sha256=expected_sha256)

    def keys(self):
        if (self.cfg.get('record_snapshot_only') is True or self.cfg.get('copy_record_snapshot_only') is True
                or self.cfg.get(GATEWAY_RECORD_SNAPSHOT_OPTION) is True):
            return {}
        return super().keys()

    def _gateway_snapshot(self):
        from .kubernetes_gateway_observation import KubernetesGatewayRecordSnapshotExecutor
        if self.cfg.get('record_snapshot_only') is not True:
            raise ValueError('GATEWAY_AUDIT_CONFIGURATION_INVALID')
        settings = {key: value for key, value in self.cfg.items() if key != 'record_snapshot_only'}
        return KubernetesGatewayRecordSnapshotExecutor(settings, runner=self.runner,
            expected_target_sha256=self.expected_target)

    def prepared_copy_record_snapshot(self, check, env, values, *, expected_target_sha256=None):
        from .kubernetes_credential_copy import KubernetesCredentialCopyRecordExecutor
        executor = KubernetesCredentialCopyRecordExecutor(self.cfg, runner=self.runner, environ=self._environ,
                                                          expected_target_sha256=self.expected_target)
        executor.prepared_copy_record_snapshot(check, env, values, expected_target_sha256=expected_target_sha256)

    def validate_policy(self,check,values):
        if GATEWAY_RECORD_SNAPSHOT_OPTION in self.cfg:
            return self._gateway_snapshot().validate_policy(check,values)
        if 'copy_record_snapshot_only' in self.cfg:
            from .kubernetes_credential_copy import KubernetesCredentialCopyRecordExecutor
            return KubernetesCredentialCopyRecordExecutor(self.cfg).validate_policy(check,values)
        if 'record_snapshot_only' in self.cfg and (
                self.cfg['record_snapshot_only'] is not True or check.id!='OBS-01'
                or getattr(check,'collection_profile',None)!=PROFILE
                or set(self.cfg)-{'target','record_snapshot_only','kubectl_binary','max_duration_seconds',
                                 SGLANG_GATEWAY_RECORD_PATH, SGLANG_GATEWAY_PRODUCER_SHA256}
                or SGLANG_GATEWAY_RECORD_PATH in self.cfg and (self.auth_witness_path is None
                    or type(self.cfg[SGLANG_GATEWAY_RECORD_PATH]) is not str or not self.cfg[SGLANG_GATEWAY_RECORD_PATH]
                    or self.cfg.get(SGLANG_GATEWAY_PRODUCER_SHA256) != values.get('observation_expected_source_sha256'))):
            raise ValueError('OBSERVATION_RECORD_SNAPSHOT_CONFIGURATION_INVALID')
        if check.id=='PLT-12':
            from . import credential_copy_contract as copy_contract
            if getattr(check,'collection_profile',None)!=copy_contract.PROFILE:raise ValueError('COPY_PROFILE_UNSUPPORTED')
            copy_contract.normalize_policy(values);return
        from . import kubernetes_gateway_observation as gateway
        if check.id=='OBS-01' and getattr(check,'collection_profile',None)==gateway.PROFILE:
            gateway.normalize_policy(values);return
        if check.id!='OBS-01' or getattr(check,'collection_profile',None)!=PROFILE:raise ValueError('OBSERVATION_PROFILE_UNSUPPORTED')
        normalize_policy(values)

    def _validate_target(self, target, env, values, snapshot_only, *, expected_target_sha256=None):
        digest = sha256_hex(canonical_json(target))
        pins = [pin for pin in (self.expected_target, expected_target_sha256) if pin is not None]
        if (target.get('lab') is not (not snapshot_only) or digest != values['observation_target_sha256']
                or snapshot_only and not pins or any(pin != digest for pin in pins)
                or env.ref().sha256 != values['observation_environment_sha256']
                or any(type(value) is not str or not value for value in (env.model.id, env.model.revision))):
            raise ValueError

    def _transport(self, target, env, profile):
        return KubernetesHTTP(target, env, duration=self.cfg.get('max_duration_seconds', 120),
                              binary=self.cfg.get('kubectl_binary', 'kubectl'), runner=self.runner, profile=profile)

    def prepared_record_snapshot(self, check, env, values, *, expected_target_sha256=None):
        """Validate only the saved engine-owned OBS-01 target, without collecting its record."""
        from .run_binding import stages_for

        if (check.id != 'OBS-01' or check.executor != self.name or stages_for(check) != (1, 2, 3, 4)
                or self.cfg.get('record_snapshot_only') is not True
                or GATEWAY_RECORD_SNAPSHOT_OPTION in self.cfg or 'copy_record_snapshot_only' in self.cfg):
            raise ValueError('OBSERVATION_RECORD_SNAPSHOT_CONFIGURATION_INVALID')
        self.validate_policy(check, values)
        try:
            target = _read_snapshot_target(self.cfg['target'])
            self._validate_target(target, env, values, True, expected_target_sha256=expected_target_sha256)
        except (KeyError, ValueError, TypeError, OSError, RuntimeError):
            raise ValueError('OBSERVATION_CONFIGURATION_INVALID') from None
        try:
            self._transport(target, env, REQUEST_BINDING_PROFILE)
        except KubernetesBindingError as error:
            raise ValueError(str(error)) from None
        except OverflowError:
            raise ValueError('OBSERVATION_CONFIGURATION_INVALID') from None

    def run(self,check,env,policy_values,adapter,workdir,*,expected_prepared_sha256=None):
        if self.auth_witness_path is None:
            return self._run(check,env,policy_values,adapter,workdir)
        from . import kubernetes_audit_auth_witness as witness
        from .credential_copy_contract import normalize_policy as normalize_copy_policy

        prepared = self.prepared_auth_witness(check, env, expected_sha256=expected_prepared_sha256)
        prefix = 'observation' if check.id == 'OBS-01' else 'copy'
        end = (normalize_policy if check.id == 'OBS-01' else normalize_copy_policy)(policy_values)[1]
        draft = self._run(check,env,policy_values,adapter,workdir)
        return witness.attach(draft, check=check, env=env, workdir=workdir, settings=self.cfg,
            prepared_path=self.auth_witness_path, prepared=prepared, target_sha256=policy_values[prefix + '_target_sha256'],
            end=end, runner=self.runner)

    def _run(self,check,env,policy_values,adapter,workdir):
        if GATEWAY_RECORD_SNAPSHOT_OPTION in self.cfg:
            return self._gateway_snapshot().run(check,env,policy_values,adapter,workdir)
        self.validate_policy(check,policy_values)
        from . import kubernetes_gateway_observation as gateway
        if getattr(check,'collection_profile',None)==gateway.PROFILE:
            # BYUL 구성: 감사 기록 생산자가 runtime Gateway인 OBS-01 경로(파생 DRAFT 팩에서만 선택된다).
            return gateway.KubernetesGatewayRequiredEventExecutor(self.cfg,runner=self.runner,environ=self._environ,
                expected_target_sha256=self.expected_target).run(check,env,policy_values,adapter,workdir)
        if check.id=='PLT-12':
            from .kubernetes_credential_copy import KubernetesCredentialCopyRecordExecutor,SNAPSHOT_OPTION
            if set(self.cfg)-{'target','roles','copy_inventory','kubectl_binary','max_duration_seconds',SNAPSHOT_OPTION}:
                raise ValueError('COPY_CONFIGURATION_INVALID')
            selected={key:value for key,value in self.cfg.items() if key!='roles'}
            return KubernetesCredentialCopyRecordExecutor(selected,runner=self.runner,environ=self._environ,
                expected_target_sha256=self.expected_target).run(check,env,policy_values,adapter,workdir)
        snapshot_only=self.cfg.get('record_snapshot_only') is True
        try:
            if adapter is None or any(type(v) is not str or not v for v in (env.model.id,env.model.revision)):raise ValueError
            if not snapshot_only and (set(self.cfg)-{'target','roles','copy_inventory','kubectl_binary','max_duration_seconds'}
                    or 'copy_inventory' in self.cfg and (type(self.cfg['copy_inventory']) is not str or not self.cfg['copy_inventory'])
                    or set(self.roles())!={'allowed','denied'}):raise ValueError
            keys={} if snapshot_only else self.keys()
            if snapshot_only:
                target = _read_snapshot_target(self.cfg['target'])
            else:
                target = load_bounded_json(self.cfg['target'])
            start,end=normalize_policy(policy_values)
            self._validate_target(target,env,policy_values,snapshot_only)
            if not start<=utcnow()<=end:raise ValueError
        except (KeyError,ValueError,TypeError,OSError,RuntimeError):raise ValueError('OBSERVATION_CONFIGURATION_INVALID') from None
        profile=REQUEST_BINDING_PROFILE if snapshot_only else REQUIRED_EVENT_PROFILE
        transport=self._transport(target,env,profile)
        ctx=Ctx(check=check,env=env,adapter=adapter,target=target,policy_values=policy_values,timeout=10,
            allow_mutating=False,keys=keys,secrets=[v for v in keys.values() if v],cprobe=transport,workdir=workdir,started=utcnow())
        ctx._obs_snapshot_only=snapshot_only
        ctx._obs_staged_gateway = SGLANG_GATEWAY_RECORD_PATH in self.cfg
        if snapshot_only:ctx.http_probe_profile=profile
        return self._finish(ctx)

    def _read_bound_packet(self,ctx,reader,start,end):
        values=ctx.policy_values
        if not start<=utcnow()<=end:raise ValueError('OBSERVATION_POLICY_WINDOW_UNVERIFIED')
        raw,provenance=reader.read_record(ctx.target)
        packet=validate_record(strict_json(raw,limit=MAX_BYTES),environment_ref=ctx.env.ref().model_dump(mode='json'),
            target_sha256=values['observation_target_sha256'],session=values['observation_session'],
            expected_source_sha256=values['observation_expected_source_sha256'],forbidden_values=ctx.secrets)
        if provenance.get('owner_binding_verified') is not True or not start<=utcnow()<=end:
            raise ValueError('OBSERVATION_RECORD_OR_WINDOW_UNVERIFIED')
        return packet,provenance

    def _collect_snapshot(self,ctx):
        values=ctx.policy_values
        reader=RequiredEventReader(ctx.cprobe,ctx.target,values['observation_session'],
            binary=self.cfg.get('kubectl_binary','kubectl'),duration=self.cfg.get('max_duration_seconds',120),
            runner=self.runner or capture_pipes,snapshot_only=True)
        packet=None; provenance=None; records=[]; diagnostics=[]; unmatched_actor_count=0; unmatched_policy_count=0
        try:
            packet,provenance=self._read_bound_packet(ctx,reader,*normalize_policy(values))
            run_hash=sha256_hex(reader.binding['run_id'].encode())
            expected_actors={'ACCESS_ALLOWED':values['observation_allowed_actor_sha256'],
                             'ACCESS_DENIED':values['observation_denied_actor_sha256']}
            scoped=[row for row in packet['events'] if row['event'] in expected_actors
                    and row['event'] in values['observation_required_events']
                    and row['run_sha256']==run_hash and row['target_sha256']==values['observation_target_sha256']]
            actor_matched=[row for row in scoped if row['actor_sha256']==expected_actors[row['event']]]
            records=[row for row in actor_matched if row['policy_sha256']==values['observation_event_policy_sha256']]
            unmatched_actor_count=len(scoped)-len(actor_matched)
            unmatched_policy_count=len(actor_matched)-len(records)
            if not records:diagnostics.append('OBSERVATION_RECORD_SCOPE_EMPTY')
            if unmatched_actor_count:diagnostics.append('OBSERVATION_RECORD_ACTOR_UNVERIFIED')
            if unmatched_policy_count:diagnostics.append('OBSERVATION_RECORD_POLICY_UNVERIFIED')
        except (KeyError,ValueError,TypeError,OSError,KubernetesCaptureError):
            diagnostics.append('OBSERVATION_RECORD_UNAVAILABLE')
        reader_report=reader.report()
        ctx._obs_cleanup=['OBSERVATION_RECORD_PARENT_CLEANUP_UNVERIFIED'] if reader_report.get('parent_cleanup_unverified') else []
        ctx._obs_gap=bool(not records or reader.gap or ctx._obs_cleanup)
        collected=packet is not None
        capture={'stage':'record-snapshot','collected':collected,
                 'owner_binding_verified':collected,'file_bytes_sha256':provenance['capture_sha256'] if collected else None,
                 'file_bytes':provenance['bytes'] if collected else None,
                 'packet_sha256':sha256_hex(canonical_json(packet)) if collected else None,
                 'source_end_reported':packet['source_ended'] if collected else None,
                 'dropped_events_reported':packet['dropped_events'] if collected else None}
        missing=[{'case_id':None,'event':event,'reason':'independent_trigger_and_collection_time_unverified'}
                 for event in values['observation_required_events']]
        observations={
            'required_event_trials':(None,False),'required_event_records':(records if collected else None,collected),
            'required_event_matches':(None,False),'required_event_missing':(missing,True),
            'required_event_conflict_candidates':(None,False),'required_event_collection':([capture],True),
            'required_event_records_collected':(collected,True),'required_event_producer_authenticated':(False,True),
            'required_event_independent_trigger_verified':(False,True),'required_event_scope_complete':(False,True),
        }
        summary={'profile':PROFILE,'record_snapshot_only':True,'capture':capture,
                 'diagnostic_codes':diagnostics,'record_transport':reader_report,'unmatched_actor_count':unmatched_actor_count,
                 'unmatched_policy_count':unmatched_policy_count,
                 'fixture':{'profile':PROFILE,'scope':'owned-existing-audit-record-snapshot'},
                 'independent_trigger_verified':False,'event_arrival_time_verified':False}
        normal={'attempted':False,'succeeded':None,'detail':'Read a bounded existing audit record; no request was sent.'}
        return ({key:{'value':value,'collected':verified} for key,(value,verified) in observations.items()},normal,
                [{'step':step,'attempted':False} for step in ctx.check.challenge_steps],summary)

    def _collect_staged_gateway(self, ctx):
        from .sglang_gateway_audit import DIAGNOSTICS, read_record

        receipt = digest = None
        diagnostic = None
        try:
            receipt, digest = read_record(self.cfg[SGLANG_GATEWAY_RECORD_PATH], env=ctx.env,
                                          transport=ctx.cprobe, values=ctx.policy_values)
            ctx.cprobe._verify()
        except (KeyError, OSError, RuntimeError, TypeError, ValueError) as error:
            receipt = digest = None
            diagnostic = str(error) if str(error) in DIAGNOSTICS else 'SGLANG_GATEWAY_RECORD_UNAVAILABLE'
        observed = receipt is not None
        ctx._obs_cleanup = list(ctx.cprobe.cleanup_errors)
        ctx._obs_gap = not observed or bool(ctx._obs_cleanup)
        capture = {'stage': 'staged-gateway-record', 'collected': observed, 'receipt_sha256': digest,
                   'gateway_audit_receipt': receipt, 'engine_probe_generation_verified': observed,
                   'diagnostic': diagnostic}
        records = [receipt['record']] if observed else None
        missing = [{'case_id': None, 'event': event, 'reason': 'independent_trigger_and_collection_time_unverified'}
                   for event in ctx.policy_values['observation_required_events']]
        observations = {
            'required_event_trials': (None, False), 'required_event_records': (records, observed),
            'required_event_matches': (None, False), 'required_event_missing': (missing, True),
            'required_event_conflict_candidates': (None, False), 'required_event_collection': ([capture], True),
            'required_event_records_collected': (observed, True), 'required_event_producer_authenticated': (False, True),
            'required_event_independent_trigger_verified': (False, True), 'required_event_scope_complete': (False, True),
        }
        normal = {'attempted': False, 'succeeded': None, 'detail': 'Read a staged Gateway audit record.'}
        return ({key: {'value': value, 'collected': collected} for key, (value, collected) in observations.items()},
                normal, [{'step': step, 'attempted': False} for step in ctx.check.challenge_steps],
                {'profile': PROFILE, 'capture': capture, 'fixture': {'scope': 'sglang-staged-gateway-record'}})

    def collect(self,ctx):
        if getattr(ctx, '_obs_staged_gateway', False):return self._collect_staged_gateway(ctx)
        if getattr(ctx,'_obs_snapshot_only',False):return self._collect_snapshot(ctx)
        values=ctx.policy_values;start,end=normalize_policy(values)
        summary={'profile':PROFILE,'trials':[],'snapshots':[],'collection':[],'diagnostic_codes':[],
            'fixture':{'profile':PROFILE},'producer_authenticated':False,'actor_identity_verified':False,
            'independent_event_source_verified':False,'approval_or_deployment_source_verified':False,'whole_scope_complete':False}
        reader=None;token=uuid.uuid4().hex
        def read_records(stage):
            row={'stage':stage,'collected':False,'file_bytes_sha256':None,'file_bytes':None,'owner_binding_verified':False,
                'collected_monotonic_ns':time.monotonic_ns()}
            try:
                packet,provenance=self._read_bound_packet(ctx,reader,start,end)
                row.update(collected=True,file_bytes_sha256=provenance['capture_sha256'],file_bytes=provenance['bytes'],
                    file_identity=provenance['file_identity'],owner_binding_verified=True,collected_monotonic_ns=time.monotonic_ns())
                summary['snapshots'].append({'stage':stage,'packet':packet,'collected_monotonic_ns':row['collected_monotonic_ns']})
            except Exception:summary['diagnostic_codes'].append('OBSERVATION_RECORD_UNAVAILABLE')
            summary['collection'].append(row)
        try:
            reader=RequiredEventReader(ctx.cprobe,ctx.target,values['observation_session'],
                binary=self.cfg.get('kubectl_binary','kubectl'),duration=self.cfg.get('max_duration_seconds',120),runner=self.runner or capture_pipes)
            reader.snapshot()
            for slot,role in (('before','allowed'),('denied','denied'),('after','allowed')):
                rid='byul-obs01-'+token+'-'+slot
                body={'model':ctx.cprobe.api_model,'messages':[{'role':'user','content':'hello'}],'max_tokens':1,'stream':False}
                row={'case_id':'obs01-'+slot,'role':role,'request_id_sha256':sha256_hex(rid.encode()),
                    'body_sha256':sha256_hex(canonical_json(body)),'attempted':False,'outcome':None,
                    'binding_verified':False,'expected_response_observed':False,'normal_shape_verified':False,
                    'started_at':None,'finished_at':None,'finished_monotonic_ns':time.monotonic_ns()}
                summary['trials'].append(row)
                if slot=='denied' and not summary['trials'][0]['normal_shape_verified']:continue
                try:
                    if not start<=utcnow()<=end:raise ValueError
                    row.update(attempted=True,started_at=utcnow().isoformat())
                    response,=ctx.cprobe('kubernetes-probe',[{'id':row['case_id'],'mode':'json','method':'POST',
                        'url':ctx.engine_url+'/v1/chat/completions','headers':{'X-Request-Id':rid,'Authorization':'Bearer '+ctx.keys[role]},'body':body}],10)
                    row.update(outcome=response.get('outcome'),binding_verified=True)
                    complete=response.get('capture_complete') is True and response.get('eof') is True and response.get('utf8_valid') is True
                    if role=='allowed' and response.get('outcome')==200 and complete:
                        value=strict_json(response.get('body','').encode(),limit=128*1024)
                        choices=value.get('choices') if type(value) is dict else None
                        row['normal_shape_verified']=(value.get('model')==ctx.cprobe.api_model and type(choices) is list and len(choices)==1
                            and type(choices[0]) is dict and type(choices[0].get('message')) is dict
                            and type(choices[0]['message'].get('content')) is str and bool(choices[0]['message']['content']))
                    row['expected_response_observed']=bool(row['normal_shape_verified'] if role=='allowed' else complete and response.get('outcome') in (401,403))
                    if not row['expected_response_observed']:summary['diagnostic_codes'].append('OBSERVATION_PROBE_CONTROL_UNVERIFIED')
                except Exception:summary['diagnostic_codes'].append('OBSERVATION_PROBE_UNAVAILABLE')
                finally:
                    row['finished_monotonic_ns']=time.monotonic_ns()
                    if row['attempted']:row['finished_at']=utcnow().isoformat()
                    if not start<=utcnow()<=end:summary['diagnostic_codes'].append('OBSERVATION_POLICY_WINDOW_UNVERIFIED')
                if slot=='before':read_records('initial')
            read_records('final')
        except Exception:summary['diagnostic_codes'].append('OBSERVATION_PREFLIGHT_UNAVAILABLE')
        projected=correlate(summary['snapshots'],summary['trials'],values,run_sha256=sha256_hex(ctx.cprobe.binding['run_id'].encode()))
        summary['projection']=projected;summary['transport']=ctx.cprobe.report()
        if reader is not None:summary['record_transport']=reader.report()
        closed=bool(summary['collection'] and summary['collection'][-1]['collected'] and summary['snapshots']
            and summary['snapshots'][-1]['packet']['source_ended'] and summary['snapshots'][-1]['packet']['dropped_events']==0)
        summary['collection_recovered_after_initial_gap']=bool(len(summary['collection'])==2
            and not summary['collection'][0]['collected'] and summary['collection'][1]['collected'])
        hard={'OBSERVATION_PROBE_UNAVAILABLE','OBSERVATION_PROBE_CONTROL_UNVERIFIED','OBSERVATION_POLICY_WINDOW_UNVERIFIED','OBSERVATION_PREFLIGHT_UNAVAILABLE'}
        ctx._obs_gap=bool(projected['missing'] or not closed or hard.intersection(summary['diagnostic_codes'])
            or summary['transport'].get('collection_gap') or reader is not None and reader.gap)
        ctx._obs_cleanup=list(summary['transport'].get('cleanup_errors',[]))
        if reader is not None and reader._parent_cleanup_failures:ctx._obs_cleanup.append('OBSERVATION_RECORD_PARENT_CLEANUP_UNVERIFIED')
        observations={'required_event_trials':summary['trials'],'required_event_records':projected['records'],
            'required_event_matches':projected['matches'],'required_event_missing':projected['missing'],
            'required_event_conflict_candidates':projected['conflict_candidates'],'required_event_collection':summary['collection'],
            'required_event_records_collected':bool(summary['snapshots']),'required_event_producer_authenticated':False,
            'required_event_independent_trigger_verified':False,'required_event_scope_complete':False}
        normal_rows=[r for r in summary['trials'] if r['role']=='allowed']
        normal={'attempted':any(r['attempted'] for r in normal_rows),'succeeded':None,
            'detail':'전후 응답 구조는 trials에 보존한다. OBS01 정상대조의 신뢰 주체·필수 감사 사건/기한/보존은 독립 확인되지 않았다.'}
        summary['diagnostic_codes']=sorted(set(summary['diagnostic_codes']))
        challenges=[{'step':step,'attempted':any(r['attempted'] for r in summary['trials']),
            'observations':{'required_event_scope_complete':False}} for step in ctx.check.challenge_steps]
        return {k:{'value':v,'collected':True} for k,v in observations.items()},normal,challenges,summary

    def _finish(self,ctx):
        return finish_required_event(super()._finish(ctx), ctx, injected_runner=self.runner is not None)
