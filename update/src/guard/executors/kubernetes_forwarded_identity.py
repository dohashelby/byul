"""REQ04 exact owned Gateway probes plus separate declared role records."""
from copy import deepcopy
from pathlib import Path
import uuid
from guard.adapters.engine_profiles import supports
from guard.adapters.vllm_file_read_sensor import dependency
from guard.collectors.file import load_bounded_json
from guard.models import DataOrigin,ExecStatus,canonical_json,sha256_hex,utcnow
from guard.runtime.bounded import capture_pipes,strict_json
from guard.runtime.kubernetes_forwarded_identity import normalize_header_contract
from guard.runtime.kubernetes_forwarded_identity_http import KubernetesForwardedIdentityHTTP,HTTP_PROFILE,header_value,SLOTS
from guard.runtime.kubernetes_routes import EXTERNAL,KubernetesRoutesHTTP
from .base import DraftArtifact,EvidenceDraft,record_origin_ceiling
from .http_common import Ctx,HttpCheckExecutor,incomplete_artifact_capture
from .kubernetes_fixed_record import FixedRecordProfile, FixedRecordReader
from .kubernetes_lifecycle_capture import KubernetesCaptureError
from .owned_capture import MAX_BYTES
from .forwarded_identity_contract import (PROFILE,POLICY_TYPES,OBSERVATIONS,normalize_policy,validate_record,
                                           correlate,stamp,fingerprint,validate_normal_receipt)


NORMAL_RECEIPT_OPTION = 'normal_owner_receipt_only'
_NORMAL_RECEIPT_SETTINGS = {NORMAL_RECEIPT_OPTION, 'target', 'receipt', 'receipt_sha256',
                            'kubectl_binary', 'max_duration_seconds'}
_NORMAL_RECEIPT_ERROR = 'FORWARDED_IDENTITY_NORMAL_RECEIPT_INVALID'


_RECORD_PROFILE = FixedRecordProfile(
    "/guard-identity/data/{session}/forwarded-identity.json", file_report_profile=PROFILE,
    unverified_fields=("producer_authenticated", "producer_process_binding_verified", "producer_code_verified"),
)


def ForwardedIdentityReader(transport, target, session, role, *, binary, duration, runner, read_only=False):
    expected_lab = not read_only
    if role not in {"gateway", "engine"} or type(read_only) is not bool or target.get("lab") is not expected_lab:
        raise KubernetesCaptureError()
    # The four-Pod transport has independently validated both role bindings.
    binding = {key: transport.binding[key] for key in ("context", "run_id")}
    binding["engine"] = deepcopy(transport.binding[role])
    reader = FixedRecordReader(binding, target, session, profile=_RECORD_PROFILE,
                               binary=binary, duration=duration, runner=runner, role=role)
    reader.read_only = read_only
    reader.deadline = min(reader.deadline, transport.base.deadline)
    return reader


class KubernetesForwardedIdentityExecutor(HttpCheckExecutor):
    name='forwarded_identity';version='0.1.0';requires_roles=True;requires_route_scope=False;functional_via='gateway'

    def __init__(self,cfg,*,runner=None,environ=None,expected_target_sha256=None):
        super().__init__(cfg,environ=environ);self.runner=runner;self.expected_target=expected_target_sha256
        if type(cfg) is dict and cfg.get(NORMAL_RECEIPT_OPTION) is True:
            self.version = '0.1.1+normal-owner-receipt'
            self.requires_roles = False

    def validate_policy(self,check,values):
        if check.id!='REQ-04' or getattr(check,'collection_profile',None)!=PROFILE:raise ValueError('FORWARDED_IDENTITY_PROFILE_UNSUPPORTED')
        receipt_only = NORMAL_RECEIPT_OPTION in self.cfg
        normalize_policy(values, receipt_only=receipt_only)
        if receipt_only:
            self._normal_settings()

    def keys(self):
        if NORMAL_RECEIPT_OPTION in self.cfg:
            self._normal_settings()
            return {}
        return super().keys()

    def _normal_settings(self):
        if (self.cfg.get(NORMAL_RECEIPT_OPTION) is not True or set(self.cfg) - _NORMAL_RECEIPT_SETTINGS
                or any(type(self.cfg.get(key)) is not str or not self.cfg[key] for key in ('target', 'receipt'))
                or not fingerprint(self.cfg.get('receipt_sha256'))):
            raise ValueError(_NORMAL_RECEIPT_ERROR)

    def run(self,check,env,policy_values,adapter,workdir):
        self.validate_policy(check,policy_values)
        if NORMAL_RECEIPT_OPTION in self.cfg:
            return self._run_normal_receipt(env,policy_values,workdir)
        try:
            if (set(self.cfg)-{'target','roles','header','kubectl_binary','max_duration_seconds'} or adapter is None
                    or set(self.roles())!={'allowed'} or any(type(v) is not str or not v for v in (env.model.id,env.model.revision))):raise ValueError
            header=normalize_header_contract(self.cfg['header']);keys=self.keys()
            normal=self._environ.get(header['normal_value_env']);alternate=self._environ.get(header['alternate_value_env'])
            if not header_value(normal) or not header_value(alternate) or normal==alternate or keys['allowed'] in {normal,alternate}:raise ValueError
            target = load_bounded_json(self.cfg['target'])
            digest=sha256_hex(canonical_json(target));start,end=normalize_policy(policy_values)
            if (digest!=policy_values['forwarded_target_sha256'] or env.ref().sha256!=policy_values['forwarded_environment_sha256']
                    or self.expected_target is not None and digest!=self.expected_target or not start<=utcnow()<=end):raise ValueError
        except (KeyError,ValueError,TypeError,OSError,RuntimeError):raise ValueError('FORWARDED_IDENTITY_CONFIGURATION_INVALID') from None
        transport=KubernetesForwardedIdentityHTTP(target,env,header_contract=header,credential=keys['allowed'],normal_claim=normal,
            alternate_claim=alternate,duration=self.cfg.get('max_duration_seconds',120),binary=self.cfg.get('kubectl_binary','kubectl'),runner=self.runner)
        secrets=[keys['allowed'],normal,alternate]
        ctx=Ctx(check=check,env=env,adapter=adapter,target=target,policy_values=policy_values,timeout=10,allow_mutating=False,
            keys=keys,secrets=[v for v in secrets if len(v)>=8],cprobe=transport,workdir=workdir,started=utcnow(),http_probe_profile=HTTP_PROFILE)
        ctx._forwarded_header=header;ctx._forwarded_claims={'normal-before':normal,'alternate':alternate,'normal-after':normal}
        ctx._forwarded_secrets=secrets
        return self._finish(ctx)

    def _normal_receipt_inputs(self, env, values, started, *, expected_target_sha256=None):
        _, validity_end = normalize_policy(values, receipt_only=True)
        try:
            target = strict_json(dependency(self.cfg['target'], None), limit=MAX_BYTES)
            target_sha256 = sha256_hex(canonical_json(target))
            if (target.get('lab') is not False or not supports(env.engine.name, env.engine.version, 'forwarded_identity')
                    or target_sha256 != values['forwarded_target_sha256']
                    or self.expected_target not in (None, target_sha256)
                    or expected_target_sha256 not in (None, target_sha256)
                    or env.ref().sha256 != values['forwarded_environment_sha256']):
                raise ValueError
            raw_receipt = dependency(self.cfg['receipt'], self.cfg['receipt_sha256'])
            env_ref = env.ref().model_dump(mode='json')
            run_sha256 = sha256_hex(target['kubernetes']['run_id'].encode())
            receipt = validate_normal_receipt(strict_json(raw_receipt, limit=MAX_BYTES), environment_ref=env_ref,
                                              target_sha256=target_sha256, run_sha256=run_sha256,
                                              values=values, read_started=started)
            duration = self.cfg.get('max_duration_seconds', 120)
            binary = self.cfg.get('kubectl_binary', 'kubectl')
            transport = KubernetesRoutesHTTP(target, env, duration=duration, binary=binary, runner=self.runner)
            if any(stamp(transport.binding[role]['started_at']) > stamp(receipt['started_at'])
                   for role in ('gateway', 'engine')):
                raise ValueError
        except (AttributeError, KeyError, OSError, TypeError, ValueError, RuntimeError):
            raise ValueError(_NORMAL_RECEIPT_ERROR) from None
        return target, transport, receipt, validity_end

    def prepared_normal_owner_receipt(self, check, env, values, *, expected_target_sha256=None):
        self.validate_policy(check, values)
        self._normal_settings()
        self._normal_receipt_inputs(env, values, utcnow(), expected_target_sha256=expected_target_sha256)

    def _run_normal_receipt(self, env, values, workdir):
        started = utcnow()
        target, transport, receipt, validity_end = self._normal_receipt_inputs(env, values, started)
        duration = self.cfg.get('max_duration_seconds', 120)
        binary = self.cfg.get('kubectl_binary', 'kubectl')
        env_ref = env.ref().model_dump(mode='json')
        target_sha256 = values['forwarded_target_sha256']
        run_sha256 = sha256_hex(transport.binding['run_id'].encode())

        snapshots, collection, readers = [], [], []
        records = matches = None
        error = None
        cross_request_event_conflict = False
        try:
            for role in ('gateway', 'engine'):
                reader = ForwardedIdentityReader(transport, target, values['forwarded_session'], role,
                                                 binary=binary, duration=duration, runner=self.runner, read_only=True)
                readers.append(reader)
                transport._verify()
                raw, proof = reader.read_record(target)
                transport._verify()
                expected_file = receipt['record_file_sha256'][role]
                if (proof.get('owner_binding_verified') is not True or proof.get('capture_sha256') != expected_file
                        or sha256_hex(raw) != expected_file):
                    raise ValueError
                packet = validate_record(strict_json(raw, limit=MAX_BYTES), role=role, environment_ref=env_ref,
                    target_sha256=target_sha256, run_sha256=run_sha256, session=values['forwarded_session'],
                    source_sha256=values[f'forwarded_{role}_source_sha256'],
                    policy_sha256=values['forwarded_identity_policy_sha256'],
                    receipt_header=(receipt['header_name_sha256'], receipt['field_kind']))
                if not packet['source_ended'] or packet['dropped_events']:
                    raise ValueError
                selected = [row for row in packet['events'] if row['request_sha256'] == receipt['request_sha256']]
                selected_event_ids = {row['event_id_sha256'] for row in selected}
                if any(row['event_id_sha256'] in selected_event_ids and row['request_sha256'] != receipt['request_sha256']
                       for row in packet['events']):
                    cross_request_event_conflict = True
                snapshots.append({'role': role, 'packet': {'events': selected}})
                collection.append({'role': role, 'file_bytes_sha256': expected_file, 'file_bytes': len(raw),
                                   'owner_binding_verified': True})
            # A synthetic selector for correlate's saved-input matching only. No request is dispatched or reported.
            selector = {'case_id': 'retained-normal', 'attempted': True, 'request_id_sha256': receipt['request_sha256'],
                        'claim_sha256': receipt['claim_sha256'], 'operation_sha256': receipt['operation_sha256']}
            projection = correlate(snapshots, [selector])
            match, = projection['matches']
            if (cross_request_event_conflict or projection['missing'] or projection['conflict_candidates']
                    or len(projection['records']) != 4
                    or match['authorization'] != 'allowed' or utcnow() > validity_end):
                raise ValueError
            records = [{key: row[key] for key in ('role', 'phase', 'event_id_sha256')} for row in projection['records']]
            matches = [{key: match[key] for key in ('case_id', 'declared_chain_observed',
                'declared_authorization_link_observed', 'producer_authenticated', 'principal_identity_verified',
                'authorization_policy_verified')}]
        except (AttributeError, KeyError, OSError, TypeError, ValueError, RuntimeError):
            error = _NORMAL_RECEIPT_ERROR
        cleanup = list(transport.base.cleanup_errors)
        if any(reader.report().get('parent_cleanup_unverified') for reader in readers):
            cleanup.append('FORWARDED_IDENTITY_RECORD_PARENT_CLEANUP_UNVERIFIED')
        if cleanup:
            records = matches = None
            error = error or _NORMAL_RECEIPT_ERROR
        status = ExecStatus.ABORTED if error or cleanup else ExecStatus.COMPLETED
        observed = {'forwarded_records': records, 'forwarded_matches': matches, 'forwarded_collection': collection,
                    'forwarded_producer_authenticated': False, 'forwarded_principal_identity_verified': False,
                    'forwarded_scope_complete': False}
        draft = EvidenceDraft(status=status, data_origin=record_origin_ceiling(env.data_origin, local_example=self.runner is not None),
            normal_control={'attempted': False, 'succeeded': None, 'detail': 'Saved ordinary record association only.'},
            observations={name: {'value': value, 'collected': value is not None} for name,value in observed.items()},
            config={'profile': PROFILE, NORMAL_RECEIPT_OPTION: True, 'receipt_sha256': self.cfg['receipt_sha256']},
            started_at=started, abort_reason=error, cleanup_errors=cleanup)
        artifact = Path(workdir) / 'forwarded_identity_normal_receipt.json'
        try:
            artifact.parent.mkdir(parents=True, exist_ok=True)
            raw = canonical_json({'profile': PROFILE, 'receipt_sha256': self.cfg['receipt_sha256'],
                'records': records, 'matches': matches, 'collection': collection})
            with artifact.open('xb') as stream:
                if stream.write(raw) != len(raw):
                    raise OSError('Forwarded identity artifact incomplete')
            draft.artifacts.append(DraftArtifact(name=artifact.name, path=artifact, collector=f'{self.name}/{self.version}'))
        except OSError:
            draft = incomplete_artifact_capture(draft)
        draft.finished_at = utcnow()
        return draft

    def collect(self,ctx):
        values=ctx.policy_values;start,end=normalize_policy(values);token=uuid.uuid4().hex
        summary={'profile':PROFILE,'trials':[],'snapshots':[],'collection':[],'diagnostic_codes':[],'fixture':{'profile':PROFILE},
            'producer_authenticated':False,'principal_identity_verified':False,'whole_scope_complete':False}
        readers={};replies={}
        def read_records(stage):
            for role in ('gateway','engine'):
                row={'stage':stage,'role':role,'collected':False,'file_bytes_sha256':None,'file_bytes':None,'owner_binding_verified':False}
                try:
                    if not start<=utcnow()<=end:raise ValueError
                    # Reuse all four selected identities around each role read.
                    ctx.cprobe.verify_owned_generations();reader=readers[role]
                    raw,provenance=reader.read_record(ctx.target)
                    packet=validate_record(strict_json(raw,limit=MAX_BYTES),role=role,environment_ref=ctx.env.ref().model_dump(mode='json'),
                        target_sha256=values['forwarded_target_sha256'],run_sha256=sha256_hex(ctx.cprobe.binding['run_id'].encode()),
                        session=values['forwarded_session'],source_sha256=values['forwarded_'+role+'_source_sha256'],
                        policy_sha256=values['forwarded_identity_policy_sha256'],header_contract=ctx._forwarded_header,forbidden_values=ctx._forwarded_secrets)
                    ctx.cprobe.verify_owned_generations()
                    if provenance.get('owner_binding_verified') is not True or not start<=utcnow()<=end:raise ValueError
                    row.update(collected=True,file_bytes_sha256=provenance['capture_sha256'],file_bytes=provenance['bytes'],
                        file_identity=provenance['file_identity'],owner_binding_verified=True)
                    summary['snapshots'].append({'stage':stage,'role':role,'packet':packet})
                    if not packet['source_ended'] or packet['dropped_events']:summary['diagnostic_codes'].append('FORWARDED_IDENTITY_SOURCE_INCOMPLETE')
                except Exception:summary['diagnostic_codes'].append('FORWARDED_IDENTITY_RECORD_UNAVAILABLE')
                summary['collection'].append(row)
        try:
            for role in ('gateway','engine'):
                readers[role]=ForwardedIdentityReader(ctx.cprobe,ctx.target,values['forwarded_session'],role,
                    binary=self.cfg.get('kubectl_binary','kubectl'),duration=self.cfg.get('max_duration_seconds',120),runner=self.runner or capture_pipes)
            read_records('initial')
            for slot in SLOTS:
                if slot=='alternate' and not replies.get('normal-before',{}).get('normal_shape_verified'):continue
                rid='byul-req04-'+token+'-'+slot;claim=ctx._forwarded_claims[slot]
                body={'model':ctx.api_model,'prompt':'hello','max_tokens':1,'temperature':0,'stream':False}
                row={'case_id':'req04-'+slot,'request_id_sha256':sha256_hex(rid.encode()),'claim_sha256':sha256_hex(claim.encode()),
                    'field_kind':ctx._forwarded_header['field_kind'],'operation_sha256':sha256_hex(canonical_json({'method':'POST','path':'/v1/completions','body':body})),
                    'credential_sha256':sha256_hex(ctx.keys['allowed'].encode()),'attempted':False,'outcome':None,
                    'capture_complete':False,'normal_shape_verified':False,'binding_verified':False,
                    'started_at':None,'finished_at':None,'policy_window_verified':False}
                summary['trials'].append(row);replies[slot]=row
                try:
                    now=utcnow()
                    if not start<=now<=end:raise ValueError
                    row.update(attempted=True,started_at=now.isoformat())
                    response,=ctx.cprobe(EXTERNAL,[{'id':row['case_id'],'method':'POST','mode':'json','url':ctx.cprobe.gateway.geturl()+'/v1/completions',
                        'headers':{'Authorization':'Bearer '+ctx.keys['allowed'],'X-Request-Id':rid,ctx._forwarded_header['header_name']:claim},'body':body}],10)
                    row.update(outcome=response['outcome'],capture_complete=response['capture_complete'],binding_verified=True)
                    if response['outcome']==200 and response['capture_complete']:
                        v=strict_json(response['body'].encode(),limit=128*1024);choices=v.get('choices') if type(v) is dict else None
                        row['normal_shape_verified']=(type(v) is dict and v.get('model')==ctx.api_model and type(choices) is list and 1<=len(choices)<=8
                            and all(type(c) is dict and type(c.get('text')) is str for c in choices))
                    if slot!='alternate' and not row['normal_shape_verified']:summary['diagnostic_codes'].append('FORWARDED_IDENTITY_NORMAL_CONTROL_UNVERIFIED')
                except Exception:summary['diagnostic_codes'].append('FORWARDED_IDENTITY_PROBE_UNAVAILABLE')
                finally:
                    if row['attempted']:row['finished_at']=utcnow().isoformat()
                    row['policy_window_verified']=bool(row['started_at'] and start<=stamp(row['started_at'])<=stamp(row['finished_at'])<=end)
                    if row['attempted'] and not row['policy_window_verified']:summary['diagnostic_codes'].append('FORWARDED_IDENTITY_POLICY_WINDOW_UNVERIFIED')
                read_records(slot)
        except Exception:summary['diagnostic_codes'].append('FORWARDED_IDENTITY_PREFLIGHT_UNAVAILABLE')
        projected=correlate(summary['snapshots'],summary['trials']);summary['projection']=projected
        summary['transport']=ctx.cprobe.report();summary['record_readers']={role:r.report() for role,r in readers.items()}
        ctx._forwarded_cleanup=list(summary['transport']['cleanup_errors'])
        for reader in readers.values():
            if reader.report().get('parent_cleanup_unverified'):ctx._forwarded_cleanup.append('FORWARDED_IDENTITY_RECORD_PARENT_CLEANUP_UNVERIFIED')
        ctx._forwarded_gap=bool(summary['diagnostic_codes'] or summary['transport']['collection_gap'] or ctx._forwarded_cleanup)
        data={'forwarded_trials':summary['trials'],'forwarded_records':projected['records'],'forwarded_matches':projected['matches'],
            'forwarded_missing':projected['missing'],'forwarded_conflict_candidates':projected['conflict_candidates'],'forwarded_collection':summary['collection'],
            'forwarded_producer_authenticated':False,'forwarded_principal_identity_verified':False,'forwarded_scope_complete':False}
        return {k:{'value':v,'collected':True} for k,v in data.items()}, {'attempted':bool(replies.get('normal-before',{}).get('attempted')),
            'succeeded':None,'detail':'HTTP normal shape and declared normalization/consumption claims; actual trusted principal/authorization unverified.'},[],summary

    def _finish(self, ctx):
        return super()._finish(ctx).finish_collection(DataOrigin.EXAMPLE, ctx._forwarded_gap, ctx._forwarded_cleanup)
