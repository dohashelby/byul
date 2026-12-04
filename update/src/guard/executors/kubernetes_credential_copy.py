"""PLT12 read-only declared copy records through the existing OBS01 boundary.

No credential contents, copy mutation, issuer call or reuse request is made.
Collection is separate from actual copy membership, treatment and enforcement.
"""
import os,stat
from guard.collectors.file import load_bounded_json
from guard.models import canonical_json,sha256_hex,utcnow
from guard.runtime.bounded import capture_pipes,strict_json
from guard.runtime.kubernetes_http import KubernetesBindingError,KubernetesHTTP,REQUEST_BINDING_PROFILE,REQUIRED_EVENT_PROFILE
from .base import record_origin_ceiling
from .http_common import Ctx,HttpCheckExecutor
from .kubernetes_observation import RequiredEventReader, _read_snapshot_target
from .owned_capture import MAX_BYTES
from . import credential_copy_contract as contract
from . import sglang_copy_mount

SNAPSHOT_OPTION='copy_record_snapshot_only'
SNAPSHOT_VERSION='0.2.1+copy-record-snapshot'
_PUBLIC='copy_public_originals'
_PUBLIC_PIN='copy_public_originals_sha256'
_PUBLIC_SOURCE='copy_public_marker_source_sha256'


def load_inventory(path,expected_hash,expected_policy):
    selected=os.lstat(path)
    if not stat.S_ISREG(selected.st_mode):raise ValueError('COPY_INVENTORY_FILE_UNAVAILABLE')
    fd=os.open(path,os.O_RDONLY|getattr(os,'O_NOFOLLOW',0)|getattr(os,'O_NONBLOCK',0)|getattr(os,'O_BINARY',0))
    try:
        before=os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or not 0<before.st_size<=MAX_BYTES:raise ValueError('COPY_INVENTORY_FILE_UNAVAILABLE')
        with os.fdopen(fd,'rb',closefd=False) as stream:raw=stream.read(MAX_BYTES+1)
        after=os.fstat(fd);current=os.lstat(path);identity=lambda v:(v.st_dev,v.st_ino,v.st_mode,v.st_size,v.st_mtime_ns)
        if (len(raw)!=before.st_size or len({identity(v) for v in (selected,before,after,current)})!=1
                or before.st_ctime_ns!=after.st_ctime_ns or selected.st_ctime_ns!=current.st_ctime_ns
                or sha256_hex(raw)!=expected_hash):raise ValueError('COPY_INVENTORY_FILE_UNAVAILABLE')
        return contract.validate_inventory(strict_json(raw,limit=MAX_BYTES),expected_policy_sha256=expected_policy)
    finally:os.close(fd)


class KubernetesCredentialCopyRecordExecutor(HttpCheckExecutor):
    name='required_event_record';version='0.2.0';requires_roles=False;requires_route_scope=False;functional_via='engine'

    def __init__(self,cfg,*,runner=None,environ=None,expected_target_sha256=None):
        super().__init__(cfg,environ=environ);self.runner=runner;self.expected_target=expected_target_sha256
        if self.cfg.get(SNAPSHOT_OPTION) is True:self.version=SNAPSHOT_VERSION

    def validate_policy(self,check,values):
        if check.id!='PLT-12' or getattr(check,'collection_profile',None)!=contract.PROFILE:raise ValueError('COPY_PROFILE_UNSUPPORTED')
        contract.normalize_policy(values)
        if SNAPSHOT_OPTION in self.cfg:
            if (self.cfg[SNAPSHOT_OPTION] is not True
                    or set(self.cfg)-{'target','copy_inventory','kubectl_binary','max_duration_seconds',SNAPSHOT_OPTION,
                                     _PUBLIC,_PUBLIC_PIN,_PUBLIC_SOURCE}):
                raise ValueError('COPY_RECORD_SNAPSHOT_CONFIGURATION_INVALID')
            present={key for key in (_PUBLIC,_PUBLIC_PIN,_PUBLIC_SOURCE) if key in self.cfg}
            if present and (len(present)!=3 or type(self.cfg[_PUBLIC]) is not str or not self.cfg[_PUBLIC]
                    or not contract.fingerprint(self.cfg[_PUBLIC_PIN]) or not contract.fingerprint(self.cfg[_PUBLIC_SOURCE])):
                raise ValueError('COPY_PUBLIC_ORIGINAL_CONFIGURATION_INVALID')
            business={key:values[key] for key in ('copy_max_record_delay_ms',contract.DECISION_KEY) if key in values}
            if not business.get(contract.DECISION_KEY) or sha256_hex(canonical_json(business))!=values['copy_policy_sha256']:
                raise ValueError('COPY_RECORD_SNAPSHOT_POLICY_UNVERIFIED')
            inventory = self._bound_inventory(values)
            if values['copy_record_source_sha256'] == sglang_copy_mount.SOURCE_SHA256:
                sglang_copy_mount.declaration(inventory)
            return inventory

    def _bound_inventory(self, values):
        try:
            inventory = load_inventory(self.cfg['copy_inventory'], values['copy_inventory_sha256'], values['copy_policy_sha256'])
            if contract.DECISION_KEY in values and contract.treatments(inventory) != values[contract.DECISION_KEY]:
                raise ValueError
        except (KeyError, TypeError, ValueError, OSError):
            raise ValueError('COPY_CONFIGURATION_INVALID') from None
        return inventory

    def _validate_target(self, target, values, snapshot_only, *, expected_target_sha256=None):
        target_hash = sha256_hex(canonical_json(target))
        pins = [pin for pin in (self.expected_target, expected_target_sha256) if pin is not None]
        if (target.get('lab') is not (not snapshot_only) or target_hash != values['copy_target_sha256']
                or snapshot_only and not pins or any(pin != target_hash for pin in pins)):
            raise ValueError

    def _transport(self, target, env, profile):
        return KubernetesHTTP(target, env, duration=self.cfg.get('max_duration_seconds', 120),
                              binary=self.cfg.get('kubectl_binary', 'kubectl'), runner=self.runner, profile=profile)

    def prepared_copy_record_snapshot(self, check, env, values, *, expected_target_sha256=None):
        """Validate the saved copy declaration without opening the owned event file."""
        from .run_binding import stages_for

        if (self.cfg.get(SNAPSHOT_OPTION) is not True or check.executor != self.name
                or stages_for(check) != (1, 2, 3, 4)):
            raise ValueError('COPY_RECORD_SNAPSHOT_CONFIGURATION_INVALID')
        self.validate_policy(check, values)
        try:
            if env.ref().sha256 != values['copy_environment_sha256']:
                raise ValueError
            target = _read_snapshot_target(self.cfg['target'])
            self._validate_target(target, values, True, expected_target_sha256=expected_target_sha256)
        except (KeyError, TypeError, ValueError, OSError, RuntimeError):
            raise ValueError('COPY_CONFIGURATION_INVALID') from None
        try:
            self._transport(target, env, REQUEST_BINDING_PROFILE)
        except KubernetesBindingError as error:
            raise ValueError(str(error)) from None
        except OverflowError:
            raise ValueError('COPY_CONFIGURATION_INVALID') from None

    def run(self,check,env,policy_values,adapter,workdir):
        inventory = self.validate_policy(check,policy_values)
        snapshot_only=self.cfg.get(SNAPSHOT_OPTION) is True
        try:
            if set(self.cfg)-{'target','copy_inventory','kubectl_binary','max_duration_seconds',SNAPSHOT_OPTION,
                    _PUBLIC,_PUBLIC_PIN,_PUBLIC_SOURCE} or adapter is None:raise ValueError
            if _PUBLIC in self.cfg and not snapshot_only:raise ValueError
            start,end=contract.normalize_policy(policy_values)
            if env.ref().sha256!=policy_values['copy_environment_sha256'] or not start<=utcnow()<=end:raise ValueError
            if snapshot_only:
                target = _read_snapshot_target(self.cfg['target'])
            else:
                target = load_bounded_json(self.cfg['target'])
            self._validate_target(target, policy_values, snapshot_only)
            if inventory is None:
                inventory = self._bound_inventory(policy_values)
        except (KeyError,TypeError,ValueError,OSError,RuntimeError):raise ValueError('COPY_CONFIGURATION_INVALID') from None
        profile=REQUEST_BINDING_PROFILE if snapshot_only else REQUIRED_EVENT_PROFILE
        transport = self._transport(target, env, profile)
        ctx=Ctx(check=check,env=env,adapter=adapter,target=target,policy_values=policy_values,timeout=10,
            allow_mutating=False,keys={},secrets=[],cprobe=transport,workdir=workdir,started=utcnow())
        ctx._copy_inventory=inventory;ctx._copy_snapshot_only=snapshot_only
        if snapshot_only:ctx.http_probe_profile=profile
        return self._finish(ctx)

    def collect(self,ctx):
        values=ctx.policy_values;start,end=contract.normalize_policy(values);reader=None;snapshots=[];collection=[];diagnostics=[]
        snapshot_only=getattr(ctx,'_copy_snapshot_only',False)
        native_mount = snapshot_only and values['copy_record_source_sha256'] == sglang_copy_mount.SOURCE_SHA256
        def collect_stage(stage):
            row={'stage':stage,'collected':False,'file_bytes_sha256':None,'file_bytes':None,'owner_binding_verified':False,'collected_at':utcnow().isoformat()}
            try:
                if not start<=utcnow()<=end:raise ValueError
                raw,provenance=reader.read_record(ctx.target)
                packet=contract.validate_record(strict_json(raw,limit=MAX_BYTES),environment_ref=ctx.env.ref().model_dump(mode='json'),
                    target_sha256=values['copy_target_sha256'],session=values['copy_record_session'],
                    source_sha256=values['copy_record_source_sha256'],inventory_sha256=values['copy_inventory_sha256'],policy_sha256=values['copy_policy_sha256'])
                if provenance.get('owner_binding_verified') is not True or not start<=utcnow()<=end:raise ValueError
                snapshot={'stage':stage,'collected':True,'packet':packet}
                if snapshot_only:
                    if not start<=contract.stamp(packet['recorded_at'])<=utcnow():raise ValueError
                row.update(collected=True,file_bytes_sha256=provenance['capture_sha256'],file_bytes=provenance['bytes'],
                    owner_binding_verified=provenance.get('owner_binding_verified') is True)
                snapshots.append(snapshot)
            except Exception:diagnostics.append('COPY_RECORD_UNAVAILABLE')
            collection.append(row)
        if native_mount:
            try:
                snapshot, observation = sglang_copy_mount.collect(ctx.cprobe, ctx.env, values, ctx._copy_inventory)
                snapshots.append(snapshot)
                collection.append(observation)
            except (KeyError, OSError, RuntimeError, TypeError, ValueError):
                diagnostics.append('SGLANG_COPY_MOUNT_METADATA_UNAVAILABLE')
                collection.append({'stage': sglang_copy_mount.STAGE, 'collected': False})
        else:
            try:
                reader=RequiredEventReader(ctx.cprobe,ctx.target,values['copy_record_session'],
                    binary=self.cfg.get('kubectl_binary','kubectl'),duration=self.cfg.get('max_duration_seconds',120),
                    runner=self.runner or capture_pipes,snapshot_only=snapshot_only)
                if snapshot_only:
                    collect_stage('snapshot')
                else:
                    reader.snapshot();collect_stage('before');reader.snapshot();collect_stage('after');reader.snapshot()
            except Exception:diagnostics.append('COPY_PREFLIGHT_OR_GENERATION_UNAVAILABLE')
        projected=contract.project(ctx._copy_inventory,snapshots,values,inventory_only=snapshot_only)
        if snapshot_only:
            # Continuity describes the original file. Retain only the selected
            # claims, with their original sequence numbers, in evidence.
            for snapshot in snapshots:
                packet = snapshot['packet']
                source_events = packet['events']
                snapshot.update(packet={**packet,'events':contract.inventory_claims(source_events)},
                                event_scope='copy-inventory-claims-only',source_event_count=len(source_events))
        report=None;transport=None;cleanup=[]
        try:transport=ctx.cprobe.report();cleanup.extend(transport.get('cleanup_errors',[]))
        except Exception:diagnostics.append('COPY_TRANSPORT_REPORT_UNAVAILABLE')
        if reader is not None:
            try:
                report=reader.report()
                if reader.gap:diagnostics.append('COPY_FILE_COLLECTION_GAP')
                if reader._parent_cleanup_failures:cleanup.append('COPY_RECORD_PARENT_CLEANUP_UNVERIFIED')
            except Exception:diagnostics.append('COPY_READER_REPORT_UNAVAILABLE')
        semantic='actual_copy_membership_treatment_reuse_and_authority_unverified'
        ctx._copy_gap=bool(diagnostics or projected['conflicts'] or len(snapshots)!=(1 if snapshot_only else 2)
            or not snapshot_only and any(code!=semantic for code in projected['missing']))
        ctx._copy_cleanup=cleanup
        summary={'profile':contract.PROFILE,'inventory':ctx._copy_inventory,'snapshots':snapshots,'collection':collection,
            'projection':projected,'reader':report,'transport':transport,'diagnostic_codes':sorted(set(diagnostics)),
            'fixture':{'profile':contract.PROFILE},'producer_authenticated':False,'actual_copy_membership_verified':False,
            'actual_treatment_verified':False,'reuse_enforcer_verified':False,'issuer_verified':False,'whole_scope_complete':False}
        observations={'copy_inventory_declarations':ctx._copy_inventory['copies'],'copy_record_snapshots':snapshots,
            'copy_event_declarations':projected['events'],'copy_treatment_candidates':projected['treatment_candidates'],
            'copy_reuse_candidates':projected['reuse_candidates'],'copy_issuer_declarations':projected['issuer_declarations'],
            'copy_missing':projected['missing'],'copy_conflicts':projected['conflicts'],'copy_collection':collection,
            'copy_records_collected':bool(snapshots),'copy_producer_authenticated':False,'copy_membership_verified':False,
            'copy_treatment_verified':False,'copy_reuse_enforcer_verified':False,'copy_issuer_verified':False,'copy_scope_complete':False}
        normal={'attempted':False,'succeeded':None,'detail':'Read-only declarations; actual copy membership/treatment/reuse and normal credential control are independently unverified.'}
        challenges=[{'step':step,'attempted':False,'observations':{'copy_scope_complete':False}} for step in ctx.check.challenge_steps]
        output={key:{'value':value,'collected':True} for key,value in observations.items()}
        if snapshot_only:
            summary[SNAPSHOT_OPTION]=True
            summary['fixture']['scope'] = (sglang_copy_mount.STAGE if native_mount else 'one-owned-copy-inventory-record-snapshot')
            for key in ('copy_treatment_candidates','copy_reuse_candidates','copy_issuer_declarations'):
                output[key]={'value':None,'collected':False}
            if not snapshots:
                for key in ('copy_record_snapshots','copy_event_declarations'):
                    output[key]={'value':None,'collected':False}
        if _PUBLIC in self.cfg:
            try:
                from guard.adapters.engine_provider import get_provider
                reader=get_provider(ctx.env.engine.name).evidence_contract('copy_public_marker_originals',ctx.env)
                if not callable(reader):raise ValueError('COPY_PUBLIC_ORIGINAL_READER_UNAVAILABLE')
                public=reader(self.cfg[_PUBLIC],self.cfg[_PUBLIC_PIN],env=ctx.env,values=values,
                    inventory=ctx._copy_inventory,target_sha256=values['copy_target_sha256'],
                    marker_source_sha256=self.cfg[_PUBLIC_SOURCE])
                summary['public_marker_originals']=public
                output['copy_collection']={'value':[*collection,public['collection_row']],'collected':True}
                output['copy_missing']={'value':sorted(set(projected['missing'])|set(public['gaps'])),'collected':True}
            except (KeyError,TypeError,ValueError,OSError):
                summary['public_marker_originals']=None
                summary['diagnostic_codes']=sorted(set(summary['diagnostic_codes'])|{'COPY_PUBLIC_ORIGINALS_UNVERIFIED'})
                ctx._copy_gap=True
        return output,normal,challenges,summary

    def _finish(self, ctx):
        draft = super()._finish(ctx)
        if _PUBLIC in self.cfg:
            draft.config.update({_PUBLIC_PIN:self.cfg[_PUBLIC_PIN],_PUBLIC_SOURCE:self.cfg[_PUBLIC_SOURCE]})
        ceiling = record_origin_ceiling(ctx.env.data_origin, local_example=self.runner is not None or ctx.target['lab'])
        incomplete = bool(ctx._copy_gap or ctx._copy_cleanup)
        if incomplete and getattr(ctx, '_copy_snapshot_only', False):
            draft.abort_reason = draft.abort_reason or 'COPY_RECORD_SNAPSHOT_INCOMPLETE'
        return draft.finish_collection(ceiling, incomplete, ctx._copy_cleanup)
