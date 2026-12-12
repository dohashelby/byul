"""Current exact ScheduleBatch rows -> private native request membership.

No reqs()/property/engine method is called for observation. The actual supported
orchestrator stores a C weakref.ReferenceType; read that reference only. Neither
source metadata nor a local HMAC authenticates a target/channel/actor by itself.
"""
import json
from pathlib import Path
import sys
import types
import weakref

from .sglang_reuse_a_input_path_sensor import SglangReuseANativeMembership,SglangReuseANativeMembershipCohort
from .sglang_reuse_a_input_path_sensor import fingerprint as native_fingerprint
from .sglang_reuse_a_recording_context import _context
from .sglang_reuse_a_sampling_worker import SglangReuseASamplingRowBinding
from .sglang_reuse_a_send_wait import canonical_json,sha256_hex,_hash

CATALOG_SHA256='a8aa7cc15f6816ee3af330b3213da6f19e17044e72b3de7f1dd2ae5dafb4683f'
BATCH='sglang.srt.managers.schedule_batch'
PARAMS='sglang.srt.sampling.sampling_params'
INFO='sglang.srt.sampling.sampling_batch_info'
ORCHESTRATOR='sglang.srt.sampling.penaltylib.orchestrator'
MINIMUM='sglang.srt.sampling.penaltylib.min_new_tokens'


def binding_source_release(version):
    raw=Path(__file__).with_name('assets').joinpath('sglang_reuse_a_sampling_binding_sources.json').read_bytes()
    if sha256_hex(raw)!=CATALOG_SHA256:raise ValueError('SGLANG_SAMPLING_BINDING_CATALOG_CHANGED')
    rows=[r for r in json.loads(raw)['releases'] if r['version']==version]
    if len(rows)!=1:raise ValueError('SGLANG_SAMPLING_BINDING_VERSION_UNSUPPORTED')
    return rows[0]


class SglangReuseASamplingBindingProvider:
    """Inside the actual source-checked worker; never a JSON authority loader.

    source_modules is the existing private checked-loader observer's live
    modules table. fields/context_provider are the already checked
    immutable private helpers, and membership is the exact active native source
    witness used by the tokenizer/scheduler/worker collector.
    """
    def __init__(self,version,*,source_modules,membership,fields,context_provider,source_receipt_sha256):
        self.release=binding_source_release(version)
        if (type(source_modules) is not dict or type(membership) not in
                (SglangReuseANativeMembership,SglangReuseANativeMembershipCohort)
                or not all(callable(v) for v in (fields,context_provider))
                or not _hash(source_receipt_sha256)):
            raise ValueError('SGLANG_SAMPLING_BINDING_DEPENDENCY_INVALID')
        self.modules=source_modules;self.member=membership;self.fields=fields
        self.context=context_provider;self.receipt=source_receipt_sha256

    def _export(self,module,name):
        pin=self.release['modules'].get(module);info=self.modules.get(module);loaded=sys.modules.get(module)
        if (pin is None or type(info) is not dict or info.get('source_sha256')!=pin['sha256']
                or not _hash(info.get('code_sha256')) or type(loaded) is not types.ModuleType):return None
        candidate=vars(loaded).get(name)
        return candidate if type(candidate) is type else None

    def selected_sampling_params(self,site,frame,row):
        """Recheck the exact selected Req before reading any seed primitive.

        A row index alone is insufficient after a batch/list change. Hold the
        actual checked Req/params references and compare its live witness,
        source receipt, scope, native HMAC and current worker context first.
        No unknown row's sampling value or request property is evaluated.
        """
        try:
            if (type(row) is not SglangReuseASamplingRowBinding or site.version!=self.release['version']
                    or site.point!='SamplingBatchInfo.from_schedule_batch' or frame.f_code is not site.code
                    or site.module!=INFO or site.source_sha256!=self.release['modules'][INFO]['sha256']
                    or row.source_receipt_sha256!=self.receipt or type(row.row_index) is not int
                    or not 0<=row.row_index<64 or any(not _hash(getattr(row,k)) for k in
                        ('scope_sha256','native_request_hmac_sha256','membership_record_sha256'))):return None
            context=self.context()
            if not _context(context) or row.context_sha256!=sha256_hex(canonical_json(context)):return None
            if frame.f_locals.get('cls') is not self._export(INFO,'SamplingBatchInfo'):return None
            batch=frame.f_locals.get('batch')
            if type(batch) is not self._export(BATCH,'ScheduleBatch'):return None
            reqs=self.fields(batch).get('reqs')
            if (type(reqs) is not list or not 0<len(reqs)<=4096 or row.row_index>=len(reqs)
                    or frame.f_locals.get('reqs') is not reqs):return None
            req=reqs[row.row_index]
            if type(req) is not self._export(BATCH,'Req'):return None
            data=self.fields(req);rid=data.get('rid')
            if type(rid) is not str or not 0<len(rid)<=512:return None
            witness=self.member.witness(rid,context)
            if (type(witness) is not dict or set(witness)!={'scope_sha256','record_sha256','producer_authenticated'}
                    or witness['scope_sha256']!=row.scope_sha256 or witness['record_sha256']!=row.membership_record_sha256
                    or witness['producer_authenticated'] is not False):return None
            selected=(self.member if type(self.member) is SglangReuseANativeMembership
                      else self.member.by_scope.get(row.scope_sha256))
            if (type(selected) is not SglangReuseANativeMembership
                    or native_fingerprint(selected.key,'native-request',rid)!=row.native_request_hmac_sha256):return None
            params=data.get('sampling_params')
            return params if type(params) is self._export(PARAMS,'SamplingParams') else None
        except Exception:
            return None

    def __call__(self,site,frame):
        try:
            if site.version!=self.release['version'] or frame.f_code is not site.code:return ()
            context=self.context()
            if not _context(context):return ()
            if site.point=='SamplingBatchInfo.from_schedule_batch':
                if frame.f_locals.get('cls') is not self._export(INFO,'SamplingBatchInfo'):return ()
                batch=frame.f_locals.get('batch')
            elif site.point=='ScheduleBatch.prepare_for_extend':
                batch=frame.f_locals.get('self')
            elif site.point=='resolve_forward_inputs':
                batch=frame.f_locals.get('batch')
            elif site.point in {'BatchedMinNewTokensPenalizer._prepare','BatchedMinNewTokensPenalizer._apply'}:
                owner=frame.f_locals.get('self')
                if type(owner) is not self._export(MINIMUM,'BatchedMinNewTokensPenalizer'):return ()
                orchestrator=self.fields(owner).get('orchestrator')
                if type(orchestrator) is not self._export(ORCHESTRATOR,'BatchedPenalizerOrchestrator'):return ()
                reference=self.fields(orchestrator).get('_batch_ref')
                if type(reference) is not weakref.ReferenceType:return ()
                batch=reference()
            elif site.point=='Sampler.forward':
                info=frame.f_locals.get('sampling_info')
                if type(info) is not self._export(INFO,'SamplingBatchInfo'):return ()
                orchestrator=self.fields(info).get('penalizer_orchestrator')
                if type(orchestrator) is not self._export(ORCHESTRATOR,'BatchedPenalizerOrchestrator'):return ()
                reference=self.fields(orchestrator).get('_batch_ref')
                if type(reference) is not weakref.ReferenceType:return ()
                batch=reference()
            else:return ()
            if type(batch) is not self._export(BATCH,'ScheduleBatch'):return ()
            reqs=self.fields(batch).get('reqs')
            if type(reqs) is not list or not 0<len(reqs)<=4096:return ()
            rows=[];seen=set()
            for index,req in enumerate(reqs):
                if index>=64:break
                if type(req) is not self._export(BATCH,'Req'):continue
                data=self.fields(req);rid=data.get('rid')
                if (type(rid) is not str or not 0<len(rid)<=512
                        or type(data.get('sampling_params')) is not self._export(PARAMS,'SamplingParams')):continue
                witness=self.member.witness(rid,context)
                if type(witness) is not dict:continue
                if (set(witness)!={'scope_sha256','record_sha256','producer_authenticated'}
                        or not _hash(witness['scope_sha256']) or not _hash(witness['record_sha256'])
                        or witness['producer_authenticated'] is not False):continue
                selected=self.member if type(self.member) is SglangReuseANativeMembership else self.member.by_scope.get(witness['scope_sha256'])
                if type(selected) is not SglangReuseANativeMembership:continue
                # Same reviewed input-path domain as the actual witness. The
                # identity helper's similarly named domain is a different ABI.
                # No key leaves this already private target process.
                native=native_fingerprint(selected.key,'native-request',rid)
                if not _hash(native):continue
                if native in seen:return ()
                seen.add(native)
                rows.append(SglangReuseASamplingRowBinding(witness['scope_sha256'],native,
                    witness['record_sha256'],self.receipt,sha256_hex(canonical_json(context)),index))
            return tuple(rows)
        except Exception:
            return ()

    def stop_comparison_binding(self,site,frame,*,empty=False):
        """Same real Req witness first; no output/tail/token arrays are read."""
        try:
            if (site.version!=self.release['version'] or site.point!='Req._check_str_based_finish'
                    or site.module!=BATCH or frame.f_code is not site.code
                    or site.source_sha256!=self.release['modules'][BATCH]['sha256']):return None
            context=self.context()
            if not _context(context):return None
            req=frame.f_locals.get('self')
            if type(req) is not self._export(BATCH,'Req'):return None
            data=self.fields(req);rid=data.get('rid')
            if type(rid) is not str or not 0<len(rid)<=512:return None
            witness=self.member.witness(rid,context)
            if (type(witness) is not dict or set(witness)!={'scope_sha256','record_sha256','producer_authenticated'}
                    or any(not _hash(witness[k]) for k in ('scope_sha256','record_sha256'))
                    or witness['producer_authenticated'] is not False):return None
            selected=self.member if type(self.member) is SglangReuseANativeMembership else self.member.by_scope.get(witness['scope_sha256'])
            if type(selected) is not SglangReuseANativeMembership:return None
            params=data.get('sampling_params')
            if type(params) is not self._export(PARAMS,'SamplingParams'):return None
            if empty:
                # Actual private Req membership precedes every container read.
                # Inspect only lengths of exact built-in lists, never contents.
                values=self.fields(params);stops=values.get('stop_strs');regex=values.get('stop_regex_strs')
                if type(stops) is not list or type(regex) is not list or len(stops)!=0 or len(regex)!=0:return None
                native=native_fingerprint(selected.key,'native-request',rid)
                if not _hash(native):return None
                return dict(scope_sha256=witness['scope_sha256'],native_request_hmac_sha256=native,
                    membership_record_sha256=witness['record_sha256'],source_receipt_sha256=self.receipt,
                    context_sha256=sha256_hex(canonical_json(context)),stop_count=0,regex_count=0)
            # Reading the checked requested stop scalar is permitted only after
            # the live witness. Never inspect decoded_text or tail_str.
            stop=frame.f_locals.get('stop_str');result=frame.f_locals.get('stop_str_in_tail')
            if type(result) is not bool:return None
            from .sglang_reuse_a_sampling_stop import stop_fingerprint
            digest=stop_fingerprint(selected.key,stop)
            native=native_fingerprint(selected.key,'native-request',rid)
            if not _hash(digest) or not _hash(native):return None
            return dict(scope_sha256=witness['scope_sha256'],native_request_hmac_sha256=native,
                membership_record_sha256=witness['record_sha256'],source_receipt_sha256=self.receipt,
                context_sha256=sha256_hex(canonical_json(context)),stop_value_hmac_sha256=digest,tail_comparison_result=result)
        except Exception:return None

    def seed_helper_rows(self,site,parent_frame,forward_site):
        """Finite original sampler parent -> actual forward info -> Req rows."""
        try:
            from .sglang_reuse_a_sampling_processing import processing_source_release,MODULE
            from .sglang_reuse_a_sampling_seed import PARENTS
            pin=processing_source_release(self.release['version']);info=self.modules.get(MODULE)
            loaded=sys.modules.get(MODULE)
            if (site.version!=self.release['version'] or site.module!=MODULE or site.source_sha256!=pin['sha256']
                    or type(info) is not dict or info.get('source_sha256')!=pin['sha256'] or not _hash(info.get('code_sha256'))
                    or type(loaded) is not types.ModuleType or forward_site.version!=site.version
                    or forward_site.module!=MODULE or forward_site.source_sha256!=pin['sha256'] or forward_site.point!='Sampler.forward'
                    or parent_frame.f_code not in {p.code for p in site.parents if p.point in PARENTS}):return None
            sampler=vars(loaded).get('Sampler')
            if type(sampler) is not type or type(parent_frame.f_locals.get('self')) is not sampler:return None
            selected=parent_frame.f_locals.get('sampling_info')
            if type(selected) is not self._export(INFO,'SamplingBatchInfo'):return None
            current=parent_frame.f_back
            for _ in range(8):
                if current is None:return None
                if current.f_code is forward_site.code:break
                current=current.f_back
            else:return None
            if (current.f_locals.get('self') is not parent_frame.f_locals.get('self')
                    or current.f_locals.get('sampling_info') is not selected):return None
            rows=self(forward_site,current)
            return (rows,selected) if rows else None
        except Exception:return None
