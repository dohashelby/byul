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
