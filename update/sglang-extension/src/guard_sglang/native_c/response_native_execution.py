"""Explicit native-required SGLang variant of the unchanged C225 case runner.

The injected collector closes/reads the existing owned producer, not a sender.
Native absence or an ambiguous successful response aborts this selected variant
while preserving original observations; older C225 selection stays unchanged.
"""
from pathlib import Path
from guard.models import canonical_json,sha256_hex
from guard.executors.base import DraftArtifact
from guard.executors.http_common import incomplete_artifact_capture
from guard.runtime.bounded import strict_json
from .response_wire import ObservedResponseContentExecutor,ARTIFACT as WIRE
from .response_native_review import attach_native_response_original,review_native_response_recording
from .response_wire_report import review_response_wire_receipts


class NativeResponseContentExecutor(ObservedResponseContentExecutor):
    version='0.3.0+sglang-selected-native-response'

    def __init__(self,config,*,collect_native,runner=None,environ=None):
        if not callable(collect_native):raise ValueError('C_RESPONSE_NATIVE_BOUNDED_COLLECTOR_REQUIRED')
        super().__init__(config,runner=runner,environ=environ);self.collect_native=collect_native

    def run(self,check,env,values,adapter,workdir):
        prepared=self.prepare(check,env,values)[3]
        draft=super().run(check,env,values,adapter,workdir)
        from .response_gateway_headers import draft_headers,REQUIRED
        require_gateway=getattr(self,'_response_gateway_binding',None) is not None
        if require_gateway:
            selected_policy=self._response_gateway_binding.selection['policy']
            from .log_collection import prepare_log_outputs,publish_log_original
            path=prepare_log_outputs(workdir,[REQUIRED])[REQUIRED]
            publish_log_original(path,canonical_json({'schema':'guard-sglang-response-native-gateway-header-required/1',
                'preparation_sha256':sha256_hex(canonical_json(prepared)),'program_profile':'AUTH_REQUIRED',
                'environment':env.model_dump(mode='json'),'policy':selected_policy.model_dump(mode='json'),
                'producer_authenticated':False,'whole_check_verified':False}))
            draft.artifacts.append(DraftArtifact(name=REQUIRED,path=path,collector='sglang-response-native-header-mode/1'))
        state='NATIVE_ORIGINAL_UNAVAILABLE_OR_INVALID';cases=[]
        try:
            raw=self.collect_native(prepared)
            if type(raw) is not bytes or len(raw)>512*1024:raise ValueError
            wire=[a for a in draft.artifacts if a.name==WIRE]
            if len(wire)!=1:raise ValueError
            with wire[0].path.open('rb') as stream:packet=strict_json(stream.read(256*1024+1),limit=256*1024)
            if require_gateway:state='NATIVE_GATEWAY_HEADER_ORIGINALS_UNAVAILABLE_OR_INVALID'
            header_links=draft_headers(draft,prepared=prepared,wire_packet=packet,require_gateway=require_gateway)
            state='NATIVE_ORIGINAL_UNAVAILABLE_OR_INVALID'
            review=review_native_response_recording(raw,prepared=prepared,wire_packet=packet,
                header_links=header_links);cases=review['cases']
            attach_native_response_original(draft,raw,workdir)
            samples=[a for a in draft.artifacts if a.name=='response_samples.json']
            if len(samples)!=1:raise ValueError
            with samples[0].path.open('rb') as stream:sample=strict_json(stream.read(256*1024+1),limit=256*1024)['capture']
            wire_review=review_response_wire_receipts(packet,prepared=prepared,sample=sample)
            selected={(c['target'],c['case']) for c in prepared['cases']}
            actual=[(c['target'],c['case']) for c in cases]
            required={(r['target'],r['case']) for r in packet['rows'] if r['outcome']==200}
            if header_links is None:
                complete=(len(actual)==len(selected) and set(actual)==selected and not review['gaps']
                    and wire_review['wire_cases_correlated_to_original_samples'] and all(
                    c['native_handler_conversion_builder_complete'] for c in cases if (c['target'],c['case']) in required))
            else:
                rejected={(r['target'],r['case']) for r in packet['rows'] if r['outcome']==400}
                complete=(set(actual)==selected and len(actual)==len(selected) and not review['gaps']
                    and wire_review['wire_cases_correlated_to_original_samples']
                    and all(c['pair_state']=='UNIQUE_RETURNED_HEADER_AND_NATIVE_ID'
                        and c['native_handler_conversion_builder_complete']
                        for c in cases if (c['target'],c['case']) in required)
                    and all(c['pair_state']=='BOUNDED_PRE_ENGINE_REJECTION'
                        for c in cases if (c['target'],c['case']) in rejected)
                    and required|rejected==selected)
            state='NATIVE_TECHNICAL_CASES_CORRELATED' if complete else 'NATIVE_SAME_CASE_EVIDENCE_INCOMPLETE'
        except Exception:
            # Do not log arbitrary diagnostic/error text, substitute a native
            # producer, resend requests, or discard the original field evidence.
            pass
        if state!='NATIVE_TECHNICAL_CASES_CORRELATED':
            draft=incomplete_artifact_capture(draft)
            draft.abort_reason=(draft.abort_reason+'; ' if draft.abort_reason else '')+'SGLANG_RESPONSE_NATIVE_COLLECTION_INCOMPLETE'
        status={'schema':'guard-sglang-response-native-collection-status/1','preparation_sha256':sha256_hex(canonical_json(prepared)),
            'state':state,'cases':cases,'actual_actor_authority_verified':False,'independent_clock_verified':False,'whole_check_verified':False}
        path=Path(workdir)/'sglang-response-native-collection-status.json';path.write_bytes(canonical_json(status))
        draft.artifacts.append(DraftArtifact(name=path.name,path=path,collector=self.name+'/'+self.version))
        return draft


def recipe_files():
    from .response_native_review import recipe_files as parent
    from . import response_option_review, response_startup, response_startup_agent, response_startup_execution
    from .. import req13_launch, req13_mailbox_transport
    from ..native_b import process_observation

    return parent() | {Path(module.__file__) for module in (
        response_option_review, response_startup, response_startup_agent, response_startup_execution, req13_launch, req13_mailbox_transport, process_observation,
    )} | {Path(__file__)}
