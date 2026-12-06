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


class NativeResponseContentExecutor(ObservedResponseContentExecutor):
    version='0.3.0+sglang-selected-native-response'

    def __init__(self,config,*,collect_native,runner=None,environ=None):
        if not callable(collect_native):raise ValueError('C_RESPONSE_NATIVE_BOUNDED_COLLECTOR_REQUIRED')
        super().__init__(config,runner=runner,environ=environ);self.collect_native=collect_native

    def run(self,check,env,values,adapter,workdir):
        prepared=self.prepare(check,env,values)[3]
        draft=super().run(check,env,values,adapter,workdir)
        state='NATIVE_ORIGINAL_UNAVAILABLE_OR_INVALID';cases=[]
        try:
            raw=self.collect_native(prepared)
            if type(raw) is not bytes or len(raw)>512*1024:raise ValueError
            wire=[a for a in draft.artifacts if a.name==WIRE]
            if len(wire)!=1:raise ValueError
            with wire[0].path.open('rb') as stream:packet=strict_json(stream.read(256*1024+1),limit=256*1024)
            review=review_native_response_recording(raw,prepared=prepared,wire_packet=packet);cases=review['cases']
            attach_native_response_original(draft,raw,workdir)
            required={(r['target'],r['case']) for r in packet['rows'] if r['outcome']==200}
            complete=(len(cases)==len(prepared['cases']) and not review['gaps'] and all(
                c['native_handler_conversion_builder_complete'] for c in cases if (c['target'],c['case']) in required))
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
