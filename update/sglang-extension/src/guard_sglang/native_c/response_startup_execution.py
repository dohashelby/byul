"""Opt-in startup-required native executor and unchanged Guard graph review."""
import os
from pathlib import Path
from guard.executors.base import DraftArtifact
from guard.executors.http_common import incomplete_artifact_capture
from guard.models import canonical_json
from guard.runtime.bounded import strict_json
from .response_native_execution import NativeResponseContentExecutor
from .response_native_review import review_native_response_report,ARTIFACT as NATIVE
from .response_option_review import review_native_option_application
from .response_wire import ARTIFACT as WIRE
from .response_startup import StartupCollector,correlate_startup_native,review_startup_original,ARTIFACT,ARMED_ARTIFACT
from .field_originals import _original,_report_graph,_reader_for_report

REQUEST='sglang-response-native-startup-request.json'


def native_response_executor(config,*,collect_native,runner=None,environ=None):
    """Existing SGLang live capability selects the additional strict variant.

    JSON/config labels cannot supply a StartupCollector or producer authority.
    An unchanged legacy callable keeps the original native-required executor.
    """
    cls=StartupNativeResponseContentExecutor if type(collect_native) is StartupCollector else NativeResponseContentExecutor
    return cls(config,collect_native=collect_native,runner=runner,environ=environ)


class StartupNativeResponseContentExecutor(NativeResponseContentExecutor):
    version='0.3.0+sglang-selected-native-startup'
    def __init__(self,config,*,collect_native,runner=None,environ=None):
        if type(collect_native) is not StartupCollector:raise ValueError('C_RESPONSE_STARTUP_LIVE_COLLECTOR_REQUIRED')
        super().__init__(config,collect_native=collect_native,runner=runner,environ=environ)
    def run(self,check,env,values,adapter,workdir):
        draft=super().run(check,env,values,adapter,workdir);collector=self.collect_native
        try:
            review_startup_original(collector.startup_original,request=collector.request)
            if collector.native_original is None:raise ValueError('not_collected')
            correlate_startup_native(collector.startup_original,collector.native_original,request=collector.request,
                armed_raw=collector.armed_original,prepared=collector.prepared)
            for name,raw in [(ARTIFACT,collector.startup_original),(ARMED_ARTIFACT,collector.armed_original),(REQUEST,canonical_json(collector.request))]:
                if any(a.name==name for a in draft.artifacts):raise ValueError('original_exists')
                path=Path(workdir)/name
                if any(p.is_symlink() for p in (path,*path.parents)):raise ValueError('path_changed')
                out=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,'O_NOFOLLOW',0)|getattr(os,'O_BINARY',0),0o600)
                with os.fdopen(out,'wb') as stream:stream.write(raw);stream.flush();os.fsync(stream.fileno())
                draft.artifacts.append(DraftArtifact(name=name,path=path,collector='sglang-native-startup-original/1'))
        except Exception:
            draft=incomplete_artifact_capture(draft)
            draft.abort_reason=(draft.abort_reason+'; ' if draft.abort_reason else '')+'SGLANG_RESPONSE_STARTUP_COLLECTION_INCOMPLETE'
        return draft


def review_startup_native_response_report(store,report_ref,evidence_ref):
    review=review_native_response_report(store,report_ref,evidence_ref)
    report,plan,_=_report_graph(store,report_ref);evd=_reader_for_report(store,report,plan,evidence_ref)
    startup,a=_original(store,evd,ARTIFACT,128*1024);request,_=_original(store,evd,REQUEST,128*1024);native,_=_original(store,evd,NATIVE,512*1024)
    armed,_=_original(store,evd,ARMED_ARTIFACT,128*1024);prepared,_=_original(store,evd,'sglang-response-case-inputs.json',256*1024)
    cases = strict_json(prepared, limit=256*1024)
    correlation = correlate_startup_native(startup, native, request=strict_json(request, limit=128*1024),
                                           armed_raw=armed, prepared=cases)
    wire, _ = _original(store, evd, WIRE, 256*1024)
    from .response_gateway_headers import evidence_headers
    header_links=evidence_headers(store,evd,prepared=cases,wire_packet=strict_json(wire,limit=256*1024))
    options = review_native_option_application(native, prepared=cases, wire_packet=strict_json(wire, limit=256*1024),header_links=header_links)
    return {**review,'schema':'guard-sglang-response-native-startup-report-supplement/1',
        'startup_original':{'name':a.name,'sha256':a.sha256},'startup_correlation':correlation,
        'option_application_review':options,
        'actual_native_consumption_qualified':False,'whole_check_verified':False}


def recipe_files():
    from .response_startup import recipe_files as startup
    from .response_native_execution import recipe_files as execution
    return startup()|execution()|{Path(__file__)}
