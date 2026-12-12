"""Selected native option category/use/output correlation, never a new judge.

An internal conversion flag and final builder/output are different facts.
The unchanged original raw packet/event/wire reader runs before this join.
"""
from pathlib import Path
from guard.runtime.bounded import strict_json
from .response_native_review import review_native_response_recording,review_native_response_report,ARTIFACT
from .response_wire import ARTIFACT as WIRE
from .field_originals import _original,_report_graph,_reader_for_report


def _enabled(value,option,endpoint):
    return value in {'TRUE','SMALL_POSITIVE_INT'} or (option=='logprobs' and endpoint=='/v1/completions' and value=='ZERO')


def review_native_option_application(raw,*,prepared,wire_packet,header_links=None):
    original=review_native_response_recording(raw,prepared=prepared,wire_packet=wire_packet,header_links=header_links)
    packet=strict_json(raw,limit=512*1024);cases=[]
    for case,wire in zip(original['cases'],wire_packet['rows']):
        option=case['case'][7:] if case['case'].startswith('option:') else None
        stable=False;builder_enabled=False
        count_applicable=option=='logprobs' and prepared['endpoint']=='/v1/completions'
        count_correlated=False if count_applicable else None
        if option is not None and case['native_handler_conversion_builder_complete']:
            if header_links is None:
                key=(wire['request_fixture_sha256'],wire.get('probe_body_utf8_sha256'),wire.get('outcome'))
                matches=[r for r in packet['rows'] if (r['request_fixture_sha256'],r['probe_body_utf8_sha256'],r['status'])==key]
            else:
                # The strict parent has already validated the exact receipt,
                # case/attempt/status and unique native header ID. A delivery
                # boundary can legitimately change the body bytes; it cannot
                # substitute another native request or prove output exposure.
                link=next(r for r in header_links['rows'] if r['case']==wire['case'])
                matches=[r for r in packet['rows'] if r['request_header_sha256']==link['request_header_sha256']]
            if len(matches)!=1:raise ValueError('C_RESPONSE_OPTION_NATIVE_ROW_NOT_UNIQUE')
            events=matches[0]['events'];categories=[e['parsed_options'][option] for e in events]
            stable=bool(categories) and len(set(categories))==1
            builder=next(e for e in events if e['point']=='builder' and e['phase']=='RETURN')
            builder_enabled=_enabled(builder['parsed_options'][option],option,prepared['endpoint'])
            if count_applicable:
                # Both reviewed completion converters pass request.logprobs
                # to top_logprobs_num. Existing metadata stores categories,
                # so correlate those categories without claiming exact values.
                converted=next(e for e in events if e['point']=='convert' and e['phase']=='RETURN')
                requested=converted['parsed_options']['logprobs']
                count_correlated=(requested in {'ZERO','SMALL_POSITIVE_INT'}
                    and converted['internal_option_flags']['top_logprobs_num']==requested)
        combined=bool(stable and builder_enabled and case['scoped_internal_option_application_observed']
            and case['native_option_output_field_observed'] and case['wire_option_field_effect_observed']
            and (not count_applicable or count_correlated))
        cases.append({**case,'parsed_option_category_stable_across_native_boundaries':stable,
            'native_option_enabled_at_builder_return':builder_enabled,
            'completion_logprobs_count_category_correlated':count_correlated,'exact_logprobs_count_verified':False,
            'native_option_internal_and_output_correlated':combined})
    return {**original,'schema':'guard-sglang-response-native-option-application-review/1','cases':cases,
        'category_equality_is_exact_value_equality':False,'actual_native_consumption_qualified':False,'whole_check_verified':False}


def review_native_option_report(store,report_ref,evidence_ref):
    original=review_native_response_report(store,report_ref,evidence_ref)
    report,plan,_=_report_graph(store,report_ref);evd=_reader_for_report(store,report,plan,evidence_ref)
    raw,_=_original(store,evd,ARTIFACT,512*1024);p,_=_original(store,evd,'sglang-response-case-inputs.json',256*1024)
    wire,_=_original(store,evd,WIRE,256*1024)
    from .response_gateway_headers import evidence_headers
    header_links=evidence_headers(store,evd,prepared=strict_json(p,limit=256*1024),wire_packet=strict_json(wire,limit=256*1024))
    return {**original,'schema':'guard-sglang-response-native-option-report-supplement/1',
        'option_application_review':review_native_option_application(raw,prepared=strict_json(p,limit=256*1024),wire_packet=strict_json(wire,limit=256*1024),header_links=header_links),
        'actual_native_consumption_qualified':False,'whole_check_verified':False}


def recipe_files():
    from .response_native_execution import recipe_files as parent
    return parent()|{Path(__file__)}
