"""Bound callback diagnostics, separate from native failures and file effects."""
from copy import deepcopy
from guard.models import canonical_json,sha256_hex
from . import supply,sensor
from .supply_analysis import _bound,_version

SOURCE_SENSORS=frozenset({'30924db58a4e06c13911d4ee4fc5fc1099041d0bd881e2e698f704dbd81b9fe4','fc78e83e2b2b5ec20c676f3fc8f072ca222c4d3508158da359d28b0497f0305e'})


def review_dependency_diagnostics(capture,receipt,*,environment_ref,target_sha256):
    supply.validate_supply_receipt(receipt)
    projection=_bound(capture,'supconsumption',environment_ref,target_sha256)
    if (receipt['slot']!='supconsumption' or receipt['version']!=_version(capture)
            or projection.get('session')!=receipt['session']
            or capture['receipt_sha256']!=sha256_hex(canonical_json(receipt))):
        raise ValueError('SGLANG_DEPENDENCY_DIAGNOSTIC_SCOPE_UNVERIFIED')
    supported=receipt['assets']['guard_supply_sensor.py']['sha256'] in SOURCE_SENSORS
    records=[];facts=[];counts={};seen=set();repeated=0
    for record in projection['recordings']:
        summary=record['summary'];statuses=summary.get('worker_dependency_status',[])
        bound=bool(supported and summary.get('physical_process_binding_verified') is True
            and summary.get('recording_closed') is True
            and summary.get('observer_installations',{}).get(sensor.MODEL_RUNNER) is True
            and sensor.MODEL_RUNNER in summary.get('source_modules_observed',[])
            and sensor.MODEL_RUNNER not in summary.get('source_modules_rejected',[]))
        if statuses:state='callback_status_records_observed'
        elif not supported:state='original_sensor_has_no_callback_status_contract'
        elif not summary.get('worker_config_references'):state='no_observed_worker_load_not_an_absence_or_role_exemption'
        else:state='worker_load_observed_without_optional_status_not_install_success'
        records.append({'recording_sha256':record['sha256'],'context':deepcopy(summary['context']),
            'state':state,'original_gaps':deepcopy(summary.get('gaps',[])),
            'source_and_installation':{'model_module_observed':sensor.MODEL_RUNNER in summary.get('source_modules_observed',[]),
                'model_installation':summary.get('observer_installations',{}).get(sensor.MODEL_RUNNER)},
            'role_exempted':False})
        for status in statuses:
            key=(record['sha256'],canonical_json(summary['context']),status['operation'])
            if key in seen:repeated+=1;continue
            seen.add(key)
            qualified=bool(bound and status['source_pair_verified'])
            if qualified:counts[status['decision']]=counts.get(status['decision'],0)+1
            facts.append({'recording_sha256':record['sha256'],'context':deepcopy(summary['context']),
                'diagnostic':deepcopy(status),'same_source_worker_call_diagnostic_qualified':qualified,
                'export_error_is_native_execution_failure':False,'private_file_durability_verified':False})
    return {'schema':'guard-sglang-bound-dependency-diagnostics/1','version':receipt['version'],
        'data_origin':capture['data_origin'],'records':records,'diagnostics':facts,'qualified_decision_counts':counts,
        'repeated_identical_diagnostic_rows':repeated,'original_projection_gaps':deepcopy(projection.get('gaps',[])),
        'native_failure_judged_from_export_error':False,'private_export_or_device_effect_verified':False,'whole_check_verified':False}
