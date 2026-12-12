"""Static exact-source inputs for the unregistered first-import observer.

No current worker, installed engine or approval authority is fabricated here.
Main's optional bootstrap must bind these inputs inside the existing qualified
ModelConfig callback. The sensor/parser/EVD connection is not implemented by
this preparation API and remains explicitly incomplete.
"""
from copy import deepcopy
from importlib.resources import files
import re
from guard.models import canonical_json,sha256_hex
from . import config_import_preflight,config_import_observation as source,supply

PROBE_SOURCE_SHA256='24d6d644a7dc19a23f417052ed4613930fa7518a53733e3ac89670aeaf6c948d'


def prepare_config_decision_policy(version,*,environment_sha256,target_sha256,binding_sha256,attempt_sha256,
        image_proof_sha256,input_kind,auto_config_source_sha256=None,resolver_source_sha256=None):
    release=supply.release(version)
    policy={'schema':'guard-sglang-config-decision-policy/1','version':version,
        'environment_sha256':environment_sha256,'target_sha256':target_sha256,'binding_sha256':binding_sha256,
        'attempt_sha256':attempt_sha256,'image_proof_sha256':image_proof_sha256,'input_kind':input_kind,
        'hf_source_sha256':release['sources'][source.HF.replace('.','/')+'.py']['sha256'],
        'auto_config_source_sha256':auto_config_source_sha256,'resolver_source_sha256':resolver_source_sha256,
        'dependencies':config_import_preflight._dependencies()}
    validate_config_decision_policy(policy)
    return policy


def validate_config_decision_policy(policy):
    keys={'schema',*source.SCOPE,'hf_source_sha256','auto_config_source_sha256','resolver_source_sha256','dependencies'}
    if (type(policy) is not dict or set(policy)!=keys or type(policy['schema']) is not str or policy['schema']!='guard-sglang-config-decision-policy/1'
            or type(policy['version']) is not str or policy['version'] not in ('0.5.22','0.5.23')
            or type(policy['input_kind']) is not str or policy['input_kind'] not in ('EXAMPLE','FIELD')
            or any(not source.digest(policy[k]) for k in source.SCOPE[1:-1])
            or any(policy[k] is not None and not source.digest(policy[k]) for k in ('auto_config_source_sha256','resolver_source_sha256'))
            or not source.digest(policy['hf_source_sha256'])
            or policy['hf_source_sha256']!=supply.release(policy['version'])['sources'][source.HF.replace('.','/')+'.py']['sha256']
            or type(policy['dependencies']) is not dict or set(policy['dependencies'])!=set(source.PINS)
            or any(type(v) is not str for v in policy['dependencies'].values())
            or policy['dependencies']!=config_import_preflight._dependencies()
            or len(canonical_json(policy))>131072):
        raise ValueError('SGLANG_CONFIG_DECISION_STATIC_POLICY_UNVERIFIED')
    return deepcopy(policy)


def config_decision_bootstrap_contract(policy):
    selected=validate_config_decision_policy(policy)
    assets={'config_decision_observation.py':files(__package__).joinpath('config_decision_observation.py').read_bytes(),
        'config_import_observation.py':files(__package__).joinpath('config_import_observation.py').read_bytes()}
    expected={'config_decision_observation.py':PROBE_SOURCE_SHA256,
        'config_import_observation.py':config_import_preflight.SOURCE_SHA256}
    if any(sha256_hex(value)!=expected[name] for name,value in assets.items()):
        raise ValueError('SGLANG_CONFIG_DECISION_BOOTSTRAP_SOURCE_CHANGED')
    approval_ready=all(selected[k] is not None for k in ('auto_config_source_sha256','resolver_source_sha256'))
    return {'schema':'guard-sglang-config-decision-bootstrap-contract/1','policy':selected,
        'policy_raw':canonical_json(selected),'policy_sha256':sha256_hex(canonical_json(selected)),
        'assets':assets,'asset_sha256':expected,'source_approval_inputs_present':approval_ready,
        'missing_source_approval_inputs':[k for k in ('auto_config_source_sha256','resolver_source_sha256') if selected[k] is None],
        'first_callback_time':'After existing exact source-qualified ModelConfig wrapper selection, before original constructor body; fresh current process metadata inside that callback.',
        'entry':'validate_source_probe -> DecisionProbe(policy, root_body, owner, verified_source_probe)',
        'event_callback':'Existing B-owned profile only -> probe.feed; do not replace/delegate a foreign callback.',
        'close':'After original body return/raise and original callback restoration -> probe.close; preserve original return/exception.',
        'original_supply_receipt_modified':False,'root_bootstrap_registered':False,'closed_recording_consumer_connected':True,
        'producer_bootstrap_ready':False,'actual_import_or_policy_effect_verified':False,'whole_check_verified':False}


def bind_config_decision_bootstrap(policy, receipt):
    """Bind the decision producer helpers to one exact current supply session.

    The pinned sensor still has no decision entry, so registration remains
    explicit even when a future session receipt carries both helper assets.
    """
    contract=config_decision_bootstrap_contract(policy)
    if (type(receipt) is not dict or receipt.get('slot')!='supconsumption'
            or contract['policy']['version']!=receipt.get('version')
            or type(receipt.get('session')) is not str or not re.fullmatch('[0-9a-f]{32}',receipt['session'])
            or type(receipt.get('assets')) is not dict
            or type(receipt['assets'].get('supconsumption-supply-settings.json')) is not dict):
        raise ValueError('SGLANG_CONFIG_DECISION_INSTALLATION_SESSION_UNVERIFIED')
    settings=receipt['assets']['supconsumption-supply-settings.json']
    if (not source.digest(settings.get('sha256')) or type(settings.get('bytes')) is not int
            or not 0<settings['bytes']<=2**31):
        raise ValueError('SGLANG_CONFIG_DECISION_INSTALLATION_SESSION_UNVERIFIED')
    installed,missing={},[]
    for filename,digest in contract['asset_sha256'].items():
        public='guard_'+filename
        entry=receipt['assets'].get(public)
        if (type(entry) is not dict or entry.get('sha256')!=digest
                or entry.get('bytes')!=len(contract['assets'][filename])):
            missing.append('session_decision_asset_not_installed:'+public)
            continue
        installed[public]={'bytes':entry['bytes'],'sha256':entry['sha256']}
    sensor=receipt['assets'].get('guard_supply_sensor.py')
    sensor_sha=(sensor or {}).get('sha256') if type(sensor) is dict else None
    if not source.digest(sensor_sha):
        missing.append('session_supply_sensor_asset_unavailable')
    # The pinned sensor source has no decision entry; any future registration
    # must come from an exact new source, never from this receipt.
    missing.append('current_supply_sensor_decision_install_entry')
    assets_bound=not any(item.startswith('session_decision_asset_not_installed') or
                         item=='session_supply_sensor_asset_unavailable' for item in missing)
    return {'schema':'guard-sglang-config-decision-installation/1','version':contract['policy']['version'],
        'policy_sha256':contract['policy_sha256'],'session':receipt['session'],
        'settings_sha256':settings['sha256'],'sensor_sha256':sensor_sha,
        'installation_assets':installed,'install_before_engine_import':True,
        'session_assets_bound':assets_bound,'root_bootstrap_registered':False,'producer_bootstrap_ready':False,
        'missing':sorted(set(missing)),'first_callback_time':contract['first_callback_time'],
        'entry':contract['entry'],'event_callback':contract['event_callback'],'close':contract['close'],
        'original_supply_receipt_modified':False,'actual_import_or_policy_effect_verified':False,
        'whole_check_verified':False}


def review_config_decisions(capture,*,policy,environment_ref,target_sha256,capture_attempt_sha256):
    from .supply_analysis import _bound,_version
    from .config_decision_recording import review_capsule
    projection=_bound(capture,'supconsumption',environment_ref,target_sha256)
    rows=[];missing=set();selected_sha=None
    if policy is not None:
        validate_config_decision_policy(policy)
        if (policy['version']!=_version(capture) or policy['environment_sha256']!=environment_ref['sha256']
                or policy['target_sha256']!=target_sha256 or policy['binding_sha256']!=capture['binding_sha256']
                or policy['attempt_sha256']!=capture_attempt_sha256
                or (policy['input_kind']=='EXAMPLE')!=(capture['data_origin']=='EXAMPLE')):
            raise ValueError('SGLANG_CONFIG_DECISION_SELECTED_SCOPE_UNVERIFIED')
        selected_sha=sha256_hex(canonical_json(policy))
    for record in projection['recordings']:
        summary=record['summary']
        for call in summary.get('consumption_calls',[]):
            if call.get('point')!='ModelConfig.__init__' or call.get('config_decision') is None:continue
            if (summary.get('physical_process_binding_verified') is not True or summary.get('recording_closed') is not True
                    or 'sealed_cutoff_unverified' in summary.get('gaps',[])):
                missing.add('config_decision_parent_recording_or_physical_binding_unverified');continue
            if policy is None:
                missing.add('independently_selected_config_decision_policy_unavailable');continue
            review=review_capsule(call['config_decision'],policy=policy,parent_call=call,context=summary['context'])
            missing.update(review['missing'])
            rows.append({'recording_sha256':record['sha256'],'constructor_operation':call['operation'],
                'constructor_phase':call['phase'],'context':deepcopy(summary['context']),'source_sha256':call['source_sha256'],
                'body_code_sha256':call['body_code_sha256'],'review':review,
                'zero_child_calls_are_not_installation_failure_proof':True,
                'actual_import_or_policy_effect_verified':False})
    if policy is not None and not rows:missing.add('config_decision_source_parent_original_unobserved')
    return {'schema':'guard-sglang-bound-config-decision-review/1','version':_version(capture),'selected_policy_sha256':selected_sha,
        'source_decisions':rows,'missing':sorted(missing),'actual_import_or_policy_effect_verified':False,'whole_check_verified':False}
