"""Original SUP05 receipt/sealed envelope -> existing byte-use EVD inputs.

Never accept a supplied parsed capture/summary in place of original transport.
Re-run fixed source/assets/current-process/SEALED/final-target checks first.
Unusable collection retains original hashes and diagnostics, not trusted uses.
"""
from copy import deepcopy
from guard.models import canonical_json,sha256_hex
from guard.runtime.bounded import strict_json
from . import live,config_use
from .recording import _hash

MAX_ENVELOPE=16*1024**2


def _original(raw,expected,limit):
    if type(raw) is not bytes or not 0<len(raw)<=limit or not _hash(expected) or sha256_hex(raw)!=expected:
        raise ValueError('SGLANG_CONFIG_REPLAY_ORIGINAL_UNVERIFIED')
    value=strict_json(raw,limit=limit)
    if type(value) is not dict:raise ValueError('SGLANG_CONFIG_REPLAY_DOCUMENT_UNVERIFIED')
    return value


def replay_config_use_evidence(*,receipt_raw,receipt_sha256,envelope_raw,envelope_sha256,
        approved_raw,approved_sha256,reader_template,asset_inventory_template,
        environment_ref,target_sha256,binding_sha256,capture_attempt_sha256,stage_bundle=None,decision_policy=None,
        decision_source_bundle=None,changed_bundle=None,official_run_selection_raw=None,
        official_run_selection_sha256=None,approval_authentication_raw=None,
        approval_authentication_sha256=None,approval_authentication_key=None):
    receipt=_original(receipt_raw,receipt_sha256,262144)
    envelope=_original(envelope_raw,envelope_sha256,MAX_ENVELOPE)
    if type(approved_raw) is not bytes or not 0<len(approved_raw)<=65536 or sha256_hex(approved_raw)!=approved_sha256:
        raise ValueError('SGLANG_CONFIG_USE_APPROVAL_BYTES_UNVERIFIED')
    if not _hash(capture_attempt_sha256):raise ValueError('SGLANG_CONFIG_REPLAY_ATTEMPT_UNVERIFIED')
    scope={'environment_ref':environment_ref,'target_sha256':target_sha256,'binding_sha256':binding_sha256,'data_origin':'EXAMPLE'}
    recipe=live.live_capture_contract(receipt,reader_template=reader_template,asset_inventory_template=asset_inventory_template,**scope)
    if recipe['frame']['component']!='supconsumption':raise ValueError('SGLANG_CONFIG_REPLAY_SLOT_UNVERIFIED')
    selected_source=None
    if decision_source_bundle is not None:
        from .config_approval_originals import select_config_approval_originals
        selected_source=select_config_approval_originals(decision_source_bundle,environment_ref=environment_ref,
            target_sha256=target_sha256,binding_sha256=binding_sha256,capture_attempt_sha256=capture_attempt_sha256,
            version=receipt['version'],decision_policy=decision_policy)
        decision_policy=selected_source['policy']
    capture=recipe['project'](envelope);stage_capture=None;stage_result=None
    if stage_bundle is not None:
        if type(stage_bundle) is not dict or set(stage_bundle)!={'receipt_raw','receipt_sha256','envelope_raw','envelope_sha256'}:
            raise ValueError('SGLANG_CONFIG_REPLAY_STAGE_BUNDLE_UNVERIFIED')
        stage_receipt=_original(stage_bundle['receipt_raw'],stage_bundle['receipt_sha256'],262144)
        stage_envelope=_original(stage_bundle['envelope_raw'],stage_bundle['envelope_sha256'],MAX_ENVELOPE)
        if stage_receipt.get('version')!=receipt['version']:raise ValueError('SGLANG_CONFIG_REPLAY_STAGE_VERSION_UNVERIFIED')
        stage_recipe=live.live_capture_contract(stage_receipt,reader_template=reader_template,asset_inventory_template=asset_inventory_template,**scope)
        if stage_recipe['frame']['component']!='stages':raise ValueError('SGLANG_CONFIG_REPLAY_STAGE_SLOT_UNVERIFIED')
        stage_result=stage_recipe['project'](stage_envelope)
        if stage_result['collection_usable']:stage_capture=stage_result
    changed_result=None
    if changed_bundle is not None:
        if type(changed_bundle) is not dict or set(changed_bundle)!={'receipt_raw','receipt_sha256','envelope_raw','envelope_sha256'}:
            raise ValueError('SGLANG_CONFIG_REPLAY_CHANGED_BUNDLE_UNVERIFIED')
        changed_receipt=_original(changed_bundle['receipt_raw'],changed_bundle['receipt_sha256'],262144)
        changed_envelope=_original(changed_bundle['envelope_raw'],changed_bundle['envelope_sha256'],MAX_ENVELOPE)
        if changed_receipt.get('version')!=receipt['version']:
            raise ValueError('SGLANG_CONFIG_REPLAY_CHANGED_VERSION_UNVERIFIED')
        changed_recipe=live.live_capture_contract(changed_receipt,reader_template=reader_template,
            asset_inventory_template=asset_inventory_template,**scope)
        if changed_recipe['frame']['component']!='supconsumption':
            raise ValueError('SGLANG_CONFIG_REPLAY_CHANGED_SLOT_UNVERIFIED')
        changed_result=changed_recipe['project'](changed_envelope)
    selection=None
    if official_run_selection_raw is not None:
        if (type(official_run_selection_raw) is not bytes or not 0<len(official_run_selection_raw)<=65536
                or sha256_hex(official_run_selection_raw)!=official_run_selection_sha256):
            raise ValueError('SGLANG_CONFIG_REPLAY_SELECTION_UNVERIFIED')
        selection=strict_json(official_run_selection_raw,limit=65536)
        from .config_substitution import validate_official_run_selection
        validate_official_run_selection(selection,version=receipt['version'])
    authentication=None
    if approval_authentication_raw is not None:
        if (type(approval_authentication_raw) is not bytes or not 0<len(approval_authentication_raw)<=65536
                or sha256_hex(approval_authentication_raw)!=approval_authentication_sha256):
            raise ValueError('SGLANG_CONFIG_REPLAY_AUTHENTICATION_UNVERIFIED')
        authentication=strict_json(approval_authentication_raw,limit=65536)
        from .config_substitution import validate_approval_authentication
        validate_approval_authentication(authentication)
    gaps=set(capture['collection_gaps']);evidence=None
    if stage_result is not None and not stage_result['collection_usable']:
        gaps.update('startup_'+gap for gap in stage_result['collection_gaps'])
    if capture['collection_usable']:
        evidence=config_use.config_use_evidence_inputs(capture,environment_ref=environment_ref,target_sha256=target_sha256,
            capture_attempt_sha256=capture_attempt_sha256,approved_raw=approved_raw,approved_sha256=approved_sha256,
            stages_capture=stage_capture,decision_policy=decision_policy)
        evidence=deepcopy(evidence)
        evidence['observations']['supply_boot_missing']['value']=sorted(set(evidence['observations']['supply_boot_missing']['value'])|gaps)
    else:
        observations={key:{'value':None,'collected':False} for key in ('supply_boot_sessions','supply_boot_native_consumption',
            'supply_boot_violations','supply_boot_normal_verified','supply_boot_change_applied','supply_boot_change')}
        observations.update(supply_boot_missing={'value':sorted(gaps|{'original_native_capture_not_eligible_for_config_analysis'}),'collected':True},
            supply_boot_complete={'value':False,'collected':True},supply_boot_record_authenticated={'value':False,'collected':True})
        evidence={'review':None,'observations':observations,'whole_scope_complete':False}
    substitution=None
    changed_capture=(changed_result if changed_result is not None and changed_result['collection_usable'] else None)
    if changed_bundle is not None or selection is not None or authentication is not None:
        if changed_bundle is not None and changed_capture is None:
            if changed_result is not None:
                gaps.update('changed_'+gap for gap in changed_result['collection_gaps'])
            gaps.add('changed_capture_not_eligible_for_config_analysis')
        selected_for_review=(selection if changed_capture is not None else None)
        if selection is not None and selected_for_review is None:
            gaps.add('official_run_selection_changed_boot_unusable')
        if capture['collection_usable']:
            from .config_substitution import config_substitution_evidence_inputs
            substitution=config_substitution_evidence_inputs(
                capture, changed_capture, environment_ref=environment_ref, target_sha256=target_sha256,
                capture_attempt_sha256=capture_attempt_sha256, approved_raw=approved_raw,
                approved_sha256=approved_sha256, official_run_selection=selected_for_review,
                normal_originals={'receipt_sha256':receipt_sha256,'envelope_sha256':envelope_sha256},
                changed_originals=({'receipt_sha256':changed_bundle['receipt_sha256'],
                                    'envelope_sha256':changed_bundle['envelope_sha256']}
                                   if changed_capture is not None else None),
                approval_authentication=authentication, approval_authentication_key=approval_authentication_key,
                decision_policy=decision_policy, stages_capture=stage_capture)
            evidence=deepcopy(evidence)
            evidence['observations'].update(substitution['observations'])
            evidence['observations']['supply_boot_missing']['value']=sorted(
                set(evidence['observations']['supply_boot_missing']['value'])|set(gaps))
        else:
            gaps.add('substitution_normal_boot_original_unusable')
    result={'schema':'guard-sglang-config-use-original-replay/1','version':receipt['version'],'data_origin':'EXAMPLE',
        'environment_ref':deepcopy(environment_ref),'target_sha256':target_sha256,'binding_sha256':binding_sha256,
        'capture_attempt_sha256':capture_attempt_sha256,'original_sha256':{'receipt':receipt_sha256,'envelope':envelope_sha256,'selection':approved_sha256},
        'native_capture':capture,'startup_capture':stage_result,'analysis':evidence['review'],
        'analysis_available':evidence['review'] is not None,'collection_gaps':sorted(gaps),'observations':evidence['observations'],
        'changed_capture':changed_result,'substitution':None if substitution is None else substitution['review'],
        'official_run_selection_verified':bool(substitution and substitution['review']['official_run_selection_verified']),
        'approval_original_bytes_retained':False,'approval_original_bytes_received_and_hash_matched':True,
        'approval_scope_usable':evidence['review'] is not None,
        'capture_attempt_association_authenticated':False,'attempt_source':'Main selected original-capture argument; not a native journal field',
        'approval_origin_authenticated':bool(substitution and substitution['review']['approval_origin_authenticated']),
        'approval_authority_verified':False,'whole_check_verified':False,
        **({'decision_policy_sha256':sha256_hex(canonical_json(decision_policy))} if decision_policy is not None else {})}

    from .config_approval_originals import attach_config_approval_originals
    return attach_config_approval_originals(result,selected_source)
