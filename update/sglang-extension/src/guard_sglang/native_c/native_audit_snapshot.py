"""Existing OBS-01 native auth witness -> protected original Guard appendix.

An auth function RETURN is not an issued principal, actual required audit
record, independent trigger or delivery. No such observations are fabricated.
"""
from functools import partial
from pathlib import Path
import re

from guard.executors.base import EvidenceDraft, DraftArtifact
from guard.models import DataOrigin, ExecStatus, canonical_json, sha256_hex
from guard.runtime.bounded import strict_json
from .candidate_recording_files import parse_files
from .field_originals import _original, _report_graph, _reader_for_report, _result_for_report
from .log_collection import prepare_log_outputs, publish_log_original
from .required_events import (REQUIRED_INPUTS, required_event_set, project_required_events)
from .sglang_audit_auth_preparation import validate_session
from .sglang_audit_auth_recording import parse_recording
from .sglang_audit_auth_sensor import paths
from .trial_scope import _scope

SCHEMA = 'guard-sglang-audit-auth-recording-capture/1'
PREPARED = 'sglang-audit-auth-session-original.json'
PACKET = 'sglang-audit-auth-packet-original.json'
SCOPE = 'sglang-audit-auth-snapshot-scope.json'
REQUIRED_EVENTS = 'sglang-required-event-originals.json'
REQUIRED_EVENTS_SCHEMA = 'guard-sglang-required-event-originals/1'
READER_SHA256 = '497b5dde428a324d0b01bb7176fee03d533c05e6adf50e8c918050960f73bc11'


def native_audit_reader(prepared, *, action='seal'):
    """Return the existing bounded reader source; never execute it here."""
    validate_session(prepared)
    if prepared['slot'] != 'obs01' or type(action) is not str or action not in {'read', 'seal'}:
        raise ValueError('C_NATIVE_AUDIT_SELECTED_OBS01_REQUIRED')
    raw = (Path(__file__).parent / 'assets/sglang_profiler_recording_reader_v1.py.txt').read_bytes()
    if sha256_hex(raw) != READER_SHA256:
        raise ValueError('C_NATIVE_AUDIT_READER_SOURCE_CHANGED')
    settings, _, _ = paths(prepared['slot'])
    source = raw.decode('utf-8')
    for token, value in [('__GUARD_SESSION__', prepared['session']),
            ('__GUARD_SETTINGS_SHA256__', prepared['assets'][settings]['sha256']),
            ('__GUARD_ACTION__', action), ('__GUARD_SETTINGS_NAME__', settings),
            ('__GUARD_CAPTURE_SCHEMA__', SCHEMA)]:
        source = source.replace(token, repr(value))
    return source


def review_native_audit_packet(packet_raw, prepared, *, env, values, target_sha256, policy_sha256,
                              originals=(), action='seal'):
    _scope(env)
    native_audit_reader(prepared, action=action)
    if (prepared['version'] != env.engine.version or type(target_sha256) is not str
            or type(policy_sha256) is not str or re.fullmatch('[0-9a-f]{64}', target_sha256) is None
            or re.fullmatch('[0-9a-f]{64}', policy_sha256) is None):
        raise ValueError('C_NATIVE_AUDIT_VERSION_CHANGED')
    event_set = required_event_set(values)
    packet = strict_json(packet_raw, limit=8 * 1024**2)
    settings, _, _ = paths(prepared['slot'])
    records = parse_files(packet, session=prepared['session'],
        settings_sha256=prepared['assets'][settings]['sha256'], action=action,
        capture_schema=SCHEMA, recording_parser=partial(parse_recording, prepared=prepared))
    selected = [{'file': record['name'], 'file_sha256': record['sha256'], **call}
        for record in records for call in record['summary']['auth_calls']
        if call['source_pair_verified'] and call['phase'] == 'RETURN' and type(call['auth_allowed']) is bool
            and record['summary']['physical_process_binding_verified']]
    contexts = {sha256_hex(canonical_json({key: record['summary']['context'][key]
        for key in ('pid', 'uid', 'start_ticks')})) for record in records}
    witness = {'physical_process_binding_verified': bool(records) and all(
        r['summary']['physical_process_binding_verified'] for r in records),
        'process_sha256': next(iter(contexts)) if len(contexts) == 1 else None}
    projection = project_required_events(event_set, originals,
        environment_sha256=env.ref().sha256, target_sha256=target_sha256,
        policy_sha256=policy_sha256, witness=witness)
    gaps = {gap for record in records for gap in record['summary']['gaps']} | {
        'actual_required_event_records_unavailable', 'issued_principal_unverified',
        'independent_trigger_and_audit_arrival_unverified', 'native_producer_unregistered'}
    if not projection['all_required_events_matched']:
        gaps.add('required_event_original_set_incomplete')
    return {'schema': 'guard-sglang-native-audit-snapshot-review/1', 'version': env.engine.version,
        'environment_ref': env.ref().model_dump(mode='json'), 'slot': prepared['slot'],
        'session': prepared['session'], 'packet_original_sha256': sha256_hex(packet_raw),
        'prepared_sha256': sha256_hex(canonical_json(prepared)), 'records': records,
        'source_bound_auth_call_metadata_collected': bool(selected), 'selected_auth_call_metadata': selected,
        'all_current_process_contexts_verified': witness['physical_process_binding_verified'],
        'required_event_set': event_set, 'required_event_projection': projection,
        'required_event_record_coverage': projection['events'],
        'required_event_join': projection['publisher_actor_clock_join'],
        'required_inputs': list(REQUIRED_INPUTS), 'principal_identity_verified': False,
        'producer_authenticated': False, 'independent_trigger_verified': False,
        'independent_audit_arrival_verified': False, 'copy_treatment_verified': False,
        'whole_check_verified': False, 'gaps': sorted(gaps)}


def collect_native_audit_snapshot(*, check, env, policy, plan, attempt_id, target_sha256,
        prepared, packet_raw, workdir, required_event_originals=(), action='seal',
        observation_role='AUTH_WITNESS_ONLY'):
    """Retain closed native auth metadata plus typed required-event originals."""
    if (check.id != 'OBS-01' or check.executor != 'required_event_record' or not policy.hash_ok() or not plan.hash_ok()
            or plan.inputs.policy != policy.ref() or env.ref() not in plan.inputs.environments
            or not plan.item(check.id).selected or plan.item(check.id).check_revision != check.revision
            or plan.item(check.id).executor != check.executor
            or type(attempt_id) is not str or re.fullmatch('[A-Za-z0-9_.:-]{1,128}', attempt_id) is None
            or type(target_sha256) is not str or re.fullmatch('[0-9a-f]{64}', target_sha256) is None
            or type(required_event_originals) not in (list, tuple)
            or type(observation_role) is not str or observation_role not in {'AUTH_WITNESS_ONLY', 'EXISTING_DRAFT_COMPANION'}):
        raise ValueError('C_NATIVE_AUDIT_SNAPSHOT_SELECTED_SCOPE_REQUIRED')
    values = policy.values.get(check.id)
    if (type(values) is not dict or type(values.get('observation_required_events')) is not list
            or not values['observation_required_events']):
        raise ValueError('C_NATIVE_AUDIT_REQUIRED_EVENT_POLICY_REQUIRED')
    review = review_native_audit_packet(packet_raw, prepared, env=env, values=values,
        target_sha256=target_sha256, policy_sha256=policy.ref().sha256,
        originals=required_event_originals, action=action)
    event_document = {'schema': REQUIRED_EVENTS_SCHEMA, 'check_id': check.id,
        'environment_ref': env.ref().model_dump(mode='json'), 'policy_ref': policy.ref().model_dump(mode='json'),
        'attempt_id': attempt_id, 'target_sha256': target_sha256,
        'required_event_set': review['required_event_set'],
        'originals': [row for row in required_event_originals],
        'projection': review['required_event_projection'],
        'required_inputs': list(REQUIRED_INPUTS), 'data_origin': 'EXAMPLE', 'official': False,
        'producer_authenticated': False, 'whole_check_verified': False}
    scope = {'schema': 'guard-sglang-native-audit-snapshot-scope/1', 'check_id': check.id,
        'environment_ref': env.ref().model_dump(mode='json'), 'policy_ref': policy.ref().model_dump(mode='json'),
        'plan_ref': plan.ref().model_dump(mode='json'), 'attempt_id': attempt_id, 'target_sha256': target_sha256,
        'target_binding_verified': False, 'observation_role': observation_role, 'action': action, 'review': review}
    outputs = prepare_log_outputs(workdir, [PREPARED, PACKET, SCOPE, REQUIRED_EVENTS])
    artifacts = []
    for name, body in [(PREPARED, canonical_json(prepared)), (PACKET, packet_raw), (SCOPE, canonical_json(scope)),
            (REQUIRED_EVENTS, canonical_json(event_document))]:
        path = outputs[name]; publish_log_original(path, body)
        artifacts.append(DraftArtifact(name=name, path=path, collector='sglang-native-audit-auth-snapshot/1'))
    observations = {o.key: {'value': None, 'collected': False} for o in check.required_observations}
    projection = review['required_event_projection']
    for key, value in (('required_event_records', projection['records']),
            ('required_event_matches', projection['matches']), ('required_event_missing', projection['missing']),
            ('required_event_conflict_candidates', projection['conflicts']),
            ('required_event_collection', projection['collection'])):
        observations[key] = {'value': value, 'collected': True}
    for key, value in (('required_event_records_collected', projection['all_required_events_present']),
            ('required_event_producer_authenticated', False),
            ('required_event_independent_trigger_verified', False),
            ('required_event_scope_complete', False)):
        observations[key] = {'value': value, 'collected': True}
    # No auth CALL/RETURN is renamed ACCESS_ALLOWED/ACCESS_DENIED or another
    # policy event. Trials and independent occurrence remain uncollected.
    return EvidenceDraft(status=ExecStatus.COMPLETED, data_origin=DataOrigin.EXAMPLE,
        observations=observations, normal_control={'attempted': False, 'succeeded': None},
        challenges=[{'step': step, 'attempted': False} for step in check.challenge_steps], artifacts=artifacts,
        config={'profile': scope['schema'], 'auth_witness_only': True,
                'required_event_originals': len(required_event_originals), 'whole_check_verified': False})


def attach_native_audit_witness(draft, **kwargs):
    """Append originals to the existing selected OBS-01 draft, no obs rewrite."""
    if ('observation_role' in kwargs or any(a.name in {PREPARED, PACKET, SCOPE, REQUIRED_EVENTS}
            for a in draft.artifacts)):
        raise ValueError('C_NATIVE_AUDIT_COMPANION_NOT_UNIQUE')
    witness = collect_native_audit_snapshot(**kwargs, observation_role='EXISTING_DRAFT_COMPANION')
    draft.artifacts.extend(witness.artifacts)
    return draft


def review_native_audit_report(store, report_ref, evidence_ref):
    report, plan, results = _report_graph(store, report_ref)
    evd = _reader_for_report(store, report, plan, evidence_ref)
    result = _result_for_report(report, results, evd)
    env = store.resolve(evd.environment)
    pp, _ = _original(store, evd, PREPARED, 256 * 1024)
    prepared = strict_json(pp, limit=256 * 1024)
    raw, packet_artifact = _original(store, evd, PACKET, 8 * 1024**2)
    sr, _ = _original(store, evd, SCOPE, 1024 * 1024)
    scope = strict_json(sr, limit=1024 * 1024)
    er, event_artifact = _original(store, evd, REQUIRED_EVENTS, 4 * 1024**2)
    event_document = strict_json(er, limit=4 * 1024**2)
    fields = {'schema', 'check_id', 'environment_ref', 'policy_ref', 'plan_ref', 'attempt_id',
        'target_sha256', 'target_binding_verified', 'observation_role', 'action', 'review'}
    if (type(scope) is not dict or set(scope) != fields or scope['schema'] != 'guard-sglang-native-audit-snapshot-scope/1'
            or evd.check_id != 'OBS-01' or scope['check_id'] != evd.check_id or scope['environment_ref'] != evd.environment.model_dump(mode='json')
            or scope['policy_ref'] != plan.inputs.policy.model_dump(mode='json') or scope['plan_ref'] != plan.ref().model_dump(mode='json')
            or scope['attempt_id'] != evd.execution.attempt_id or scope['target_binding_verified'] is not False
            or type(scope['observation_role']) is not str or scope['observation_role'] not in {'AUTH_WITNESS_ONLY', 'EXISTING_DRAFT_COMPANION'}
            or type(scope['target_sha256']) is not str or re.fullmatch('[0-9a-f]{64}', scope['target_sha256']) is None):
        raise ValueError('C_NATIVE_AUDIT_REPORT_SCOPE_CHANGED')
    event_fields = {'schema', 'check_id', 'environment_ref', 'policy_ref', 'attempt_id', 'target_sha256',
        'required_event_set', 'originals', 'projection', 'required_inputs', 'data_origin', 'official',
        'producer_authenticated', 'whole_check_verified'}
    if (type(event_document) is not dict or set(event_document) != event_fields
            or event_document['schema'] != REQUIRED_EVENTS_SCHEMA or event_document['check_id'] != evd.check_id
            or event_document['environment_ref'] != evd.environment.model_dump(mode='json')
            or event_document['policy_ref'] != plan.inputs.policy.model_dump(mode='json')
            or event_document['attempt_id'] != evd.execution.attempt_id
            or event_document['target_sha256'] != scope['target_sha256']
            or type(event_document['originals']) is not list or len(event_document['originals']) > 256
            or event_document['required_inputs'] != list(REQUIRED_INPUTS)
            or event_document['data_origin'] != 'EXAMPLE' or event_document['official'] is not False
            or event_document['producer_authenticated'] is not False
            or event_document['whole_check_verified'] is not False):
        raise ValueError('C_NATIVE_AUDIT_REQUIRED_EVENT_DOCUMENT_CHANGED')
    policy = store.resolve(plan.inputs.policy)
    values = policy.values.get(evd.check_id)
    review = review_native_audit_packet(raw, prepared, env=env, values=values,
        target_sha256=scope['target_sha256'], policy_sha256=plan.inputs.policy.sha256,
        originals=event_document['originals'], action=scope['action'])
    if (review != scope['review'] or event_document['required_event_set'] != review['required_event_set']
            or event_document['projection'] != review['required_event_projection']):
        raise ValueError('C_NATIVE_AUDIT_REPORT_ORIGINAL_CHANGED')
    projection = review['required_event_projection']
    expected_lists = {'required_event_records': projection['records'],
        'required_event_matches': projection['matches'], 'required_event_missing': projection['missing'],
        'required_event_conflict_candidates': projection['conflicts'],
        'required_event_collection': projection['collection']}
    expected_bools = {'required_event_records_collected': projection['all_required_events_present'],
        'required_event_producer_authenticated': False,
        'required_event_independent_trigger_verified': False,
        'required_event_scope_complete': False}
    if scope['observation_role'] == 'AUTH_WITNESS_ONLY':
        for key, value in {**expected_lists, **expected_bools}.items():
            observation = evd.observations.get(key)
            if observation is None or observation.collected is not True or observation.value != value:
                raise ValueError('C_NATIVE_AUDIT_SNAPSHOT_OBSERVATION_CHANGED')
    return {'schema': 'guard-sglang-native-audit-report-supplement/1', 'source_report_ref': report.ref().model_dump(mode='json'),
        'evidence_ref': evd.ref().model_dump(mode='json'), 'original_result_ref': result.ref().model_dump(mode='json'),
        'original_security_verdict': result.verdicts.security.value, 'packet_original_sha256': packet_artifact.sha256,
        'required_event_originals_sha256': event_artifact.sha256,
        'review': review, 'observation_role': scope['observation_role'],
        'official_report': False, 'required_event_record_coverage': projection['events'],
        'required_event_join': projection['publisher_actor_clock_join'],
        'producer_authenticated': False, 'whole_check_verified': False}


def recipe_files():
    from . import sglang_audit_auth_preparation, sglang_audit_auth_recording, sglang_audit_auth_sensor
    from . import sglang_response_recording, sglang_model_selection_sensor, candidate_recording_files
    from . import asset_sources, sglang_request_identity_sensor, sglang_sealed_session
    from . import sglang_response_preparation, sglang_response_sensor, sglang_stored_responses, sglang_serving_sources
    from . import required_events
    from guard.adapters import vllm_lifecycle_sensor
    from .log_collection import recipe_files as parent
    modules = (sglang_audit_auth_preparation, sglang_audit_auth_recording, sglang_audit_auth_sensor,
        sglang_response_recording, sglang_model_selection_sensor, candidate_recording_files,
        asset_sources, sglang_request_identity_sensor, sglang_sealed_session,
        sglang_response_preparation, sglang_response_sensor, sglang_stored_responses, sglang_serving_sources,
        required_events, vllm_lifecycle_sensor)
    root = Path(__file__).parent
    return parent() | {Path(__file__), *(Path(m.__file__) for m in modules),
        root / 'assets/sglang_profiler_recording_reader_v1.py.txt', root / 'assets/sglang_audit_auth_sources.json',
        root / 'assets/sglang_response_sources.json', root / 'assets/sglang_serving_sources.json'}
