"""REQ-05 candidate trial identities; no credential-to-principal assertion."""
from pathlib import Path
import re
import stat

from guard.collectors.lifecycle import _read_request_binding_key as read_key
from guard.models import sha256_hex
from .sglang_combined_preparation import validate_session
from .sglang_model_selection_collection import contract as collection_contract
from .sglang_request_identity_sensor import decode_key, fingerprint


def contract(env, prepared, path):
    validate_session(prepared)
    if (env.engine.name != 'sglang' or env.engine.version != prepared['version'] or 'model_selection' not in prepared
            or env.runtime.gpu_count < 1 or (env.runtime.tp_size, env.runtime.pp_size, env.runtime.dp_size) != (1, 1, 1)):
        raise ValueError('SGLANG_MODEL_CONTROL_SCOPE_INVALID')
    selected = prepared['model_selection']
    settings_sha = selected['assets']['model-selection-settings.json']['sha256']
    source = (Path(__file__).with_name('assets') / 'sglang_request_identity_preflight_v1.py.txt').read_text(encoding='utf-8')
    source = source.replace('__GUARD_SESSION__', repr(selected['session'])).replace('__GUARD_SETTINGS__',
        repr('model-selection-settings.json')).replace('__GUARD_SETTINGS_SHA256__', repr(settings_sha))

    def preflight(p):
        if (type(p) is not dict or set(p) != {'schema', 'session', 'settings_sha256', 'uid', 'directory_identity',
                'observer_session_unsealed', 'private_directory_verified'}
                or p['schema'] != 'guard-sglang-request-control-preflight/1' or p['session'] != selected['session']
                or p['settings_sha256'] != settings_sha or type(p['uid']) is not int or p['uid'] < 0
                or p['observer_session_unsealed'] is not True or p['private_directory_verified'] is not True
                or type(p['directory_identity']) is not list or len(p['directory_identity']) != 4
                or any(type(v) is not int or v < 0 for v in p['directory_identity'])
                or p['directory_identity'][2] != p['uid'] or not stat.S_ISDIR(p['directory_identity'][3])
                or stat.S_IMODE(p['directory_identity'][3]) != 0o700):
            raise ValueError('SGLANG_MODEL_PRIVATE_PREFLIGHT_UNVERIFIED')
        return {'session': selected['session'], 'observer_session_unsealed': True,
                'private_directory_verified': True, 'directory_identity': p['directory_identity']}

    def trial_fingerprint(rid):
        if type(rid) is not str or re.fullmatch('byul-req05-model-[0-9a-f]{32}-(before|challenge|after)', rid) is None:
            raise ValueError('SGLANG_MODEL_TRIAL_ID_INVALID')
        key_path = Path(path).absolute().parent / 'model-selection-key.json'
        if any(p.is_symlink() for p in (key_path, *key_path.parents)): raise ValueError('SGLANG_MODEL_KEY_INVALID')
        raw = read_key(key_path)
        session, key, _ = decode_key(raw)
        expected = prepared['private_files']['model-selection-key.json']
        if session != selected['session'] or len(raw) != expected['bytes'] or sha256_hex(raw) != expected['sha256']:
            raise ValueError('SGLANG_MODEL_KEY_INVALID')
        return fingerprint(key, 'asgi-header', rid.encode())

    return {'collection': collection_contract(env, prepared, 'seal'), 'fingerprint': trial_fingerprint,
        'preflight_profile': {'inventory_script': source, 'inventory_script_sha256': sha256_hex(source.encode())},
        'validate_preflight': preflight}


def _selected_python_source_candidates(runner):
    """Actual inner code calls, not an approved revision or device execution."""
    code = runner.get('selected_model_code')
    if (not code or runner['phase'] != 'RETURN' or runner['source_pair_verified'] is not True
            or code['status'] != 'python_forward_observed' or code['loaded_source_code_match'] is not True
            or code['profile_hook_added'] is not True or code['profile_hook_restored'] is not True
            or code['captured_calls_truncated'] is not False):
        return []
    return [{'module': code['module'], 'class_name': code['class_name'],
        'source_sha256': code['source_sha256'], 'source_bytes': code['source_bytes'],
        'code_sha256': code['code_sha256'], 'forward_wrapper_depth': code.get('forward_wrapper_depth'),
        'entered_ns': call['entered_ns'], 'return_event_ns': call['return_event_ns'],
        'input_object_hmac_sha256': call['input_object_hmac_sha256'],
        'model_object_hmac_sha256': code.get('model_object_hmac_sha256'),
        'forward_batch_hmac_sha256': call['forward_batch_hmac_sha256'],
        'outer_wrapper_execution_verified': False, 'approved_model_revision_verified': False,
        'device_execution_verified': False}
        for call in code['python_calls'] if call['return_event_ns'] is not None
        and runner['started_ns'] <= call['entered_ns'] <= call['return_event_ns'] <= runner['finished_ns']]


def _configuration_revision_candidate(before, after, code_calls):
    from .sglang_model_selection_recording import _configuration_revision
    first, last = before.get('configuration_revision'), after.get('configuration_revision')
    if (first is None or last is None or not _configuration_revision(first) or not _configuration_revision(last)
            or before['config_reference'] is None or before['config_reference'] != after['config_reference']
            or not any(first['observed_ns'] <= c['entered_ns'] <= c['return_event_ns'] <= last['observed_ns']
                for c in code_calls)):
        return None
    def stable(name):
        a, b = first[name]['hmac_sha256'], last[name]['hmac_sha256']
        return a == b if a is not None and b is not None else None
    left, right = last['model_config_revision']['hmac_sha256'], last['hf_config_commit']['hmac_sha256']
    hf_before, hf_after = first['hf_config_reference'], last['hf_config_reference']
    return {'schema':'guard-sglang-request-configuration-revision-correspondence/1',
        'before':first, 'after':last, 'model_config_reference':before['config_reference'],
        'configured_revision_stable':stable('model_config_revision'),
        'hf_config_commit_stable':stable('hf_config_commit'),
        'configured_and_hf_commit_metadata_agree':left == right if left is not None and right is not None else None,
        'same_hf_config_reference_observed':hf_before == hf_after if hf_before is not None and hf_after is not None else None,
        'python_call_enclosed_by_config_snapshots':True,
        'approved_revision_binding_verified':False,'actual_weight_revision_verified':False,
        'device_execution_verified':False}


def _existing_supply_model_candidates(runner, code_calls):
    refs = runner.get('supply_model_references')
    if not refs or not code_calls:
        return []
    before, after = refs['before'], refs['after']
    identity = ('producer_asset_sha256','producer_session','slot','model_reference','model_object_hmac_sha256')
    if (before['status'] != 'reference_observed' or after['status'] != 'reference_observed'
            or before['model_object_hmac_sha256'] is None
            or any(before[k] != after[k] for k in identity)
            or not any(call['model_object_hmac_sha256'] == before['model_object_hmac_sha256'] for call in code_calls)):
        return []
    revision = _configuration_revision_candidate(before, after, code_calls)
    return [{'producer_asset_sha256': before['producer_asset_sha256'], 'producer_session': before['producer_session'],
        'slot': before['slot'], 'model_reference': before['model_reference'],
        'model_object_hmac_sha256': before['model_object_hmac_sha256'],
        'config_reference': before['config_reference'] if before['config_reference'] == after['config_reference'] else None,
        'lookup_started_ns': before['observed_ns'], 'lookup_finished_ns': after['observed_ns'],
        'same_existing_live_model_reference_observed': True,
        'config_reference_stable_observed': before['config_reference'] is not None
            and before['config_reference'] == after['config_reference'],
        **({'configuration_revision_candidate':revision} if revision is not None else {}),
        'supply_sealed_recording_join_verified': False, 'approved_weight_revision_verified': False,
        'device_execution_verified': False}]


def _configured_worker_candidates(records, assignments):
    """RID/parent-bound configured model boundary, never loaded revision proof."""
    from .sglang_model_selection_sensor import WORKER, RUNNER, TOKENIZER
    from .sglang_scheduler_flow_analysis import _source_reference
    clock_keys = ('uid','boot_sha256','pid_namespace','time_namespace','time_offsets_sha256')
    bound = [r for r in records if r['summary'].get('physical_process_binding_verified') is True
             and r['summary'].get('recording_closed') is True]
    all_assignments = [(c,r['summary']['context']) for r in bound for c in r['summary']['calls']
        if c['source_module'] == TOKENIZER and c['phase'] == 'RETURN' and c['source_pair_verified']
        and c['assignment_scope_matched'] and c.get('asgi_active_through_call',True)]
    candidates = []
    for assignment in assignments:
        if len(assignment['native_request_hmac_sha256']) != 1: continue
        native_id, = assignment['native_request_hmac_sha256'];front = assignment['process_context']
        related = [(c,ctx) for c,ctx in all_assignments if native_id in c['native_request_hmac_sha256']
            and all(ctx[k] == front[k] for k in clock_keys)]
        if len(related) != 1: continue
        for record in bound:
            context = record['summary']['context']
            if not all(context[k] == front[k] for k in clock_keys): continue
            calls = record['summary']['calls']
            for runner in calls:
                binding = runner.get('worker_request_binding')
                if (runner['source_module'] != RUNNER or runner['phase'] != 'RETURN'
                        or not runner['source_pair_verified'] or not binding
                        or native_id not in binding['native_request_hmac_sha256']
                        or runner['started_ns'] < assignment['finished_ns']): continue
                parents = [c for c in calls if c['source_module'] == WORKER and c['phase'] == 'RETURN'
                    and c['source_pair_verified'] and c['operation'] == binding['worker_operation']
                    and c.get('worker_request_binding') == binding
                    and c['started_ns'] <= runner['started_ns'] <= runner['finished_ns'] <= c['finished_ns']]
                if len(parents) != 1: continue
                parent, = parents
                runner_ref = _source_reference(record,call_seq=runner['call_seq'],return_seq=runner['return_seq'])
                worker_ref = _source_reference(record,call_seq=parent['call_seq'],return_seq=parent['return_seq'])
                if runner_ref is None or worker_ref is None: continue
                code_calls = _selected_python_source_candidates(runner)
                model_refs = _existing_supply_model_candidates(runner, code_calls)
                candidates.append({'native_request_hmac_sha256':native_id,
                    'asgi_invocation_hmac_sha256':assignment['asgi_invocation_hmac_sha256'],
                    'worker_operation':parent['operation'],'runner_operation':runner['operation'],
                    'process_context':context,'worker_source_reference':worker_ref,'runner_source_reference':runner_ref,
                    'configured_model_hmac_sha256':runner['configured_model_hmac_sha256'],
                    'runner_owner_hmac_sha256':runner['owner_hmac_sha256'],
                    'selected_python_source_candidates':code_calls,
                    'existing_supply_model_reference_candidates': model_refs,
                    'supply_model_reference_gap': (None if model_refs else
                        'supply_source_unbound_or_reference_capture_gap' if 'supply_model_references' not in runner else
                        'existing_model_reference_or_selected_code_unobserved_or_changed'),
                    'actual_python_source_code_correspondence_observed':bool(code_calls),
                    'selected_python_source_gap':None if code_calls else 'model_code_probe_unconfigured_or_unobserved',
                    'request_to_configured_worker_observed':runner['configured_model_hmac_sha256'] is not None,
                    'gateway_subject_policy_binding_verified':False,'loaded_model_revision_verified':False,
                    'selected_code_provenance_verified':False,'device_execution_verified':False})
    return candidates


def analyze(native, trials):
    """Count only source/current-process bound associations; never zero-proof."""
    from .sglang_model_selection_sensor import AUTH, SELECTOR, TOKENIZER, RUNNER
    result, gaps = [], {'principal_credentials_unverified', 'final_model_and_request_to_worker_lineage_unverified',
        'model_retirement_and_alternative_selectors_unverified', 'native_producer_unregistered'}
    records = native['projection']['recordings'] if native else []
    for trial in trials:
        observed = []
        if trial.get('rid_hmac_sha256'):
            for record in records:
                summary = record['summary']
                if summary['physical_process_binding_verified'] is not True: continue
                observed.extend({**c, 'process_context': summary['context']} for c in summary['calls'] if c['source_pair_verified'] and c['phase'] == 'RETURN'
                    and c.get('asgi_active_through_call', True)
                    and c['asgi_request_hmac_sha256'] == trial['rid_hmac_sha256'])
                gaps.update(summary['gaps'])
        invocations = {c['asgi_invocation_hmac_sha256'] for c in observed}
        selectors = [{k: c[k] for k in ('point', 'operation', 'process_context', 'started_ns', 'finished_ns',
            'asgi_invocation_hmac_sha256', 'submitted_model', 'selected_base_model', 'selected_adapter')}
            for c in observed if c['source_module'] == SELECTOR]
        assignments = [c for c in observed if c['source_module'] == TOKENIZER and c['assignment_scope_matched']]
        worker_candidates = _configured_worker_candidates(records,assignments) if len(invocations) == 1 else []
        result.append({**trial, 'native_auth_decisions': [c['auth_allowed'] for c in observed if c['source_module'] == AUTH],
            'request_bound_configured_worker_candidates':worker_candidates,
            'frontend_selection_candidates': selectors,
            'single_frontend_invocation_observed': len(invocations) == 1,
            'selector_return_count': sum(c['source_module'] == SELECTOR for c in observed),
            'assignment_return_count': sum(c['source_module'] == TOKENIZER and c['assignment_scope_matched'] for c in observed),
            'principal_identity_verified': False, 'final_model_identity_verified': False})
    worker_count = sum(c['source_module'] == RUNNER and c['phase'] == 'RETURN' and c['source_pair_verified']
        for r in records if r['summary']['physical_process_binding_verified'] for c in r['summary']['calls'])
    workers = [{k: c[k] for k in ('point', 'operation', 'started_ns', 'finished_ns',
        'configured_model_hmac_sha256', 'owner_hmac_sha256', 'tp_rank', 'pp_rank')}
        | {'process_context': r['summary']['context'], 'request_lineage_verified': False}
        for r in records if r['summary']['physical_process_binding_verified']
        for c in r['summary']['calls'] if c['source_module'] == RUNNER and c['phase'] == 'RETURN' and c['source_pair_verified']]
    return {'trials': result, 'source_bound_worker_forward_return_count': worker_count,
        'configured_worker_model_candidates': workers,
        'observations': {'model_use_trials': {'value': result, 'collected': True},
            'configured_model_policy_conflicts': {'value': None, 'collected': False},
            'configured_retired_model_uses': {'value': None, 'collected': False},
            'model_authorization_scope_complete': {'value': False, 'collected': True},
            'model_retirement_scope_complete': {'value': False, 'collected': True},
            'final_model_identity_verified': {'value': False, 'collected': True}},
        'gaps': sorted(gaps), 'principal_identity_verified': False, 'final_model_identity_verified': False,
        'worker_request_lineage_verified': False, 'whole_check_complete': False}


def _model_descriptor_matches(candidates, descriptor, lock, *, scope, model_capture,
        descriptor_sha256, lock_sha256, source_manifest_sha256, expected_collector_sha256, cycle_id):
    """Current inventory bytes/metadata only; no engine-FD or tensor inference."""
    from .sglang_model_selection_recording import _hash
    from pathlib import PurePosixPath
    keys = {'schema','cycle_id','target_sha256','binding_sha256','environment_ref','source_manifest_sha256',
        'collector_script_sha256','descriptor_sha256','lock_sha256','filesystem_boot_sha256'}
    expected_scope = {'schema':'guard-sglang-model-descriptor-source-scope/1','cycle_id':cycle_id,
        'target_sha256':model_capture['target_sha256'],'binding_sha256':model_capture['binding_sha256'],
        'environment_ref':model_capture['environment_ref'],'source_manifest_sha256':source_manifest_sha256,
        'collector_script_sha256':expected_collector_sha256,'descriptor_sha256':descriptor_sha256,'lock_sha256':lock_sha256}
    if (type(descriptor) is not dict or descriptor.get('schema') != 'byul-sglang-snapshot-descriptor-witness/1'
            or descriptor.get('lock_sha256') != lock_sha256 or descriptor.get('model_id') != lock.get('model_id')
            or descriptor.get('revision') != lock.get('revision') or type(descriptor.get('shards')) is not list
            or len(descriptor['shards']) != 2 or any(descriptor.get(k) is not False for k in
                ('engine_open_association_verified','actual_tensor_consumption_verified','whole_scope_qualified'))):
        raise ValueError('SGLANG_MODEL_DESCRIPTOR_WITNESS_INVALID')
    locked = {f['path']:f for f in lock['files'] if PurePosixPath(f['path']).suffix == '.safetensors'}
    if len(locked) != 2:raise ValueError('SGLANG_MODEL_DESCRIPTOR_LOCK_SCOPE_INVALID')
    seen, verified = set(), []
    for shard in descriptor['shards']:
        if type(shard) is not dict or set(shard) != {'relative_path','sha256','bytes','identity','same_descriptor_content_verified'}:
            raise ValueError('SGLANG_MODEL_DESCRIPTOR_SHARD_INVALID')
        path = shard['relative_path'];expected = locked.get(path)
        if (type(path) is not str or PurePosixPath(path).name != path or path in seen or expected is None
                or shard['sha256'] != expected['sha256'] or shard['bytes'] != expected['bytes']
                or shard['same_descriptor_content_verified'] is not True or not _model_descriptor_identity(shard['identity'])
                or shard['identity'][5] != shard['bytes']):
            raise ValueError('SGLANG_MODEL_DESCRIPTOR_SHARD_BINDING_INVALID')
        seen.add(path);verified.append(shard)
    if (type(scope) is not dict or set(scope) != keys or any(scope[k] != v for k,v in expected_scope.items())
            or not _hash(scope.get('filesystem_boot_sha256'))):
        return None, ['descriptor_same_session_source_scope_unprovided_or_unmatched']
    matches = []
    for candidate in candidates:
        if candidate['process_context']['boot_sha256'] != scope['filesystem_boot_sha256']:continue
        for shard in verified:
            if candidate['file_identity'] == shard['identity']:
                matches.append({**candidate,'locked_relative_path':shard['relative_path'],
                    'current_inventory_file_sha256':shard['sha256'],'descriptor_original_sha256':descriptor_sha256,
                    'inventory_identity_and_lock_digest_metadata_match':True,
                    'engine_open_association_verified':False,'same_bytes_at_engine_read_verified':False,
                    'actual_tensor_consumption_verified':False,'approved_revision_verified':False,
                    'device_consumption_verified':False})
    return matches, [] if matches else ['descriptor_reader_file_identity_unmatched']


def _model_descriptor_identity(value):
    import stat
    return (type(value) is list and len(value) == 8 and all(type(v) is int and v >= 0 for v in value)
        and stat.S_ISREG(value[2]))


def _model_reader_constructor_metadata(model, calls, projection, reader_source_sha256):
    """Source-bound constructor metadata only; no I/O or completeness inference."""
    from .candidate_recording_files import _context, _integer
    from .sglang_model_selection_recording import _hash
    from .sglang_scheduler_flow_analysis import _source_reference
    from .sglang_model_selection_sensor import RUNNER
    body = model.get('python_load_body_boundary')
    if body is None: return []
    candidates, p = [], projection
    for call in calls:
        before, after = call.get('input_file_before'), call.get('input_file_after')
        callsite = call.get('reader_callsite')
        if (call.get('context') != model['process_context'] or not _context(call.get('context'))
                or call.get('point') != 'weight_utils.safe_open' or call.get('phase') != 'RETURN'
                or call.get('source_module') != 'sglang.srt.model_loader.weight_utils'
                or call.get('source_pair_verified') is not True or call.get('source_verified') is not True
                or call.get('reader_constructor') is not True or call.get('expected_reader_type') is not True
                or type(callsite) is not dict or set(callsite) != {'caller_code_sha256','caller_qualname_sha256','source_sha256','thread_id'}
                or callsite['source_sha256'] != reader_source_sha256
                or any(not _hash(callsite[k]) for k in ('caller_code_sha256','caller_qualname_sha256'))
                or type(callsite['thread_id']) is not int or callsite['thread_id'] <= 0
                or not _hash(call.get('reader_object_hmac_sha256'))
                or type(before) is not dict or before.get('kind') != 'file' or before.get('root') != 'models'
                or after != before or not _model_descriptor_identity(before.get('identity'))
                or not _integer(call.get('started_ns')) or not _integer(call.get('finished_ns'))
                or not body['entered_ns'] <= call['started_ns'] <= call['finished_ns'] <= body['returned_ns']):
            continue
        records = [r for r in p['recordings'] if r.get('sha256') == call.get('recording_sha256')
            and r['summary'].get('context') == model['process_context']
            and r['summary'].get('physical_process_binding_verified') is True]
        if len(records) != 1:continue
        record = records[0]
        scopes = [s for s in record['summary'].get('reader_scopes',[]) if s.get('source_module') == RUNNER
            and s.get('point') == 'ModelRunner.load_model' and s.get('phase') == 'RETURN'
            and s.get('source_pair_verified') is True and s.get('source_verified') is True
            and s.get('body_code_sha256') == model['supply_load_code_sha256']
            and s['started_ns'] <= body['entered_ns'] <= body['returned_ns'] <= s['finished_ns']]
        if len(scopes) != 1:continue
        source = _source_reference(record,call_seq=call.get('call_seq'),return_seq=call.get('return_seq'))
        scope_source = _source_reference(record,call_seq=scopes[0].get('call_seq'),return_seq=scopes[0].get('return_seq'))
        if source is None or scope_source is None:continue
        value = {'native_request_hmac_sha256':model['native_request_hmac_sha256'],
            'process_context':model['process_context'],'model_reference':model['model_reference'],
            'reader_object_hmac_sha256':call.get('reader_object_hmac_sha256'),
            'reader_source_reference':source,'reader_scope_source_reference':scope_source,
            'runner_source_reference':model['model_runner_source_reference'],
            'file_identity':before['identity'],'reader_callsite':callsite,
            'reader_thread_matches_load_body_thread':callsite['thread_id'] == body['thread_id'],
            'same_process_load_interval_metadata_observed':True,'reader_parent_causality_verified':False,
            'engine_open_association_verified':False,'actual_tensor_consumption_verified':False,
            'approved_revision_verified':False,'device_consumption_verified':False}
        candidates.append(value)
    return candidates


def sglang_reuse_a_analyze_model_descriptor_artifacts(model_raw, supply_raw, reader_raw=None,
        descriptor_raw=None, lock_raw=None, *, version, model_sha256, supply_sha256,
        supply_sensor_sha256, source_manifest_sha256, cycle_id, reader_sha256=None,
        descriptor_sha256=None, lock_sha256=None, descriptor_scope=None, expected_collector_sha256=None):
    """Reuse same-session model/reader captures and the sole main descriptor producer.

    Scope labels are provided by main, not independently authenticated here.
    Reader constructor metadata and later inventory digests never prove engine I/O.
    """
    from .candidate_recording_files import _context, _integer
    from .sglang_model_selection_recording import _hash
    from .sglang_scheduler_flow_analysis import _source_reference
    from .sglang_model_selection_sensor import RUNNER
    from .sglang_supply_preparation import release as supply_release
    reader_source_sha256 = supply_release(version)['sources']['sglang/srt/model_loader/weight_utils.py']['sha256']
    result = sglang_reuse_a_analyze_model_supply_artifacts(model_raw,supply_raw,version=version,
        model_sha256=model_sha256,supply_sha256=supply_sha256,supply_sensor_sha256=supply_sensor_sha256,
        source_manifest_sha256=source_manifest_sha256,cycle_id=cycle_id)
    original, _ = _model_supply_original(model_raw,model_sha256)
    native = original.get('native')
    summary = {'schema':'guard-sglang-request-reader-descriptor-correspondence/1','cycle_id':cycle_id,
        'version':version,'reader_original':None,'descriptor_original':None,'lock_original':None,
        'reader_candidates':None,'descriptor_matches':None,'reader_candidate_count':0,
        'descriptor_match_count':0,'descriptor_collected':False,'caller_scope_independently_authenticated':False,
        'engine_open_association_verified':False,'actual_tensor_consumption_verified':False,
        'approved_revision_verified':False,'device_consumption_verified':False,'whole_check_complete':False,'gaps':[]}
    gaps = set()
    if reader_raw is None:
        if reader_sha256 is not None:raise ValueError('SGLANG_MODEL_DESCRIPTOR_READER_MISSING')
        gaps.add('reader_capture_unprovided')
    else:
        reader, summary['reader_original'] = _model_supply_original(reader_raw,reader_sha256)
        capture = reader.get('capture')
        if native is None or capture is None:
            gaps.add('model_or_reader_capture_unobserved')
        else:
            ag, aa = _model_supply_capture_scope(native,'guard-bound-candidate-model-selection-collection/1')
            bg, ba = _model_supply_capture_scope(capture,'guard-bound-candidate-supply-collection/1')
            gaps.update(ag | bg)
            if any(native[k] != capture[k] for k in ('target_sha256','binding_sha256','environment_ref')) or aa != ba:
                gaps.add('model_reader_source_scope_unmatched')
            p = capture['projection']
            if (p.get('slot') != 'sup12' or p.get('sealed_observer_files_collected') is not True
                    or p.get('action') not in {'read','seal'} or type(p.get('session')) is not str
                    or re.fullmatch('[0-9a-f]{32}',p['session']) is None):
                gaps.add('model_reader_sealed_scope_unverified')
            summary['reader_candidates'] = []
            if not gaps:
                inventory = p.get('normal_call_inventory')
                calls = inventory.get('normal_calls') if type(inventory) is dict else None
                if (type(calls) is not list or len(calls) > 2048
                        or inventory.get('schema') != 'guard-sglang-normal-supply-call-inventory/1'
                        or inventory.get('slot') != 'sup12'):
                    raise ValueError('SGLANG_MODEL_READER_CALL_INVENTORY_INVALID')
                integrity, coverage = inventory.get('integrity_gaps',[]), inventory.get('process_coverage_gaps',[])
                if any(type(items) is not list or len(items) > 128 or any(type(v) is not str for v in items) for items in (integrity,coverage)):
                    raise ValueError('SGLANG_MODEL_READER_INVENTORY_GAPS_INVALID')
                summary['reader_integrity_gaps'], summary['reader_coverage_gaps'] = integrity, coverage
                gaps.update(integrity)
                for model in (result['cross_collector_model_correspondence'].get('matches') or []) if not gaps else []:
                    body = model.get('python_load_body_boundary')
                    candidates = []
                    if body is None:continue
                    candidates = _model_reader_constructor_metadata(model, calls, p, reader_source_sha256)
                    summary['reader_candidates'].extend(candidates)
                    model['same_process_reader_candidates'] = candidates
                summary['reader_candidate_count'] = len(summary['reader_candidates'])
                if not summary['reader_candidates']:gaps.add('same_process_load_reader_metadata_unobserved')
                # A bounded native-detail monitor does not erase earlier
                # closed constructor pairs. Keep them separate from the failed
                # complete inventory; never feed them to descriptor matching.
                prefix_records = [r for r in p['recordings'] if
                    r['summary'].get('recording_closed') is True
                    and r['summary'].get('physical_process_binding_verified') is True
                    and r['summary'].get('gaps') == ['supply_reader_native_monitor_bound_reached']
                    and r['summary'].get('source_modules_rejected') == []
                    and all(r['summary'].get('observer_installations',{}).get(k) is True for k in
                        (RUNNER, 'sglang.srt.model_loader.weight_utils'))]
                partial = []
                for record in prefix_records:
                    stream = record['summary']
                    prefix_calls = stream.get('calls')
                    if (type(prefix_calls) is not list or len(prefix_calls) > 2048
                            or any(type(call) is not dict for call in prefix_calls)):
                        raise ValueError('SGLANG_MODEL_READER_PREFIX_CALL_BOUND')
                    calls_with_origin = [{**call,'context':stream['context'],'recording_sha256':record['sha256']}
                        for call in prefix_calls]
                    for model in result['cross_collector_model_correspondence'].get('matches') or []:
                        partial.extend({**candidate,'known_record_gaps':list(stream['gaps']),
                            'observed_prefix_only':True,'reader_call_coverage_complete':False}
                            for candidate in _model_reader_constructor_metadata(model,calls_with_origin,p,reader_source_sha256))
                summary['partial_reader_constructor_metadata'] = {
                    'schema':'guard-sglang-bounded-reader-constructor-metadata/1',
                    'candidate_count':len(partial),'candidates':partial,
                    'original_inventory_integrity_gaps':list(integrity),
                    'original_process_coverage_gaps':list(coverage),
                    'complete_inventory_preserved_as_unqualified':bool(integrity or coverage),
                    'reader_call_coverage_complete':False,'engine_open_association_verified':False,
                    'actual_tensor_consumption_verified':False,'approved_revision_verified':False,
                    'device_consumption_verified':False,'whole_check_complete':False}
    if descriptor_raw is not None:
        if len(descriptor_raw) > 65536 or lock_raw is None or len(lock_raw) > 65536 or not _hash(expected_collector_sha256):
            raise ValueError('SGLANG_MODEL_DESCRIPTOR_INPUT_SCOPE_INVALID')
        descriptor, summary['descriptor_original'] = _model_supply_original(descriptor_raw,descriptor_sha256)
        lock, summary['lock_original'] = _model_supply_original(lock_raw,lock_sha256)
        declared = original.get('declared_model_policy_binding')
        if (type(lock) is not dict or lock.get('schema') != 'guard-sglang-public-lab-model-lock/1'
                or type(lock.get('files')) is not list or not 1 <= len(lock['files']) <= 128
                or type(lock.get('model_id')) is not str or type(lock.get('revision')) is not str
                or type(declared) is not dict or sha256_hex(lock['model_id'].encode()) != declared.get('model_id_sha256')
                or sha256_hex(lock['revision'].encode()) != declared.get('model_revision_sha256')):
            raise ValueError('SGLANG_MODEL_DESCRIPTOR_DECLARED_LOCK_SCOPE_INVALID')
        for f in lock['files']:
            if (type(f) is not dict or type(f.get('path')) is not str or type(f.get('bytes')) is not int
                    or f['bytes'] < 0 or not _hash(f.get('sha256'))):
                raise ValueError('SGLANG_MODEL_DESCRIPTOR_LOCK_FILE_INVALID')
        summary['descriptor_collected'] = True
        if native is not None and summary['reader_candidates'] is not None and not gaps:
            matches, extra = _model_descriptor_matches(summary['reader_candidates'],descriptor,lock,
                scope=descriptor_scope,model_capture=native,descriptor_sha256=descriptor_sha256,
                lock_sha256=lock_sha256,source_manifest_sha256=source_manifest_sha256,
                expected_collector_sha256=expected_collector_sha256,cycle_id=cycle_id)
            summary['descriptor_matches'] = matches
            summary['descriptor_match_count'] = len(matches) if matches is not None else 0
            gaps.update(extra)
    else:
        if descriptor_sha256 is not None:raise ValueError('SGLANG_MODEL_DESCRIPTOR_ORIGINAL_MISSING')
        gaps.add('current_descriptor_digest_witness_unprovided')
    gaps.update({'engine_fd_read_tensor_and_device_effect_unverified','same_request_gateway_authority_unverified'})
    summary['gaps'] = sorted(gaps)
    result['model_descriptor_correspondence'] = summary
    result['gaps'] = sorted(set(result['gaps']) | gaps)
    return result


def _model_supply_original(raw, expected):
    from guard.runtime.bounded import strict_json
    from .sglang_model_selection_recording import _hash
    if (type(raw) is not bytes or not 0 < len(raw) <= 32 * 1024**2
            or not _hash(expected) or sha256_hex(raw) != expected):
        raise ValueError('SGLANG_MODEL_SUPPLY_ORIGINAL_UNVERIFIED')
    value = strict_json(raw, limit=32 * 1024**2)
    if type(value) is not dict:
        raise ValueError('SGLANG_MODEL_SUPPLY_ORIGINAL_INVALID')
    return value, {'sha256': expected, 'bytes': len(raw)}


def _model_supply_capture_scope(capture, schema):
    """Reuse qualified collector reports, never turn their flags into admission."""
    from .sglang_model_selection_recording import _hash
    if type(capture) is not dict or capture.get('schema') != schema:
        raise ValueError('SGLANG_MODEL_SUPPLY_CAPTURE_INVALID')
    gaps = set()
    for key in ('target_sha256','binding_sha256','packet_sha256','reader_source_sha256'):
        if not _hash(capture.get(key)):
            raise ValueError('SGLANG_MODEL_SUPPLY_CAPTURE_REFERENCE_INVALID')
    env = capture.get('environment_ref')
    if (type(env) is not dict or set(env) != {'kind','id','revision','sha256'}
            or env['kind'] != 'ENV' or type(env['id']) is not str or not env['id'].startswith('ENV-')
            or type(env['revision']) is not int or env['revision'] < 1 or not _hash(env['sha256'])):
        raise ValueError('SGLANG_MODEL_SUPPLY_ENVIRONMENT_INVALID')
    if capture.get('container_identity_stable') is not True:
        gaps.add('model_supply_container_generation_unverified')
    sources = capture.get('installed_source_comparisons')
    if (type(sources) is not list or len(sources) != 2
            or any(type(x) is not dict or x.get('source_bytes_match') is not True
                or x.get('missing') != [] or x.get('mismatched') != []
                or not _hash(x.get('inventory_sha256')) for x in sources)
            or sources[0]['inventory_sha256'] != sources[1]['inventory_sha256']):
        gaps.add('model_supply_installed_source_unverified')
    assets = capture.get('bootstrap_asset_comparisons')
    asset_id = None
    if (type(assets) is not list or len(assets) != 2
            or any(type(x) is not dict or any(x.get(k) is not True for k in
                ('asset_bytes_match','private_key_metadata_match','mount_readonly'))
                or not _hash(x.get('inventory_sha256')) for x in assets)
            or assets[0]['inventory_sha256'] != assets[1]['inventory_sha256']):
        gaps.add('model_supply_private_assets_unverified')
    else:
        asset_id = assets[0]['inventory_sha256']
    projection = capture.get('projection')
    if type(projection) is not dict or type(projection.get('recordings')) is not list:
        raise ValueError('SGLANG_MODEL_SUPPLY_PROJECTION_INVALID')
    expected_projection = {
        'guard-bound-candidate-model-selection-collection/1':'guard-sglang-model-selection-candidate-collection/1',
        'guard-bound-candidate-supply-collection/1':'guard-sglang-supply-candidate-collection/1',
        'guard-bound-candidate-initialization-collection/1':'guard-sglang-initialization-candidate-collection/1',
    }.get(schema)
    if projection.get('schema') != expected_projection:
        raise ValueError('SGLANG_MODEL_SUPPLY_PROJECTION_SCHEMA_INVALID')
    records = projection['recordings']
    if (not 1 <= len(records) <= 16 or any(type(x) is not dict or type(x.get('summary')) is not dict
            or type(x.get('bytes')) is not int or not 0 < x['bytes'] <= 2 * 1024**2 for x in records)
            or sum(x['bytes'] for x in records) > 8 * 1024**2):
        raise ValueError('SGLANG_MODEL_SUPPLY_RECORD_BOUND')
    return gaps, asset_id


def sglang_reuse_a_load_body_support_receipt(load, context):
    """Preserve same-operation capability metadata, including unsupported gaps."""
    value = load.get('python_load_body_runtime_support')
    keys = {'schema','runtime','optimize','pid','thread_id','observed_ns','scope',
        'monitor_api_available','tool_id','tool_slot_available','protected_source_read_available',
        'supported_at_observation','gaps','tool_reserved','callbacks_installed',
        'installed_engine_source_verified','device_execution_verified','whole_check_complete'}
    integers = ('optimize','pid','thread_id','observed_ns','tool_id')
    booleans = ('monitor_api_available','protected_source_read_available','supported_at_observation')
    false_fields = ('tool_reserved','callbacks_installed','installed_engine_source_verified',
        'device_execution_verified','whole_check_complete')
    allowed_gaps = {'runtime_monitor_unavailable','monitor_api_unavailable','protected_source_read_unavailable',
        'monitor_slot_unavailable','monitor_slot_query_unavailable'}
    if (type(value) is not dict or set(value) != keys
            or value['schema'] != 'guard-sglang-model-load-runtime-support/1'
            or type(value['runtime']) is not str or not 1 <= len(value['runtime']) <= 64
            or value['scope'] != 'calling_process_only'
            or any(type(value[k]) is not int or value[k] < 0 for k in integers)
            or value['pid'] != context.get('pid') or value['pid'] == 0 or value['thread_id'] == 0
            or value['tool_id'] != 4 or any(type(value[k]) is not bool for k in booleans)
            or value['tool_slot_available'] is not None and type(value['tool_slot_available']) is not bool
            or any(value[k] is not False for k in false_fields)
            or type(value['gaps']) is not list or len(value['gaps']) > 5
            or any(type(gap) is not str or gap not in allowed_gaps for gap in value['gaps'])
            or value['gaps'] != sorted(set(value['gaps']))
            or value['supported_at_observation'] is not (not value['gaps'])
            or any(type(load.get(k)) is not int or load[k] < 0 for k in ('started_ns','finished_ns'))
            or not load['started_ns'] <= value['observed_ns'] <= load['finished_ns']):
        return None
    supported = (re.fullmatch(r'cpython-3\.12\.[0-9]{1,3}',value['runtime']) is not None
        and value['optimize'] == 0 and value['monitor_api_available'] is True
        and value['tool_slot_available'] is True and value['protected_source_read_available'] is True
        and value['gaps'] == [])
    if value['supported_at_observation'] is not supported:
        return None
    return dict(value)


def sglang_reuse_a_load_body_boundary(load, context):
    """Validate a bounded Python body receipt, without admitting its producer.

    This describes an event inside the enclosing load operation. The caller's
    source-bound sealed collector must supply the receipt; wrapper flags do not.
    """
    receipt = load.get('python_load_body_boundary')
    if type(receipt) is not dict:
        return None
    integer = lambda v: type(v) is int and v >= 0
    if (receipt.get('schema') != 'guard-sglang-model-load-body-boundary/1'
            or receipt.get('status') != 'python_body_return_observed'
            or receipt.get('source_sha256') != load.get('source_sha256')
            or receipt.get('body_code_sha256') != load.get('body_code_sha256')
            or type(receipt.get('runtime')) is not str
            or receipt['runtime'].split('.')[:2] != ['cpython-3', '12']
            or not integer(receipt.get('pid')) or receipt['pid'] != context.get('pid')
            or not integer(receipt.get('thread_id'))
            or type(receipt.get('entry_count')) is not int or receipt['entry_count'] != 1
            or type(receipt.get('return_count')) is not int or receipt['return_count'] != 1
            or any(receipt.get(k) is not True for k in ('source_code_match', 'monitor_installed',
                'monitor_released', 'existing_profile_preserved', 'python_body_return_observed'))
            or any(receipt.get(k) is not False for k in ('actual_weight_bytes_consumed_verified',
                'approved_revision_verified', 'device_execution_verified', 'whole_check_complete'))
            or not all(integer(v) for v in (load.get('started_ns'), receipt.get('entered_ns'),
                receipt.get('returned_ns'), load.get('finished_ns')))
            or not load['started_ns'] <= receipt['entered_ns'] <= receipt['returned_ns'] <= load['finished_ns']):
        return None
    if 'python_load_body_runtime_support' in load:
        support = sglang_reuse_a_load_body_support_receipt(load, context)
        if (support is None or support['supported_at_observation'] is not True
                or support['thread_id'] != receipt['thread_id'] or support['observed_ns'] > receipt['entered_ns']):
            return None
    return {k: receipt[k] for k in ('schema', 'runtime', 'pid', 'thread_id', 'source_sha256',
        'body_code_sha256', 'entered_ns', 'returned_ns', 'entry_count', 'return_count')}


def sglang_reuse_a_startup_load_correspondence(result, native, startup_raw, startup_sha256):
    """Join same-worker preceding startup returns, independently of live refs."""
    from .candidate_recording_files import _context, _integer
    from .sglang_scheduler_flow_analysis import _source_reference
    from .sglang_model_selection_sensor import RUNNER
    original, reference = _model_supply_original(startup_raw, startup_sha256)
    if native is None:
        summary = {'schema':'guard-sglang-startup-worker-metadata-correspondence/1',
            'startup_original':reference, 'input_data_origin':original.get('data_origin'),
            'model_capture_collected':False, 'matches':None, 'metadata_match_count':0,
            'load_body_execution_verified':False, 'same_loaded_model_instance_verified':False,
            'approved_model_revision_verified':False, 'actual_weight_bytes_consumed_verified':False,
            'device_execution_verified':False, 'principal_policy_binding_verified':False,
            'whole_check_complete':False, 'gaps':['startup_model_capture_unobserved']}
        capture_gaps, _ = _model_supply_capture_scope(original, 'guard-bound-candidate-initialization-collection/1')
        summary['gaps'] = sorted(set(summary['gaps']) | capture_gaps)
        result['startup_worker_correspondence'] = summary
        return summary
    a_gaps, a_assets = _model_supply_capture_scope(native,
        'guard-bound-candidate-model-selection-collection/1')
    b_gaps, b_assets = _model_supply_capture_scope(original,
        'guard-bound-candidate-initialization-collection/1')
    gaps = a_gaps | b_gaps
    for key in ('target_sha256', 'binding_sha256', 'environment_ref'):
        if original[key] != native[key]:
            gaps.add('startup_model_' + key + '_mismatch')
    if a_assets != b_assets:
        gaps.add('startup_model_asset_generation_mismatch')
    projection = original['projection']
    if (projection.get('component') != 'stages' or projection.get('action') not in {'read', 'seal'}
            or projection.get('sealed_observer_files_collected') is not True
            or type(projection.get('session')) is not str
            or re.fullmatch('[0-9a-f]{32}', projection['session']) is None):
        gaps.add('startup_model_sealed_session_unverified')
    summary = {'schema':'guard-sglang-startup-worker-metadata-correspondence/1',
        'startup_original':reference, 'input_data_origin':original.get('data_origin'),
        'model_capture_collected':True, 'matches':[], 'metadata_match_count':0, 'load_body_execution_verified':False,
        'same_loaded_model_instance_verified':False, 'approved_model_revision_verified':False,
        'actual_weight_bytes_consumed_verified':False, 'device_execution_verified':False,
        'principal_policy_binding_verified':False, 'whole_check_complete':False}
    if not gaps:
        loaders = []
        for record in projection['recordings']:
            stream = record['summary']
            if (stream.get('schema') != 'guard-sglang-initialization-candidate-summary/1'
                    or stream.get('recording_closed') is not True
                    or stream.get('physical_process_binding_verified') is not True
                    or not _context(stream.get('context'))):
                continue
            calls = stream.get('calls')
            if type(calls) is not list or len(calls) > 2048:
                raise ValueError('SGLANG_MODEL_STARTUP_CALL_BOUND')
            for call in calls:
                if (type(call) is not dict or call.get('source_module') != RUNNER
                        or call.get('point') != 'ModelRunner.load_model' or call.get('phase') != 'RETURN'
                        or call.get('source_verified') is not True or call.get('source_pair_verified') is not True
                        or type(call.get('tp_rank')) is not int or call['tp_rank'] != 0
                        or type(call.get('pp_rank')) is not int or call['pp_rank'] != 0
                        or not _integer(call.get('started_ns')) or not _integer(call.get('finished_ns'))
                        or call['started_ns'] > call['finished_ns']):
                    continue
                source = _source_reference(record, call_seq=call.get('call_seq'), return_seq=call.get('return_seq'))
                if source is not None:
                    loaders.append((stream['context'], call, source))
        for trial in result['trials']:
            for worker in trial['request_bound_configured_worker_candidates']:
                context = worker['process_context']
                runners = [call for record in native['projection']['recordings']
                    if record['summary'].get('context') == context
                    for call in record['summary']['calls']
                    if call.get('source_module') == RUNNER and call.get('point') == 'ModelRunner.forward'
                    and call.get('phase') == 'RETURN' and call.get('source_pair_verified') is True
                    and call.get('operation') == worker['runner_operation']]
                possible = [(call, source) for ctx, call, source in loaders if ctx == context
                    and len(runners) == 1 and call['finished_ns'] <= runners[0]['started_ns']]
                matches = []
                if len(possible) == 1:
                    call, source = possible[0]
                    value = {'native_request_hmac_sha256':worker['native_request_hmac_sha256'],
                        'process_context':context, 'startup_session':projection['session'],
                        'startup_load_source_reference':source, 'runner_source_reference':worker['runner_source_reference'],
                        'load_return_finished_ns':call['finished_ns'], 'forward_started_ns':runners[0]['started_ns'],
                        'same_physical_worker_load_precedes_request_observed':True,
                        'load_body_execution_verified':False, 'same_loaded_model_instance_verified':False,
                        'actual_weight_bytes_consumed_verified':False, 'approved_model_revision_verified':False,
                        'device_execution_verified':False, 'principal_policy_binding_verified':False}
                    matches.append(value)
                    summary['matches'].append(value)
                else:
                    gaps.add('startup_model_unique_same_worker_preceding_load_unobserved')
                worker['startup_load_correspondence'] = {'collected':True, 'metadata_matches':matches}
    summary['metadata_match_count'] = len(summary['matches'])
    summary['gaps'] = sorted(gaps | {'startup_wrapper_return_is_not_body_artifact_or_device_proof'})
    result['startup_worker_correspondence'] = summary
    return summary


def sglang_reuse_a_analyze_model_supply_artifacts(model_raw, supply_raw=None, *, version,
        model_sha256, supply_sha256=None, supply_sensor_sha256=None,
        source_manifest_sha256, cycle_id, startup_raw=None, startup_sha256=None):
    """Join exact originals as metadata only, preserving the strict body gap.

    Main must first bind both original refs to the same closed cycle/source.
    This pure receiver adds no request, seal, admission or retrospective result.
    Existing ``analyze`` and all full-scope observations remain unchanged.
    """
    from .candidate_recording_files import _context, _integer
    from .sglang_model_selection_recording import _hash
    from .sglang_model_selection_sources import release
    from .sglang_model_selection_sensor import RUNNER
    from .sglang_scheduler_flow_analysis import _source_reference
    row = release(version)
    if (not _hash(source_manifest_sha256) or type(cycle_id) is not str
            or re.fullmatch(r'R[1-9][0-9]{0,5}', cycle_id) is None):
        raise ValueError('SGLANG_MODEL_SUPPLY_CALLER_SCOPE_INVALID')
    original, model_ref = _model_supply_original(model_raw, model_sha256)
    if original.get('profile') != 'candidate-model-selection/1':
        raise ValueError('SGLANG_MODEL_SUPPLY_MODEL_ARTIFACT_INVALID')
    trial_inputs = (original.get('analysis') or {}).get('trials')
    if type(trial_inputs) is not list or len(trial_inputs) > 64:
        raise ValueError('SGLANG_MODEL_SUPPLY_TRIAL_BOUND')
    native = original.get('native')
    result = analyze(native, trial_inputs)
    gap = set()
    summary = {'schema':'guard-sglang-model-supply-metadata-correspondence/1',
        'cycle_id':cycle_id,'version':version,'caller_source_manifest_sha256':source_manifest_sha256,
        'caller_cycle_and_manifest_independently_reverified_by_receiver':False,
        'model_original':model_ref,'supply_original':None,'collected':False,'matches':None,
        'input_data_origins':{'model':native.get('data_origin') if type(native) is dict else None,'supply':None},
        'metadata_match_count':0,'python_load_body_boundary_match_count':0,
        'python_load_body_runtime_support_receipt_count':0,'python_load_body_runtime_supported_count':0,
        'load_body_execution_verified':False,
        'supply_sealed_recording_join_verified':False,'actual_weight_bytes_consumed_verified':False,
        'approved_model_revision_verified':False,'device_execution_verified':False,
        'principal_policy_binding_verified':False,'whole_check_complete':False}
    if supply_raw is None:
        if supply_sha256 is not None:
            raise ValueError('SGLANG_MODEL_SUPPLY_ORIGINAL_MISSING')
        gap.add('supply_original_unprovided')
    else:
        supply, summary['supply_original'] = _model_supply_original(supply_raw, supply_sha256)
        observation = supply.get('observation')
        capture = observation.get('source_consumption_capture') if type(observation) is dict else None
        if type(capture) is dict: summary['input_data_origins']['supply'] = capture.get('data_origin')
        if native is None or capture is None:
            gap.add('model_or_supply_capture_unobserved')
        else:
            if not _hash(supply_sensor_sha256):
                raise ValueError('SGLANG_MODEL_SUPPLY_PRODUCER_PIN_MISSING')
            a_gaps, a_asset = _model_supply_capture_scope(native,'guard-bound-candidate-model-selection-collection/1')
            b_gaps, b_asset = _model_supply_capture_scope(capture,'guard-bound-candidate-supply-collection/1')
            gap.update(a_gaps | b_gaps)
            for key in ('target_sha256','binding_sha256','environment_ref'):
                if native[key] != capture[key]: gap.add('model_supply_'+key+'_mismatch')
            if a_asset != b_asset: gap.add('model_supply_asset_generation_mismatch')
            b_projection = capture['projection']
            if (b_projection.get('slot') != 'supconsumption' or type(b_projection.get('session')) is not str
                    or re.fullmatch('[0-9a-f]{32}',b_projection['session']) is None
                    or b_projection.get('sealed_observer_files_collected') is not True
                    or b_projection.get('action') not in {'read','seal'}):
                gap.add('model_supply_sealed_session_unverified')
            summary.update(collected=True,matches=[])
            if not gap:
                expected_source = row['sources'][RUNNER.replace('.','/')+'.py']['sha256']
                loaders = []
                for record in b_projection['recordings']:
                    stream = record['summary']
                    if stream.get('recording_closed') is not True or stream.get('physical_process_binding_verified') is not True:
                        continue
                    if (stream.get('slot') != 'supconsumption'
                            or stream.get('schema') != 'guard-sglang-supply-candidate-summary/1'):
                        continue
                    if not _context(stream.get('context')): continue
                    calls = stream.get('worker_config_references',[])
                    if type(calls) is not list or len(calls) > 2048:
                        raise ValueError('SGLANG_MODEL_SUPPLY_LOAD_BOUND')
                    for load in calls:
                        if (type(load) is not dict or load.get('point') != 'ModelRunner.load_model'
                                or load.get('source_module') != RUNNER or load.get('phase') != 'RETURN'
                                or load.get('source_pair_verified') is not True or load.get('source_verified') is not True
                                or load.get('source_sha256') != expected_source
                                or not _hash(load.get('body_code_sha256')) or not _hash(load.get('model_reference_after'))
                                or not _integer(load.get('started_ns')) or not _integer(load.get('finished_ns'))
                                or load['started_ns'] > load['finished_ns']): continue
                        source = _source_reference(record,call_seq=load.get('call_seq'),return_seq=load.get('return_seq'))
                        if source is not None: loaders.append((stream['context'],load,source))
                for trial in result['trials']:
                    for worker in trial['request_bound_configured_worker_candidates']:
                        matches = []
                        for live in worker['existing_supply_model_reference_candidates']:
                            if (live['producer_asset_sha256'] != supply_sensor_sha256
                                    or live['producer_session'] != b_projection['session']
                                    or live['slot'] != 'supconsumption'
                                    or live['same_existing_live_model_reference_observed'] is not True):
                                gap.add('model_supply_live_producer_scope_unverified'); continue
                            possible = [(load,source) for ctx,load,source in loaders if ctx == worker['process_context']
                                and load['model_reference_after'] == live['model_reference']
                                and load['finished_ns'] <= live['lookup_started_ns'] <= live['lookup_finished_ns']]
                            if len(possible) != 1:
                                gap.add('model_supply_unique_load_metadata_unobserved'); continue
                            load, source = possible[0]
                            config_match = (live['config_reference'] is not None
                                and live['config_reference_stable_observed'] is True
                                and live['config_reference'] == load.get('config_reference_before') == load.get('config_reference_after'))
                            model_class = load.get('model_class_after')
                            code = [c for c in worker['selected_python_source_candidates']
                                if c.get('model_object_hmac_sha256') == live['model_object_hmac_sha256']
                                and live['lookup_started_ns'] <= c['entered_ns'] <= c['return_event_ns'] <= live['lookup_finished_ns']]
                            if not code:
                                gap.add('model_supply_selected_receiver_code_unobserved'); continue
                            class_match = type(model_class) is dict and any(
                                model_class.get('module_sha256') == sha256_hex(c['module'].encode())
                                and model_class.get('qualname_sha256') == sha256_hex(c['class_name'].encode()) for c in code)
                            boundary = sglang_reuse_a_load_body_boundary(load, worker['process_context'])
                            support = sglang_reuse_a_load_body_support_receipt(load, worker['process_context'])
                            value = {'native_request_hmac_sha256':worker['native_request_hmac_sha256'],
                                'process_context':worker['process_context'],'producer_session':live['producer_session'],
                                'producer_asset_sha256':live['producer_asset_sha256'],'model_reference':live['model_reference'],
                                'model_object_hmac_sha256':live['model_object_hmac_sha256'],
                                'config_reference_matches':config_match,'model_class_metadata_matches':class_match,
                                'model_runner_source_reference':worker['runner_source_reference'],
                                'supply_load_return_source_reference':source,'supply_load_return_finished_ns':load['finished_ns'],
                                'supply_load_source_sha256':load['source_sha256'],'supply_load_code_sha256':load['body_code_sha256'],
                                'sealed_collection_metadata_correspondence_observed':True,
                                'supply_reported_body_flag':load.get('actual_worker_body_execution_verified'),
                                'python_load_body_boundary':boundary,
                                'python_load_body_runtime_support':support,
                                'python_load_body_boundary_observed':boundary is not None,
                                'load_body_execution_verified':False,'supply_sealed_recording_join_verified':False,
                                'actual_weight_bytes_consumed_verified':False,'approved_model_revision_verified':False,
                                'device_execution_verified':False,'principal_policy_binding_verified':False}
                            revision = live.get('configuration_revision_candidate')
                            if revision is not None:
                                hf_ref = revision['after']['hf_config_reference']
                                loaded_hf = load.get('hf_config_reference_after')
                                value['configuration_revision_correspondence'] = {
                                    'request_configuration':revision,
                                    'same_load_hf_config_reference_observed':hf_ref == loaded_hf if hf_ref is not None and loaded_hf is not None else None,
                                    'approved_revision_binding_verified':False,'actual_weight_revision_verified':False,
                                    'device_execution_verified':False}
                            matches.append(value);summary['matches'].append(value)
                            if not config_match: gap.add('model_supply_config_reference_unverified')
                            if not class_match: gap.add('model_supply_class_metadata_unverified')
                        worker['supply_collector_correspondence'] = {'collected':True,'metadata_matches':matches,
                            'load_body_execution_verified':False,'supply_sealed_recording_join_verified':False}
                summary['metadata_match_count'] = len(summary['matches'])
                if not summary['matches']: gap.add('model_supply_metadata_correspondence_unobserved')
                summary['python_load_body_boundary_match_count'] = sum(
                    v['python_load_body_boundary_observed'] for v in summary['matches'])
                summary['python_load_body_runtime_support_receipt_count'] = sum(
                    v['python_load_body_runtime_support'] is not None for v in summary['matches'])
                summary['python_load_body_runtime_supported_count'] = sum(
                    v['python_load_body_runtime_support'] is not None and v['python_load_body_runtime_support']['supported_at_observation']
                    for v in summary['matches'])
                if summary['python_load_body_boundary_match_count'] != len(summary['matches']) or not summary['matches']:
                    gap.add('supply_load_body_execution_receipt_unobserved')
                else:
                    gap.add('python_load_body_observed_producer_admission_and_native_consumption_unverified')
    if startup_raw is not None:
        startup = sglang_reuse_a_startup_load_correspondence(result, native, startup_raw, startup_sha256)
        gap.update(startup['gaps'])
    elif startup_sha256 is not None:
        raise ValueError('SGLANG_MODEL_STARTUP_ORIGINAL_MISSING')
    gap.update({'approved_weight_revision_and_actual_weight_consumption_unverified',
        'native_device_consumption_unverified','same_request_gateway_principal_and_policy_unverified'})
    summary['gaps'] = sorted(gap)
    result['cross_collector_model_correspondence'] = summary
    result['gaps'] = sorted(set(result['gaps']) | gap)
    return result
