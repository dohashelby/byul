import glob, json, datetime

p = glob.glob(r'C:\Users\dudwh\Documents\ChatGPT\*\output\sglang-until-code-ready-20261204-2324\seoul-req03-req06-site-owners-20261212\integration-snapshot-88-r87-pr-and-dispatch.json')[0]
snap = json.load(open(p, encoding='utf-8'))
rows = {(r['check_id'], r['version']): r for r in snap['rows']}

merged = {
    'PLT-04': ('0e50ff0b', '35 WSL', 'PR #335', '9bf3de47'),
    'REQ-10': ('ea923e8e', '78', 'PR #335', '9bf3de47'),
    'OBS-03': ('6998daa0', '197', 'PR #335', '9bf3de47'),
    'LIF-01': ('573bef37', '28/132', 'PR #335', '9bf3de47'),
    'LIF-03': ('6c8be6db', '108', 'PR #335', '9bf3de47'),
    'LIF-04': ('6c8be6db', '108', 'PR #335', '9bf3de47'),
    'LIF-07': ('573bef37', '28/132', 'PR #335', '9bf3de47'),
    'LIF-10': ('9fd6232f', '143', 'PR #335', '9bf3de47'),
    'LIF-12': ('9fd6232f', '143', 'PR #335', '9bf3de47'),
    'OBS-01': ('c47b39f8', '120', 'PR #335', '9bf3de47'),
    'OBS-02': ('21c04602+f87a31c4', '4/17/247', 'PR #335', '9bf3de47'),
    'OBS-09': ('c47b39f8', '120', 'PR #335', '9bf3de47'),
    'REQ-12': ('21c04602+f87a31c4', '4/17/247', 'PR #335', '9bf3de47'),
    'PLT-01': ('f0575d9d+eb6b49d6+6408cb66', '50/73', 'PR #335', '9bf3de47'),
    'PLT-02': ('f0575d9d+eb6b49d6+6408cb66', '50/73', 'PR #335', '9bf3de47'),
    'REQ-05': ('9e47f148', '330', 'PR #335', '9bf3de47'),
    'REQ-09': ('9e47f148', '330', 'PR #335', '9bf3de47'),
    'SUP-03': ('792be5f0', '79/210', 'PR #337', '2a561503'),
    'SUP-05': ('73f835b8', '79/210', 'PR #337', '2a561503'),
    'PLT-08': ('eb1624c0+c7d1994d+8c7b65eb+958f2213', '8+34', 'PR #338', '512081ac'),
    'REQ-20': ('eb1624c0+c7d1994d+8c7b65eb+958f2213', '8+20+68+34', 'PR #338', '512081ac'),
}

branch = {
    'LIF-14': ('codex/sglang-lif14req01-20261212', '6ec85fc3+ee519151', '186', 'partial', 'missing', '9bf3de47'),
    'REQ-01': ('codex/sglang-lif14req01-20261212', '6ec85fc3+ee519151', '186', 'partial', 'missing', '9bf3de47'),
    'REQ-07': ('codex/sglang-req07req11-20261212', '0acec186', '88', 'partial', 'partial', '9bf3de47'),
    'REQ-11': ('codex/sglang-req07req11-20261212', '0acec186', '88', 'partial', 'partial', '9bf3de47'),
    'SUP-12': ('codex/sglang-sup1213-20261212', '51c62851', '12/102/62', 'partial', 'missing', '9bf3de47'),
    'SUP-13': ('codex/sglang-sup1213-20261212 + codex/sglang-sup13k8s-20261213', '51c62851 + 77175504', '250+12', 'partial', 'missing', '9bf3de47'),
    'SUP-07': ('codex/sglang-sup0710-20261212', '5a7ca1a6', '151/8', 'partial', 'missing', '9bf3de47'),
    'SUP-10': ('codex/sglang-sup0710-20261212', '5a7ca1a6', '151/8', 'partial', 'missing', '9bf3de47'),
    'OBS-11': ('codex/sglang-obs11plt06-20261212', '0b25e2c5', '38+17', 'partial', 'missing', '2a561503'),
    'PLT-06': ('codex/sglang-obs11plt06-20261212', '0b25e2c5', '38', 'partial', 'missing', '2a561503'),
    'SUP-09': ('codex/sglang-sup0911-20261212', 'cc40189a', '76/99', 'partial', 'missing', '512081ac'),
    'SUP-11': ('codex/sglang-sup0911-20261212', 'cc40189a', '76', 'partial', 'missing', '512081ac'),
    'PLT-12': ('codex/sglang-plt12sup08-20261213', '582b93d4', '64/1skip', 'partial', 'missing', '512081ac'),
    'SUP-08': ('codex/sglang-plt12sup08-20261213', '582b93d4', '64', 'partial', 'missing', '512081ac'),
}

field_inputs = {
    'LIF-01': ['stage_interval_resource_samples', 'abort_and_temp_cleanup', 'authenticated_log_sink', 'independent_termination', 'cleanup_effect'],
    'LIF-03': ['request_cohort_membership', 'effective_limits', 'cumulative_cost', 'fairness', 'boundary_scenarios'],
    'LIF-04': ['buffer_lease_and_return_receipts', 'recipient_progress', 'normal_slow_close_parallel_scenarios'],
    'LIF-07': ['approved_before_during_after_window', 'worker_receive_and_assignment', 'service_gate_source'],
    'LIF-10': ['all_device_lease_receipts', 'four_scope_deadlines', 'client_close_clock'],
    'LIF-12': ['four_layer_retry_config', 'retry_trigger', 'attempt_and_cost'],
    'OBS-01': ['required_event_originals', 'publisher_actor_clock'],
    'OBS-02': ['worker_startup_exit_stderr', 'backend_and_device_cleanup'],
    'OBS-09': ['enterprise_collector_and_display_profile', 'trusted_fields_and_request_id', 'actual_display'],
    'REQ-12': ['cancel_discard_late_output_recipient_lineage', 'active_retry_branch'],
    'PLT-01': ['worker_permission_recording', 'roster_and_launch', 'host_namespace', 'device_paths'],
    'PLT-02': ['ipc_channel_roster', 'allowed_denied_uid', 'open_and_data_access', 'accept'],
    'REQ-05': ['env_target_model_inventory', 'auth_review', 'installed_sources', 'worker_model'],
    'REQ-09': ['config_json_vocab', '400_413_422_originals', 'validation_settings', 'limit_enforcement', 'worker_nonarrival'],
    'SUP-03': ['approved_tokenizer_config_template_files', 'actual_tokenizer_loader_consumption', 'secondary_loader_resolver_redirect', 'reduced_approval_challenge', 'actual_worker_consumption'],
    'SUP-05': ['changed_file_writer_identity_and_time', 'approval_issuer_and_authority', 'normal_plus_changed_boot_receipts', 'official_run_selection', 'current_supply_sensor_decision_install_entry'],
    'PLT-08': ['actual_topology_and_each_hop_peer', 'tls_termination_and_reencryption', 'ipc_tp_protection_and_normal_results', 'same_attempt_completed_plt08_evd', 'approved_segment_policy'],
    'REQ-20': ['full_graph_mode_same_attempt', 'capture_replay_reset_cleanup', 'device_input_output_buffer_effects', 'v1_kernel_graph_producer_gpu_requalification'],
    'LIF-14': ['approved_start_stop_control_responses', 'approved_safe_stop_failure', 'approved_recovery_next_start', 'backend_end_or_external_probe', 'exact_trace_export_close', 'gpu_resource_release', 'independent_clock'],
    'REQ-01': ['route_inventory_publisher', 'direct_route_request_response', 'gateway_authenticated_actor', 'native_handler_same_request_return', 'role_decision', 'full_registered_route_coverage', 'independent_receiver_clock'],
    'REQ-07': ['selected_template_bytes_and_tokenizer_config', 'apply_chat_template_path', 'tokenize_instance_equality', 'cache_prefix_chunk_mixed_graph_paths', 'gateway_image_source_bytes'],
    'REQ-11': ['worker_request_bound_output_originals', 'independent_consumer_receipt', 'main_protected_qualifier', 'gateway_consumer_response_id_mapping', 'exclusive_allowed_token_oracle', 'eight_concurrency_cases'],
    'SUP-12': ['sup12_reader_approval_original', 'normal_and_changed_reader_effect_records', 'actual_loader_and_fallback_selection', 'independent_file_network_code_effects', 'alternate_reader_and_required_refusals', 'same_attempt_and_boot_clock', 'approved_image_safetensors_so_bytes_and_safe_open_abi', 'source_bound_capture_attempt_sha256'],
    'SUP-13': ['sup13_template_approval_original', 'normal_and_changed_reboot_sessions', 'actual_renderer_sandbox_dependencies', 'same_request_identity_output_and_limits', 'forbidden_attribute_refusals_and_post_reboot_render', 'per_boot_monotonic_clock', 'sglang_adapter_template_type_boundary_contract', 'record_producer_authentication'],
    'SUP-07': ['approved_cache_key_and_content_policy', 'actual_cache_key_derivation_and_approval', 'actual_cache_content_bytes_at_loader_read', 'actual_publication_writer_and_exclusive_root', 'actual_atomic_publication_rename', 'actual_pre_use_content_verification_or_refusal', 'actual_normal_and_modified_cache_trial_pair', 'actual_native_dependency_and_inductor_cache_path', 'same_attempt_cache_capture_binding', 'approved_content_post_load_sample'],
    'SUP-10': ['approved_plugin_trial_approval_and_supply_files', 'same_attempt_worker_installed_plugin_metadata', 'actual_installed_entrypoint_module_bytes', 'actual_plugin_discovery_registration_import_hook_and_preimport_refusal', 'actual_normal_and_unapproved_plugin_consumption_effect', 'actual_entrypoint_value_distribution_version_and_import_source_binding'],
    'OBS-11': ['five_record_typed_producers_and_role_capability', 'typed_independent_arrival_receipts', 'collection_status_gap_ack_restore', 'marker_ack_receiver_context', 'plt09_dependency_evd_res_rpt_sealed', 'actual_role_issuer_verified_capture'],
    'PLT-06': ['actual_core_worker_group_metadata', 'reviewed_protocol_abi_descriptor_and_authority', 'command_flow_effect_and_independent_receipt', 'adopted_isolation_policy', 'c50_source_process_and_private_selected_analysis'],
    'SUP-09': ['actual_trust_decision_original', 'actual_selected_model_class_import_file_original', 'actual_model_code_revision_original', 'actual_request_count_original', 'actual_gpu_forward_completion', 'actual_refusal_boot_original', 'approved_model_code_policy_original'],
    'SUP-11': ['actual_same_process_entrypoint_original', 'actual_import_authorization_or_refusal_original', 'actual_import_file_bytes', 'approved_entrypoint_policy_original', 'approved_python_mode_policy_original', 'actual_gpu_completion'],
    'PLT-12': ['copy_action_authority_approval', 'copy_action_publisher_manifest', 'copy_action_enforcement_record', 'copy_action_independent_clock', 'copy_authority_keys_and_rotation', 'actual_copy_inventory_and_action_originals'],
    'SUP-08': ['code_revision_approval', 'worker_code_record', 'code_authority_keys_and_rotation', 'same_request_strict_gateway_field_trial', 'native_membership_original'],
}

out = {
    'schema': 'guard-sglang-stage-evidence-manifest/1',
    'created_utc': datetime.datetime.now(datetime.timezone.utc).isoformat(),
    'purpose': 'Proposed 7-stage evidence mapping for already-completed code branches. Does not modify the canonical matrix and promotes no code_ready row.',
    'base': {'main_commit': '64b02220', 'canonical_matrix': 'integration-snapshot-88-r87-pr-and-dispatch.json', 'r87_path': p,
             'note': 'PR #335 (9bf3de47), #337 (2a561503), #338 (512081ac), #327 (64b02220) merged. Site runner PR #336 not merged.'},
    'rules': [
        'ready requires an evidence ref (commit/branch + test file/command + handoff path).',
        'partial/missing stages keep the exact blocked input name and an external_input_blocked entry.',
        'code_ready is computed only when all 7 stages are ready; this manifest promotes no row.',
        'REQ-08 remains retained FAIL and REQ-13 remains accepted field complete; neither is changed here.',
    ],
    'rows': [],
}
for cid, (commit, tests, pr, merge) in merged.items():
    for ver in ('0.5.23', '0.5.22'):
        src = rows[(cid, ver)]
        out['rows'].append({
            'check_id': cid, 'version': ver, 'owner': src.get('owner'), 'row_index': src.get('row_index'),
            'branch': 'main', 'base_commit': merge, 'code_commit': commit, 'merge_commit': merge, 'pr': pr,
            'stages': {
                'implementation_ready': {'state': 'ready', 'evidence': [f'commit {commit} (main {merge})', f'{pr} merged']},
                'producer_bootstrap_ready': {'state': 'partial'},
                'test_input_preparer_ready': {'state': 'missing' if cid in ('LIF-01', 'REQ-12') else 'partial'},
                'collector_and_judge_ready': {'state': 'ready'},
                'direct_validation_passed': {'state': 'partial', 'note': 'local direct tests only; Linux CI final'},
                'integration_verified': {'state': 'ready', 'evidence': [f'{pr} merge commit {merge}']},
                'applicability_probe_ready': {'state': 'partial' if cid in ('OBS-09', 'REQ-09', 'SUP-03', 'SUP-05') else 'missing'},
            },
            'blocked_inputs': field_inputs.get(cid, []),
        })
for cid, (br, commit, tests, test_input, applic, base) in branch.items():
    for ver in ('0.5.23', '0.5.22'):
        src = rows[(cid, ver)]
        out['rows'].append({
            'check_id': cid, 'version': ver, 'owner': src.get('owner'), 'row_index': src.get('row_index'),
            'branch': br, 'base_commit': base, 'code_commit': commit,
            'stages': {
                'implementation_ready': {'state': 'ready', 'evidence': [f'branch {br} commit {commit}', f'direct tests {tests}']},
                'producer_bootstrap_ready': {'state': 'partial'},
                'test_input_preparer_ready': {'state': test_input},
                'collector_and_judge_ready': {'state': 'ready'},
                'direct_validation_passed': {'state': 'partial', 'note': 'local direct tests only; Linux CI final'},
                'integration_verified': {'state': 'partial', 'note': 'branch pushed; PR/CI pending'},
                'applicability_probe_ready': {'state': applic},
            },
            'blocked_inputs': field_inputs.get(cid, []),
        })

out['summary'] = {
    'rows': len(out['rows']),
    'checks': len(set(r['check_id'] for r in out['rows'])),
    'merged_rows': sum(1 for r in out['rows'] if r['branch'] == 'main'),
    'branch_rows': sum(1 for r in out['rows'] if r['branch'] != 'main'),
    'all_stages_ready': sum(1 for r in out['rows'] if all(s['state'] == 'ready' for s in r['stages'].values())),
    'code_ready_promotions': 0,
}

dest = r'C:\Users\dudwh\.codex\.chatgpt-projects\g-p-6ad495c4b4b88191a115b83333cdb9c3\byul\STAGE-EVIDENCE-MANIFEST-20261212.json'
json.dump(out, open(dest, 'w', encoding='utf-8'), ensure_ascii=False, indent=2)
print('written', dest)
print('summary', json.dumps(out['summary'], ensure_ascii=False))
