"""Register SGLang without loading observation or engine dependencies."""

from functools import partial
from importlib import import_module
from pathlib import Path

# The built-in SGLang provider carries the release data and stock-campaign admission
# (2026-12-13); this extension adds its owned contracts on top of it.
from guard.adapters.engine_provider import SglangProvider
from guard.adapters.openai_engine import SGLangAdapter

from .catalog import (
    OWNED_COHORT_BUDGET_IMPL, OWNED_STORED_ORIGINALS_IMPL, RELEASES,
    SAVED_GATEWAY, SAVED_GATEWAY_IMPL, SAVED_USAGE_IMPL,
)

_OWNED_EVIDENCE_CONTRACTS = frozenset({
    "sglang_owned_identity_gateway_collector",
    "sglang_owned_buffer_inputs", "sglang_owned_model_authorization_inputs",
    "sglang_owned_buffer_sites", "sglang_owned_buffer_session",
    "sglang_owned_buffer_capture", "sglang_owned_buffer_trial_collector",
    "sglang_owned_buffer_install_bootstrap", "sglang_owned_buffer_loader_bootstrap",
    "sglang_owned_identity_cohort_bind", "sglang_owned_identity_cohort_bootstrap",
    "sglang_owned_identity_cohort_attempt_markers",
    "sglang_owned_retry_inputs", "sglang_owned_retry_trial_collector",
    "sglang_owned_input_gateway_cohort", "sglang_owned_input_gateway_shapes",
    "sglang_owned_input_matrix_normal_inputs", "sglang_owned_input_matrix_source_probe",
    "sglang_owned_model_input_cohort", "sglang_owned_model_cohort_bootstrap",
    "sglang_owned_asgi_send_wait", "sglang_owned_input_boundaries",
    "sglang_owned_model_descriptor", "sglang_owned_termination_receipts",
    "sglang_owned_termination_producer_join", "sglang_owned_termination_scope_deadlines",
    "sglang_owned_termination_completion",
    "sglang_owned_retry_source_join", "sglang_owned_retry_attempt_cost_join",
    "sglang_owned_retry_run_binding", "sglang_owned_retry_effective_join",
    "sglang_owned_retry_effective", "sglang_owned_identity_source_bundle",
    "sglang_owned_identity_session", "sglang_owned_identity_parse",
    "sglang_owned_exact_selection_bind", "sglang_owned_identity_capture",
    "sglang_owned_request_lifetime", "sglang_owned_request_options_bind",
    "sglang_owned_request_terminal_lineage", "sglang_owned_active_retry_branch",
    "sglang_owned_request_window_parse", "sglang_owned_request_window_gate",
    "sglang_owned_sampling_inputs", "sglang_owned_template_inputs",
    "sglang_owned_input_session", "sglang_owned_input_parse",
    "sglang_owned_model_session", "sglang_owned_model_exact_selection_bind", "sglang_owned_model_parse",
    "sglang_owned_tokenizer_control_request", "sglang_owned_token_fixture", "sglang_owned_field_inputs",
    "sglang_owned_strict_gateway_preflight", "sglang_owned_field_trials", "sglang_owned_strict_code_executor",
    "sglang_owned_input_exact_selection_bind",
    "sglang_owned_input_native_membership", "sglang_owned_input_membership_capture",
    "sglang_owned_input_cohort_selection_bind", "sglang_owned_input_cohort_bootstrap",
    "sglang_owned_reused_input_cohort_prepare", "sglang_owned_token_fixture_preparer",
    "sglang_owned_gateway_permit_records", "sglang_owned_gateway_app_class",
    "sglang_owned_live_target_identity",
    "sglang_owned_case_pipe_publisher", "sglang_owned_case_pipe_relay",
    "sglang_owned_normal_code_candidates", "sglang_owned_approved_normal_code",
    "sglang_owned_strict_reused_executor", "sglang_owned_reused_trials", "sglang_owned_normal_input_receipt",
    "sglang_owned_reused_trial_collector", "sglang_owned_reused_normal_originals",
    "sglang_owned_gateway_case_binding",
    "sglang_owned_gateway_case_header",
    "sglang_owned_identity_route_probe",
    "sglang_owned_identity_trial_plan",
    "sglang_owned_renderer_input_candidates",
    "sglang_owned_renderer_originals",
    "sglang_owned_renderer_review",
    "sglang_owned_sampling_capture",
    "sglang_owned_sampling_case_review",
    "sglang_owned_sampling_frontend_review",
    "sglang_owned_sampling_health_original",
    "sglang_owned_sampling_health_request",
    "sglang_owned_sampling_health_review",
    "sglang_owned_sampling_host_review",
    "sglang_owned_sampling_install_spec",
    "sglang_owned_sampling_normalized_host",
    "sglang_owned_sampling_parse",
    "sglang_owned_sampling_processing_review",
    "sglang_owned_sampling_processing_site",
    "sglang_owned_sampling_route_probe",
    "sglang_owned_sampling_session_prepare",
    "sglang_owned_sampling_trial_cohort",
    "sglang_owned_sampling_trial_collector",
    "sglang_owned_sampling_trial_native_review",
    "sglang_owned_sampling_trial_plan",
    "sglang_owned_sampling_trials_executor",
    "sglang_owned_sampling_worker_bootstrap",
    "sglang_owned_sampling_worker_site",
    "sglang_owned_template_case_review",
    "sglang_owned_template_count_inputs",
    "sglang_owned_template_count_preflight",
    "sglang_owned_template_count_probe",
    "sglang_owned_template_count_projection",
    "sglang_owned_template_native_review",
    "sglang_owned_template_route_probe",
    "sglang_owned_template_trial_cohort",
    "sglang_owned_template_trial_collector",
    "sglang_owned_template_trial_plan",
    "sglang_owned_template_trials_executor",
    "sglang_owned_token_forward_model_candidates",
    "sglang_owned_token_forward_review",
    "sglang_owned_token_forward_sources",
    "sglang_owned_token_transfer_candidates",
    "sglang_owned_token_transfer_review",
    "sglang_owned_token_transfer_sources",
    "sglang_owned_token_witness_review",
})

_OBSERVATION_CONTRACTS = {
    "sglang_owned_req08_observation_preparation": (".req08_field", "prepare_req08_observation"),
    "sglang_owned_req08_worker_assets": (".req08_field", "prepare_req08_worker_assets"),
    "sglang_owned_req08_env_s_deployment": (".req08_env_s_startup", "prepare_req08_env_s_deployment"),
    "sglang_owned_req08_env_s_startup_control": (".req08_env_s_startup", "Req08StartupControl"),
    "sglang_owned_req08_env_s_gateway_deployment": (".req08_gateway_deployment", "prepare_req08_gateway_deployment"),
    "sglang_owned_req08_env_s_campaign": (".req08_campaign", "execute_req08_env_s_campaign"),
    "sglang_owned_req08_node_stage": (".req08_node_staging", "stage_req08_node"),
    "sglang_owned_req08_kubernetes_deployments": (".req08_kubernetes_deployment", "Req08KubernetesDeployments"),
    "sglang_owned_req08_gateway_preparation": (".req08_field", "prepare_req08_gateway"),
    "sglang_owned_req08_env_s_gateway_observer": (".req08_field", "prepare_req08_env_s_gateway_observer"),
    "sglang_owned_req08_native_collection": (".req08_field", "collect_req08_native"),
    "sglang_owned_req08_run_preparation": (".req08_run", "prepare_req08_run"),
    "sglang_owned_req08_transport_preparation": (".req08_transport", "prepare_req08_transport"),
    "sglang_owned_startup_exit_preparation": (".native_b.startup_exit", "prepare_startup_exit_collection"),
    "sglang_owned_startup_exit_recipe": (".native_b.startup_exit", "startup_exit_collection_contract"),
    "sglang_owned_obs02_surviving_exit_collection": (".obs02_exit_collection", "collect_obs02_exit"),
    "sglang_owned_termination_session": (".native_b.termination", "prepare_termination_session"),
    "sglang_owned_termination_bootstrap": (".native_b.termination", "termination_bootstrap_contract"),
    "sglang_owned_termination_bundle": (".native_b.termination", "write_termination_bundle"),
    "sglang_owned_obs02_termination_launch": (".obs02_termination_launch", "prepare_obs02_termination_launch"),
    "sglang_owned_current_termination_evidence": (".native_b.termination_analysis", "current_termination_evidence_inputs"),
    "sglang_owned_armed_exit_preparation": (".native_b.armed_exit", "prepare_armed_exit_collection"),
    "sglang_owned_armed_exit_recipe": (".native_b.armed_exit", "armed_exit_contract"),
    "sglang_owned_armed_exit_review": (".native_b.armed_exit", "project_armed_exit"),
    "sglang_owned_obs02_armed_exit_collection": (".obs02_armed_collection", "collect_armed_exit"),
    "sglang_owned_historical_startup_cause_evidence": (".native_b.historical_cause", "historical_startup_cause_evidence_inputs"),
    "sglang_owned_config_use_original_replay": (".native_b.config_replay", "replay_config_use_evidence"),
    "sglang_owned_config_use_original_executor": (".native_b.config_executor", "ConfigUseReplayExecutor"),
    "sglang_owned_obs02_parser_launch": (".obs02_parser_launch", "prepare_selected_parser_launch"),
    "sglang_owned_response_source_probe_preparation": (".native_c.response_installation", "prepare_response_source_probe"),
    "sglang_owned_response_source_collect": (".response_source_collection", "collect_selected_response_sources"),
    "sglang_owned_response_source_probe_review": (".native_c.response_installation", "review_response_source_probe"),
    "sglang_owned_response_case_inputs": (".native_c.response_preparation", "response_case_inputs"),
    "sglang_owned_response_case_report": (".native_c.response_report", "review_response_report"),
    "sglang_owned_req13_run_preparation": (".req13_run", "prepare_req13_run"),
    "sglang_owned_req13_run": (".req13_run", "execute_req13_run"),
    "sglang_owned_req13_startup_run": (".req13_owned_startup", "execute_req13_owned_startup"),
    "sglang_owned_req13_seoul_run": (".req13_seoul", "execute_req13_seoul"),
    "sglang_owned_req13_native_launch": (".native_c.response_native", "prepare_native_response_launch"),
    "sglang_owned_req13_native_bootstrap": (".native_c.response_native", "prepare_native_response_bootstrap"),
    "sglang_owned_req13_native_session": (".native_c.response_native", "open_native_session"),
    "sglang_owned_req13_startup_launch": (".req13_launch", "prepare_req13_launch"),
    "sglang_owned_req13_startup_session": (".native_c.response_startup", "open_native_startup_session"),
    "sglang_owned_kubernetes_log_originals": (".native_c.log_kubernetes_reader", "collect_kubernetes_log_originals"),
    "sglang_owned_kubernetes_log_report": (".native_c.log_kubernetes_reader", "review_kubernetes_log_report"),
    "sglang_owned_req13_native_report": (".native_c.response_native_review", "review_native_response_report"),
    "sglang_owned_code_authority": (".native_a.sglang_reuse_a_code_authority", "load_code_authority"),
    "sglang_owned_code_revision_approval": (".native_a.sglang_reuse_a_code_authority", "prepare_approval"),
    "sglang_owned_worker_code_record": (".native_a.sglang_reuse_a_code_authority", "prepare_worker_record"),
    "sglang_owned_obs02_process_tree_input": (".native_b.process_tree", "prepare_process_tree_input"),
    "sglang_owned_obs02_process_tree_recipe": (".native_b.process_tree", "process_tree_recipe"),
    "sglang_owned_obs02_process_tree_collection": (".native_b.process_tree", "collect_process_tree"),
    "sglang_owned_obs02_selected_normal_originals": (".obs02_startup_control", "retain_selected_normal_originals"),
    "sglang_owned_obs02_selected_rejection_originals": (".obs02_rejection_originals", "retain_selected_rejection_originals"),
    "sglang_observed_response_content_factory": (".native_c.response_wire", "observed_response_factory"),
    "sglang_response_wire_report": (".native_c.response_wire_report", "review_response_wire_report"),
    "sglang_loaded_response_handler": (".native_c.response_loading", "inspect_loaded_response_handler"),
    "sglang_loaded_response_pair": (".native_c.response_loading", "review_loaded_response_pair"),
    "sglang_log_collection_preparation": (".native_c.log_collection", "prepare_log_collection"),
    "sglang_log_original_collection": (".native_c.log_collection", "collect_log_originals"),
    "sglang_collected_log_report": (".native_c.log_collection_report", "review_collected_log_report"),
    "sglang_owned_response_case_factory": (".native_c.response_execution", "response_content_factory"),
    "sglang_owned_obs02_parser_recipe": (".native_b.parser_support", "parser_support_contract"),
    "sglang_owned_obs02_configuration_episode": (".native_b.parser_effects", "review_configuration_episode"),
    "sglang_owned_obs02_archive_episode": (".native_b.parser_evidence", "configuration_episode_evidence_files"),
    "sglang_owned_obs02_replay_episode": (".native_b.parser_evidence", "replay_configuration_episode_files"),
    "sglang_owned_obs02_review_episode_archive": (".obs02_episode_archive", "review_episode_archive"),
    "sglang_owned_bound_field_original_review": (".native_c.field_originals", "review_bound_field_original"),
    "sglang_owned_field_source_report_review": (".native_c.field_originals", "review_field_report"),
    "sglang_owned_saved_log_projection_review": (".native_c.log_originals", "review_saved_log_projection"),
    "sglang_owned_saved_log_report_review": (".native_c.log_originals", "review_saved_log_report"),
    "sglang_owned_startup_error_report_review": (".native_c.startup_log_report", "review_startup_error_report"),
    "sglang_owned_config_use_review": (".native_b.config_use", "review_config_use"),
    "sglang_owned_config_use_evidence_inputs": (".native_b.config_use", "config_use_evidence_inputs"),
    "sglang_owned_obs02_release_selected_parser": (".obs02_release_control", "release_selected_parser"),
    "sglang_owned_obs02_selected_startup_inputs": (".obs02_startup_control", "prepare_selected_startup"),
    "sglang_owned_obs02_selected_normal_stop": (".obs02_startup_control", "execute_selected_normal_stop"),
    "sglang_owned_obs02_selected_cohort_stop": (".obs02_startup_control", "execute_selected_normal_cohort_stop"),
    "sglang_owned_startup_fixture_prepare": (".native_b.startup_trial_analysis", "prepare_startup_fixture"),
    "sglang_owned_startup_source_fixture": (".native_b.startup_trial_analysis", "startup_fixture_contract"),
    "sglang_owned_startup_fixture_replay": (".native_b.startup_trial_analysis", "replay_startup_fixture_files"),
    "sglang_owned_req08_run": (".req08_run", "execute_req08_run"),
    "sglang_owned_record_artifact_preparation": (".native_b.record_selection", "prepare_record_selection"),
    "sglang_owned_record_artifact_review": (".native_b.record_selection", "review_record_selection"),
    "sglang_owned_record_set_preparation": (".native_b.record_set", "prepare_record_set"),
    "sglang_owned_record_set_collection": (".supply_native", "collect_native_record_set"),
    "sglang_owned_worker_body_file_correspondence": (".native_b.source_consumption", "correlate_worker_body_files"),
    "sglang_owned_sup04_source_launch": (".sup04_source_launch", "prepare_source_launch"),
    "sglang_owned_gateway_auth_preparation": (".native_c.gateway_auth", "prepare_gateway_auth"),
    "sglang_owned_gateway_auth_collection": (".native_c.gateway_auth_collection", "capture_gateway"),
    "sglang_owned_gateway_auth_read_arrivals": (".native_c.gateway_auth_arrival", "review_gateway_arrivals"),
    "sglang_owned_gateway_auth_launch_preparation": (".native_c.gateway_auth_launch", "prepare_launch"),
    "sglang_owned_gateway_auth_launch_begin": (".native_c.gateway_auth_launch", "begin_launch"),
    "sglang_owned_req03_strict_gateway_launch": (".req03_gateway_launch", "prepare_runtime_launch"),
    "sglang_owned_req03_private_probe_preparation": (".req03_private_probe", "prepare_private_probe"),
    "sglang_owned_sup04_loaded_dependency_preparation": (".native_b.loaded_dependencies", "prepare_loaded_dependencies"),
    "sglang_owned_sup04_loaded_dependency_recipe": (".native_b.loaded_dependencies", "loaded_dependencies_contract"),
    "sglang_owned_sup04_worker_dependency_preflight": (".native_b.worker_dependency_preflight", "worker_dependency_preflight_contract"),
    "sglang_owned_sup04_worker_dependency_join": (".native_b.worker_dependency_join", "correlate_worker_dependency_export"),
    "sglang_owned_sup04_actual_admission_review": (".supply_live_admission", "review_actual_deployment_admission"),
    "sglang_owned_req03_run_preparation": (".req03_campaign", "prepare_req03_campaign"),
    "sglang_owned_req03_study_preparation": (".req03_campaign", "prepare_req03_study"),
    "sglang_owned_req03_current_target": (".req03_campaign", "open_req03_current_target"),
    "sglang_owned_req03_held_program": (".req03_owned_startup", "held_startup"),
    "sglang_owned_req03_deployment_preview": (".req03_deployment_preflight", "prepare_req03_deployment"),
    "sglang_owned_req03_owned_startup": (".req03_owned_startup", "execute_req03_owned_startup"),
    "sglang_owned_req03_seoul_run": (".req03_seoul_owner", "run_req03_seoul"),
    "sglang_owned_req06_seoul_preparation": (".stored_seoul_owner", "prepare_req06_seoul"),
    "sglang_owned_req06_seoul_run": (".stored_seoul_owner", "run_req06_seoul"),
    "sglang_owned_req03_native_engine_preparation": (".req03_campaign", "prepare_req03_native_engine"),
    "sglang_owned_req03_run": (".req03_campaign", "execute_req03_campaign"),
    "sglang_owned_auth_subject_inputs": (".native_c.auth_subject_inputs", "prepare_subject_inputs"),
    "sglang_owned_role_authorization_check": (".native_c.role_authorization", "propose_check"),
    "sglang_owned_role_source_report_review": (".native_c.role_report", "review_role_report"),
    "sglang_owned_role_gateway_auth_join": (".native_c.role_probe", "join_role_gateway_auth"),
    "sglang_owned_usage_activity_preparation": (".native_c.usage_activity", "prepare_usage_activity"),
    "sglang_owned_usage_activity_recording": (".native_c.usage_activity", "parse_usage_activity"),
    "sglang_owned_usage_activity_collection": (".native_c.usage_activity_collection", "activity_reader"),
    "sglang_owned_usage_activity_packet": (".native_c.usage_activity_collection", "project_activity_packet"),
    "sglang_owned_observed_auth_http_preparation": (".native_c.auth_http_observed", "prepare_observed_auth_http"),
    "sglang_owned_observed_auth_http_assets": (".native_c.auth_http_observed", "observed_auth_http_assets"),
    "sglang_owned_observed_auth_http_recording": (".native_c.auth_http_observed", "read_observed_auth_http"),
    "sglang_owned_observed_native_auth_http_join": (".native_c.auth_http_observed", "join_observed_native_auth_http"),
    "sglang_owned_selected_native_pod_collection": (".native_pod_collection", "collect_selected_native"),
    "sglang_owned_selected_model_pod_collection": (".native_pod_collection", "collect_selected_model_inputs"),
    "sglang_owned_selected_log_pod_collection": (".log_native_pod", "collect_selected_log"),
    "sglang_owned_replay_log_pod_original": (".log_native_pod", "replay_selected_log_original"),
    "sglang_owned_profiler_control": (".native_b.profiler_control", "normal_profiler_control_contract"),
    "sglang_owned_profiler_trace_input": (".native_b.profiler_trace", "prepare_trace_input"),
    "sglang_owned_profiler_trace_recipe": (".native_b.profiler_trace", "trace_metadata_contract"),
    "sglang_owned_profiler_trace_correspondence": (".native_b.profiler_trace", "correlate_profiler_trace"),
    "sglang_owned_profiler_session": (".native_b.profiler_session", "profiler_session_evidence_inputs"),
    "sglang_owned_profiler_session_trace": (".native_b.profiler_session", "correlate_session_trace"),
    "sglang_owned_profiler_session_bootstrap": (".native_b.profiler", "profiler_session_bootstrap_inputs"),
    "sglang_owned_profiler_control_join": (".native_b.profiler_control_join", "profiler_control_join_evidence_inputs"),
    "sglang_owned_req01_direct_route_join": (".native_c.req01_originals", "req01_join_evidence_inputs"),
    "sglang_owned_graph_runner_source_inventory": (".native_b.graph_runner_inventory", "graph_runner_source_inventory_contract"),
    "sglang_owned_native_collection": (".native_b.collector", "collect_native_session"),
    "sglang_owned_model_input_collection": (".native_b.collector", "collect_model_inputs"),
    "sglang_owned_cache_lineage": (".native_b.cache_lineage", "analyze_cache_publication"),
    "sglang_owned_renderer_consumption": (".native_b.renderer_consumption", "analyze_renderer_consumption"),
    "sglang_owned_reader_parent_results": (".native_b.reader_parent_results", "analyze_parent_results"),
    "sglang_owned_supply_installation_review": (".supply_installation", "review_supply_installation"),
    "sglang_owned_installation_inventory": (".native_b.installation", "installation_contract"),
    "sglang_owned_installation_consumption": (".native_b.installation_consumption", "correlate_installation_consumption"),
    "sglang_owned_reader_trial_inputs": (".native_b.reader_trials", "prepare_trial_input"),
    "sglang_owned_reader_trial_recipe": (".native_b.reader_trial_analysis", "reader_trial_contract"),
    "sglang_owned_reader_trial_evidence": (".native_b.reader_trial_analysis", "header_trial_evidence_inputs"),
    "sglang_owned_sup12_reader_approval": (".native_b.supply_reader_effects", "prepare_reader_approval"),
    "sglang_owned_sup12_reader_effect_review": (".native_b.supply_reader_effects", "review_reader_effects"),
    "sglang_owned_sup13_template_approval": (".native_b.template_supply_session", "prepare_template_approval"),
    "sglang_owned_sup13_template_session_review": (".native_b.template_supply_session", "review_template_sessions"),
    "sglang_owned_selected_installation_inventory": (".supply_pod", "collect_supply_inventory"),
    "sglang_owned_selected_artifact_inventory": (".native_b.artifacts", "artifact_contract"),
    "sglang_owned_bound_artifact_inventory": (".supply_pod", "collect_supply_artifacts"),
    "sglang_owned_native_scope_preparation": (".native_b.native_scope", "prepare_native_scope"),
    "sglang_owned_native_scope_review": (".native_b.native_scope", "review_native_scope"),
    "sglang_owned_study_installation_review": (".supply_study", "review_study_installation"),
    "sglang_owned_deployment_trial_preparation": (".supply_admission", "prepare_admission_trial"),
    "sglang_owned_publish_supply_archive": (".supply_archive", "publish_supply_archive"),
    "sglang_owned_execute_prepared_supply": (".supply_run", "execute_prepared_supply_run"),
    "sglang_owned_egress_policy_capture": (".native_c.egress_policy", "capture_policy_inventory"),
    "sglang_owned_egress_policy_review": (".native_c.egress_policy", "review_policy_inventory"),
    "sglang_owned_platform_preparation": (".native_c.platform_preparation", "prepare_platform_probe"),
    "sglang_owned_platform_review": (".native_c.platform_review", "review_platform_metadata"),
    "sglang_owned_store_api_support": (".native_c.owned_support", "probe_owned_api"),
    "sglang_owned_store_subject_inputs": (".native_c.owned_support", "prepare_owned_subjects"),
    "sglang_owned_store_observation_support": (".native_c.owned_contract_probe", "probe_store_observation_contract"),
    "sglang_owned_copy_inputs": (".native_c.copy_inputs", "prepare_copy_inputs"),
    "sglang_owned_copy_review": (".native_c.copy_inputs", "review_copy_action_inputs"),
    "sglang_owned_copy_action_approval": (".native_c.copy_action_authority", "prepare_approval"),
    "sglang_owned_copy_action_publisher": (".native_c.copy_action_authority", "prepare_publisher"),
    "sglang_owned_copy_action_enforcer": (".native_c.copy_action_authority", "prepare_enforcer"),
    "sglang_owned_copy_action_clock": (".native_c.copy_action_authority", "prepare_clock"),
    "sglang_owned_copy_action_authority_review": (".native_c.copy_action_authority", "review_copy_action_authority"),
    "sglang_owned_field_original_review": (".native_c.field_scope", "review_field_original"),
    "sglang_owned_recorded_gateway_role_review": (".native_c.gateway_role_review", "review_recorded_gateway_roles"),
    "sglang_owned_native_auth_support": (".native_c.native_auth", "probe_native_auth_source"),
    "sglang_owned_native_auth_session": (".native_c.native_auth", "prepare_native_auth"),
    "sglang_owned_native_auth_recording": (".native_c.native_auth", "parse_native_auth"),
    "sglang_owned_auth_http_preparation": (".native_c.auth_http", "prepare_auth_http"),
    "sglang_owned_auth_http_assets": (".native_c.auth_http", "auth_http_assets"),
    "sglang_owned_auth_http_recording": (".native_c.auth_http", "read_auth_http"),
    "sglang_owned_native_auth_http_join": (".native_c.auth_http", "join_native_auth_http"),
    "sglang_owned_metadata_handler_support": (".native_c.metadata_handler", "probe_metadata_handler_source"),
    "sglang_owned_metadata_handler_session": (".native_c.metadata_handler", "prepare_metadata_handler"),
    "sglang_owned_metadata_handler_recording": (".native_c.metadata_handler", "parse_metadata_handler"),
    "sglang_owned_metadata_auth_http_join": (".native_c.metadata_handler", "join_metadata_auth_http"),
    "sglang_owned_usage_exporter_selection": (".native_c.usage_selection", "prepare_exporter_selection"),
    "sglang_owned_usage_exporter_selection_recording": (".native_c.usage_selection", "parse_exporter_selection"),
    "sglang_owned_permission_effects_preparation": (".native_c.permission_effects", "prepare_permission_effects"),
    "sglang_owned_permission_effects_review": (".native_c.permission_effects", "review_permission_effects"),
    "sglang_owned_worker_permission_preparation": (".native_c.worker_permission_binding", "prepare_worker_permission"),
    "sglang_owned_worker_permission_review": (".native_c.worker_permission_binding", "review_worker_permission"),
    "sglang_owned_worker_trust_markers": (".native_c.worker_trust_markers", "review_worker_trust_markers"),
    "sglang_owned_obs11_five_record_closure": (".obs11_closure", "review_five_record_closure"),
    "sglang_owned_worker_protocol_effect_join": (".native_c.worker_protocol_effect", "review_worker_protocol_effects"),
    "sglang_owned_channel_policy_binding": (".native_c.channel_peers", "bind_channel_policy"),
    "sglang_owned_channel_inventory_preparation": (".native_c.channel_inventory", "prepare_channel_inventory"),
    "sglang_owned_channel_inventory_review": (".native_c.channel_inventory", "review_channel_inventory"),
    "sglang_owned_model_code_policy_approval": (".native_b.model_code_policy", "prepare_model_code_approval"),
    "sglang_owned_model_code_policy_review": (".native_b.model_code_policy", "review_model_code_policy"),
    "sglang_owned_model_code_policy_original_review": (".native_b.model_code_policy", "review_model_code_policy_original"),
    "sglang_owned_python_mode_policy_approval": (".native_b.python_mode_policy", "prepare_python_mode_approval"),
    "sglang_owned_python_mode_policy_review": (".native_b.python_mode_policy", "review_python_mode_policy"),
    "sglang_owned_python_mode_policy_original_review": (".native_b.python_mode_policy", "review_python_mode_policy_original"),
}


class SGLangProvider(SglangProvider):
    def __init__(self):
        super().__init__("sglang", SGLangAdapter)

    def executor(self, executor, implementation, version=None):
        if (implementation == "sglang-stored-seoul-site-v1" and executor == "stored_responses"
                and version in RELEASES.values()):
            from .stored_seoul_owner import stored_site_factory

            return stored_site_factory
        if (implementation == "sglang-owned-copy-action-files-v1"
                and executor == "required_event_record"
                and version in RELEASES.values()):
            from .native_c.copy_action_files import selected_copy_action_file_factory

            return selected_copy_action_file_factory
        if (implementation == "sglang-selected-installed-log-originals-v1" and executor == "log_analysis"
                and version in RELEASES.values()):
            from .native_c.log_installed_factory import selected_log_analysis_factory

            return selected_log_analysis_factory
        if (implementation in ("sglang-owned-req13-field-v1", "sglang-owned-req13-native-field-v1")
                and executor == "response_content"
                and version in RELEASES.values()):
            from .req13_run import req13_field_factory

            return req13_field_factory
        if (implementation == "sglang-owned-req03-field-v1" and executor == "role_route"
                and version in RELEASES.values()):
            from .req03_campaign import req03_field_factory

            return req03_field_factory
        if (implementation == "sglang-owned-req08-field-v1" and executor == "input_validation"
                and version in RELEASES.values()):
            from .req08_run import req08_field_factory

            return req08_field_factory
        if (implementation == "sglang-owned-role-route-response-receipts-v1" and executor == "role_route"
                and version in RELEASES.values()):
            from .native_c.role_probe_execution import observed_role_route_factory

            return observed_role_route_factory
        if (implementation == "sglang-owned-file-export-activity-originals-v1" and executor == "boundary_egress"
                and version in RELEASES.values()):
            from .native_c.usage_activity_execution import file_activity_factory

            return file_activity_factory
        if (implementation == "sglang-owned-upstream-role-route-v1" and executor == "role_route"
                and version in RELEASES.values()):
            from .native_c.role_route_execution import role_route_factory

            return role_route_factory
        if (implementation == "sglang-owned-supply-execution-v1" and executor == "container_config"
                and version in RELEASES.values()):
            from .supply_execution import supply_execution_factory

            return supply_execution_factory
        if (implementation == "sglang-owned-permission-effects-v1" and executor == "container_config"
                and version in RELEASES.values()):
            from .native_c.permission_effects import permission_factory

            return permission_factory
        if (implementation == SAVED_GATEWAY_IMPL and version in RELEASES.values()
                and executor in SAVED_GATEWAY.values()):
            return partial(_saved_gateway, executor)
        if (version in RELEASES.values() and (executor, implementation) in (
                ("stream_buffer", OWNED_COHORT_BUDGET_IMPL),
                ("stream_buffer", "sglang-owned-buffer-recording"),
                ("input_validation", "sglang-owned-input-matrix-normal"),
                ("input_validation", "sglang-owned-strict-code-selection"),
                ("input_validation", "sglang-owned-strict-reused-input"),
                ("sampling_validation", "sglang-owned-sampling-trials"),
                ("sampling_validation", "sglang-owned-two-phase-sampling"),
                ("request_binding", "sglang-owned-identity-Gateway"),
                ("template_validation", "sglang-owned-template-trials"))):
            from .native_a.sglang_reuse_a_factory import executor_factory

            return executor_factory(executor, implementation, version)
        if implementation == OWNED_STORED_ORIGINALS_IMPL and executor == "stored_responses" and version in RELEASES.values():
            from .native_c import stored_factory

            return stored_factory
        if implementation == SAVED_USAGE_IMPL and executor == "boundary_egress" and version in RELEASES.values():
            from .native_c.usage_review import usage_factory

            return usage_factory
        if (implementation == "sglang-owned-normal-startup-episode-archive-v1" and executor == "observation_state"
                and version in RELEASES.values()):
            from .native_b.normal_episode_executor import normal_startup_episode_factory

            return normal_startup_episode_factory
        if (implementation == "sglang-owned-profiler-trace-originals-v1" and executor == "profiler_observation"
                and version in RELEASES.values()):
            from .native_b.profiler_originals import profiler_trace_original_factory

            return profiler_trace_original_factory
        if (implementation == "sglang-owned-req01-direct-route-originals-v1"
                and executor == "direct_route" and version in RELEASES.values()):
            from .req01_originals_executor import req01_originals_factory

            return req01_originals_factory
        if (implementation == "sglang-owned-plugin-actor-originals-v1" and executor == "supply_boot"
                and version in RELEASES.values()):
            from .native_b.plugin_originals import plugin_actor_original_factory

            return plugin_actor_original_factory
        if (implementation == "sglang-owned-configuration-episode-archive-v1" and executor == "observation_state"
                and version in RELEASES.values()):
            from .native_b.episode_executor import configuration_episode_factory

            return configuration_episode_factory
        if implementation == "sglang-owned-observer-archive-v1" and version in RELEASES.values():
            from .observer_replay import EXECUTORS, saved_observer_factory

            if executor in EXECUTORS.values():
                return partial(saved_observer_factory, executor)
        return super().executor(executor, implementation, version)

    def execution_recipe_files(self, factory):
        from .native_c import recipe_files as stored_recipe_files

        root = Path(__file__).parent
        files = (super().execution_recipe_files(factory) | set(root.glob("*.py"))
                 | {path for package in ("native_a", "native_b") for path in (root / package).rglob("*")
                    if path.is_file() and path.suffix in {".py", ".txt", ".json"}}
                 | stored_recipe_files(factory))
        if getattr(factory, "__module__", None) == __package__ + ".native_c.copy_action_files":
            from .native_c.copy_action_files import recipe_files as copy_action_recipe_files

            files |= copy_action_recipe_files()
        if getattr(factory, "__module__", None) == __package__ + ".native_c.log_installed_factory":
            from .native_c.log_installed_factory import recipe_files as log_recipe_files

            files |= log_recipe_files()
        if getattr(factory, "__module__", None) == __package__ + ".native_c.permission_effects":
            from .native_c.permission_effects import permission_recipe_files

            files |= permission_recipe_files()
        if getattr(factory, "__module__", None) == __package__ + ".native_c.role_route_execution":
            from .native_c.role_route_execution import role_route_recipe_files

            files |= role_route_recipe_files()
        if getattr(factory, "__module__", None) == __package__ + ".native_c.role_probe_execution":
            from .native_c.role_probe_execution import observed_role_route_recipe_files

            files |= observed_role_route_recipe_files()
        if getattr(factory, "__module__", None) == __package__ + ".req13_run":
            from .native_c.gateway_wrapper_review import recipe_files as wrapper_recipe_files
            from .native_c.response_installation import recipe_files
            from .native_c.response_loading import recipe_files as loading_recipe_files
            from .native_c.response_native_execution import recipe_files as native_recipe_files
            from .native_c.response_gateway_probe import recipe_files as gateway_probe_recipe_files
            from .native_c.response_gateway_execution import recipe_files as gateway_execution_recipe_files

            files |= (recipe_files() | loading_recipe_files() | native_recipe_files()
                      | gateway_probe_recipe_files() | gateway_execution_recipe_files() | wrapper_recipe_files())
        if getattr(factory, "__module__", None) == __package__ + ".req03_campaign":
            from .native_c.gateway_auth_launch import recipe_files
            from .native_c.native_role_inputs import recipe_files as native_role_input_recipe_files
            from .native_c.role_report import recipe_files as role_report_recipe_files

            files |= recipe_files() | native_role_input_recipe_files() | role_report_recipe_files()
        if getattr(factory, "__module__", None) == __package__ + ".native_c.usage_activity_execution":
            from .native_c.usage_activity_execution import file_activity_recipe_files

            files |= file_activity_recipe_files()
        return files

    def evidence_contract(self, name, *args, **kwargs):
        observation = _OBSERVATION_CONTRACTS.get(name)
        if observation is not None:
            module, function = observation
            return getattr(import_module(module, package=__package__), function)(*args, **kwargs)
        if name in _OWNED_EVIDENCE_CONTRACTS:
            from .native_a.sglang_reuse_a_factory import evidence_contract

            return evidence_contract(name, *args, **kwargs)
        if name in {"sglang_owned_options_review", "sglang_owned_input_capture", "sglang_owned_model_capture"}:
            from .native_a.sglang_reuse_a_factory import evidence_contract
            from .native_c.asset_sources import asset_bytes

            reader = asset_bytes("assets/sglang_profiler_recording_reader_v1.py.txt")
            return evidence_contract(name, *args, reader_template=reader, **kwargs)
        if name == "supply_observer_session":
            from .native_b.supply import prepare_supply_session

            return prepare_supply_session(*args, **kwargs)
        if name == "sglang_owned_plugin_inventory":
            from .native_b.inventory import plugin_inventory_contract

            return plugin_inventory_contract(*args, **kwargs)
        if name == "sglang_owned_plugin_supply_preflight":
            from .native_b.plugin_policy import plugin_supply_preflight

            return plugin_supply_preflight(*args, **kwargs)
        if name == "sglang_owned_recording_capture":
            from .native_b.collection import recording_capture_contract
            from .native_c.asset_sources import asset_bytes

            reader = asset_bytes("assets/sglang_profiler_recording_reader_v1.py.txt")
            return recording_capture_contract(*args, reader_template=reader, **kwargs)
        if name == "sglang_owned_target_capture":
            from .native_b.live import live_capture_contract
            from .native_c.asset_sources import asset_bytes

            return live_capture_contract(
                *args, reader_template=asset_bytes("assets/sglang_profiler_recording_reader_v1.py.txt"),
                asset_inventory_template=asset_bytes("assets/sglang_profiler_asset_inventory_v1.py.txt"), **kwargs,
            )
        if name in ("sglang_owned_startup_budget_evidence", "sglang_owned_startup_state_evidence"):
            from .native_b import startup_budget

            projector = (startup_budget.startup_evidence_inputs if name == "sglang_owned_startup_budget_evidence"
                         else startup_budget.startup_state_evidence_inputs)
            return projector(*args, **kwargs)
        if name == "sglang_owned_startup_stage_accounting_evidence":
            from .native_b.startup_accounting import stage_accounting_inputs

            return stage_accounting_inputs(*args, **kwargs)
        if name == "sglang_owned_startup_cause_join_evidence":
            from .native_b.startup_cause_join import startup_cause_join

            return startup_cause_join(*args, **kwargs)
        if name == "sglang_owned_readiness_phases":
            from .native_b.readiness import analyze_normal_phases

            return analyze_normal_phases(*args, **kwargs)
        if name == "sglang_owned_process_watch":
            from .native_b.process_analysis import process_watch_contract

            return process_watch_contract(*args, **kwargs)
        if name == "sglang_owned_process_startup_evidence":
            from .native_b.process_analysis import correlate_startup_state

            return correlate_startup_state(*args, **kwargs)
        if name in ("sglang_owned_model_input_recipe", "sglang_owned_model_input_correspondence"):
            from .native_b import model_inputs

            build_or_correlate = (model_inputs.model_input_contract if name == "sglang_owned_model_input_recipe"
                                  else model_inputs.correlate_model_consumption)
            return build_or_correlate(*args, **kwargs)
        if name == "sglang_owned_graph_bootstrap":
            from .native_b.graph import graph_bootstrap_contract

            return graph_bootstrap_contract(*args, **kwargs)
        if name == "sglang_owned_profiler_bootstrap":
            from .native_b.profiler import profiler_bootstrap_contract

            return profiler_bootstrap_contract(*args, **kwargs)
        if name == "sglang_owned_graph_evidence":
            from .native_b.graph_analysis import graph_evidence_inputs

            return graph_evidence_inputs(*args, **kwargs)
        if name == "sglang_owned_profiler_evidence":
            from .native_b.profiler_analysis import profiler_evidence_inputs

            return profiler_evidence_inputs(*args, **kwargs)
        if name in ("sglang_owned_supply_input_evidence", "sglang_owned_supply_normal_evidence"):
            from .native_b import supply_analysis

            projector = (supply_analysis.analyze_supply_inputs if name == "sglang_owned_supply_input_evidence"
                         else supply_analysis.normal_supply_evidence_inputs)
            return projector(*args, **kwargs)
        if name == "sglang_owned_usage_network_capture":
            from .native_c.sglang_usage_network_collection import contract

            return contract(*args, **kwargs)
        if name == "sglang_owned_log_integrity_capture":
            from .native_c.sglang_log_integrity_collection import contract

            return contract(*args, **kwargs)
        if name == "sglang_owned_usage_receiver_preparation":
            from .field_preparation import prepare_usage_receiver

            return prepare_usage_receiver(*args, **kwargs)
        if name == "sglang_owned_usage_receiver_capture":
            from .bound_usage_sink import open_bound_usage_sink

            return open_bound_usage_sink(*args, **kwargs)
        if name == "sglang_owned_usage_sender_support":
            from .native_c.usage_support import probe_usage_interfaces

            return probe_usage_interfaces(*args, **kwargs)
        if name == "sglang_owned_usage_settings_session":
            from .native_c.usage_settings import prepare_usage_settings

            return prepare_usage_settings(*args, **kwargs)
        if name == "sglang_owned_usage_settings_recording":
            from .native_c.usage_settings import parse_settings_recording

            return parse_settings_recording(*args, **kwargs)
        if name == "sglang_owned_store_trial_inputs":
            from .native_c.owned_inputs import prepare_owned_inputs

            return prepare_owned_inputs(*args, **kwargs)
        if name == "sglang_owned_store_normal_trial":
            from .stored_trial import run_owned_normal_trial

            return run_owned_normal_trial(*args, **kwargs)
        if name == "sglang_owned_store_kubernetes_trial":
            from .stored_kubernetes_trial import run_owned_kubernetes_trial

            return run_owned_kubernetes_trial(*args, **kwargs)
        if name == "sglang_owned_egress_trial_inputs":
            from .native_c.egress_inputs import prepare_egress_inputs

            return prepare_egress_inputs(*args, **kwargs)
        if name == "sglang_owned_egress_native_inventory_inputs":
            from .native_c.egress_inputs import prepare_egress_inputs_from_inventory

            return prepare_egress_inputs_from_inventory(*args, **kwargs)
        return super().evidence_contract(name, *args, **kwargs)


def _saved_gateway(executor, config):
    from .saved_gateway import SavedGatewayExecutor

    if config.get("lab_activation") or config.get("record_attestation"):
        raise ValueError("SGLANG_SAVED_GATEWAY_CONFIGURATION_INVALID")
    return SavedGatewayExecutor(executor, config.get(executor))


def contribution():
    return SGLangProvider()
