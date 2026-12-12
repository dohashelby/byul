"""Lazy SGLang-only factory; no engine imports or common executor replacement."""
from pathlib import Path

from guard.models import canonical_json, sha256_hex

IMPLEMENTATION = 'sglang-owned-cohort-budget'
EXECUTOR = 'stream_buffer'
VERSIONS = frozenset({'0.5.22', '0.5.23'})
SOURCE_CATALOG_SHA256 = '7be297f5bfad1502d52781bfd3689d81a346eebbb2b5bb8df63b97cb8b03c14b'


def recipe_files():
    root = Path(__file__).parent
    return {path for path in root.rglob('*')
            if path.is_file() and path.suffix in {'.py', '.json', '.txt'}}


def source_release(version):
    from guard.adapters.vllm_file_read_sensor import dependency
    from guard.runtime.bounded import strict_json
    if type(version) is not str or version not in VERSIONS:
        raise ValueError('SGLANG_A_SOURCE_VERSION_UNSUPPORTED')
    raw = dependency(Path(__file__).parent / 'assets' / 'sglang_reuse_a_scheduler_sources.json',
                     SOURCE_CATALOG_SHA256)
    catalog = strict_json(raw, limit=2*1024**2)
    if catalog.get('schema') != 'guard-sglang-scheduler-flow-source-candidates/1':
        raise ValueError('SGLANG_A_SOURCE_CATALOG_INVALID')
    selected = [row for row in catalog['releases'] if row['version'] == version]
    if len(selected) != 1 or selected[0].get('source_status') != 'TAG_SOURCE_CANDIDATE':
        raise ValueError('SGLANG_A_SOURCE_CATALOG_INVALID')
    return selected[0]


def factory(executor, config):
    """Consume one explicitly pinned, budget-only capture; never issue requests.

    Main may select this factory using the existing provider.executor API.
    This JSON configuration cannot name a Python module, callback or key.
    A live collector remains an explicitly injected trusted dependency of the
    executor class, never a callable reconstructed from an untrusted file.
    """
    from guard.adapters.vllm_file_read_sensor import dependency
    from .sglang_reuse_a_cohort_budget import SglangReuseACohortBudgetExecutor
    from .sglang_reuse_a_scheduler_sensor import sglang_reuse_a_budget_scope, _budget_hash
    if (executor != EXECUTOR or type(config) is not dict
            or config.get('lab_activation') or config.get('record_attestation')):
        raise ValueError('SGLANG_A_BUDGET_CONFIGURATION_INVALID')
    selected = config.get('sglang_owned_cohort_budget')
    if (type(selected) is not dict
            or set(selected) != {'scope', 'policy_values_sha256', 'capture_path', 'capture_sha256'}
            or not _budget_hash(selected['policy_values_sha256'])
            or not _budget_hash(selected['capture_sha256'])
            or type(selected['capture_path']) is not str or not selected['capture_path']
            or not Path(selected['capture_path']).is_absolute()):
        raise ValueError('SGLANG_A_BUDGET_CONFIGURATION_INVALID')
    scope = sglang_reuse_a_budget_scope(selected['scope'])
    source_release(scope['version'])
    capture_path, capture_sha = selected['capture_path'], selected['capture_sha256']
    def collect(prepared):
        if prepared['scope_sha256'] != sha256_hex(canonical_json(scope)):
            raise ValueError('SGLANG_A_BUDGET_PREPARED_SCOPE_INVALID')
        return dependency(capture_path, capture_sha)
    return SglangReuseACohortBudgetExecutor(scope,
        policy_values_sha256=selected['policy_values_sha256'], collector=collect)


def executor_factory(executor, implementation, version=None):
    """Existing provider selector hook. None means use the caller's fallback."""
    from functools import partial
    if (executor=='request_binding' and implementation=='sglang-owned-identity-Gateway'
            and type(version) is str and version in VERSIONS):
        from .sglang_reuse_a_identity_gateway_trials import factory as identity_factory
        return partial(identity_factory,executor,version=version)
    if (executor=='sampling_validation' and implementation=='sglang-owned-two-phase-sampling'
            and type(version) is str and version in VERSIONS):
        from .sglang_reuse_a_sampling_phases import factory as phased_factory
        return partial(phased_factory,executor,version=version)
    if (executor=='stream_buffer' and implementation=='sglang-owned-buffer-recording'
            and type(version) is str and version in VERSIONS):
        from .sglang_reuse_a_buffer_analysis import factory as buffer_factory
        return partial(buffer_factory,executor,version=version)
    if (executor=='input_validation' and implementation=='sglang-owned-input-matrix-normal'
            and type(version) is str and version in VERSIONS):
        from .sglang_reuse_a_input_matrix_trials import factory as matrix_factory
        return partial(matrix_factory,executor,version=version)
    if (executor=='template_validation' and implementation=='sglang-owned-template-trials'
            and type(version) is str and version in VERSIONS):
        from .sglang_reuse_a_template_trials import factory as template_factory
        return partial(template_factory,executor)
    if (executor=='sampling_validation' and implementation=='sglang-owned-sampling-trials'
            and type(version) is str and version in VERSIONS):
        from .sglang_reuse_a_sampling_trials import factory as sampling_factory
        return partial(sampling_factory,executor)
    if (executor=='input_validation' and implementation=='sglang-owned-strict-reused-input'
            and type(version) is str and version in VERSIONS):
        from .sglang_reuse_a_reused_executor import factory as reused_factory
        return partial(reused_factory,executor)
    if (executor == 'input_validation' and implementation == 'sglang-owned-strict-code-selection'
            and type(version) is str and version in VERSIONS):
        from .sglang_reuse_a_field_executor import factory as field_factory
        return partial(field_factory, executor)
    if (type(executor) is str and executor==EXECUTOR
            and type(implementation) is str and implementation==IMPLEMENTATION
            and type(version) is str and version in VERSIONS):
        return partial(factory,executor)
    return None


def evidence_contract(name,*args,**kwargs):
    """Explicit SGLang-only source consumers; never replace a common name."""
    if name=='sglang_owned_identity_arrival_receiver_bootstrap':
        from .sglang_reuse_a_entity_arrival_bundle import prepare_entity_arrival_receiver as selected
    elif name=='sglang_owned_identity_arrival_source_bundle':
        from .sglang_reuse_a_entity_arrival_bundle import entity_arrival_source_bundle as selected
    elif name=='sglang_owned_identity_arrival_review':
        from .sglang_reuse_a_identity_arrival_binding import review_identity_entity_arrival as selected
    elif name=='sglang_owned_output_attribution_review':
        from .sglang_reuse_a_output_attribution import review_output_attribution as selected
    elif name=='sglang_owned_identity_gateway_collector':
        from .sglang_reuse_a_identity_gateway_trials import SglangReuseAIdentityGatewayCollector as selected
    elif name=='sglang_owned_permit_chain_bind':
        from .sglang_reuse_a_permit_binding import bind_permit_chain as selected
    elif name=='sglang_owned_response_store_source_bundle':
        from .sglang_reuse_a_response_store_bundle import response_store_source_bundle as selected
    elif name=='sglang_owned_response_identity_source_bundle':
        from .sglang_reuse_a_response_bundle import response_identity_source_bundle as selected
    elif name=='sglang_owned_response_identity_bind':
        from .sglang_reuse_a_response_identity import bind_engine_response_identity as selected
    elif name=='sglang_owned_identity_cohort_attempt_markers':
        from .sglang_reuse_a_identity_attempts import identity_cohort_attempt_markers as selected
    elif name=='sglang_owned_retry_trial_collector':
        from .sglang_reuse_a_retry_collection import SglangReuseARetryTrialCollector as selected
    elif name=='sglang_owned_identity_context_bootstrap':
        from .sglang_reuse_a_identity_context import identity_context_bootstrap as selected
    elif name=='sglang_owned_retry_inputs':
        from .sglang_reuse_a_retry_preparation import SglangReuseARetryInputPlan as selected
    elif name=='sglang_owned_identity_cohort_bind':
        from .sglang_reuse_a_identity_cohort import bind_identity_cohort as selected
    elif name=='sglang_owned_identity_cohort_bootstrap':
        from .sglang_reuse_a_identity_cohort import identity_cohort_bootstrap as selected
    elif name=='sglang_owned_buffer_install_bootstrap':
        from .sglang_reuse_a_buffer_capture import buffer_install_bootstrap as selected
    elif name=='sglang_owned_buffer_loader_bootstrap':
        from .sglang_reuse_a_buffer_capture import buffer_loader_bootstrap as selected
    elif name=='sglang_owned_buffer_sites':
        from .sglang_reuse_a_buffer_sources import compile_buffer_sites as selected
    elif name=='sglang_owned_buffer_session':
        from .sglang_reuse_a_buffer_capture import prepare_buffer_session as selected
    elif name=='sglang_owned_buffer_capture':
        from .sglang_reuse_a_buffer_capture import buffer_capture_contract as selected
    elif name=='sglang_owned_buffer_trial_collector':
        from .sglang_reuse_a_buffer_trials import SglangReuseABufferTrialCollector as selected
    elif name=='sglang_owned_model_input_cohort':
        from .sglang_reuse_a_model_cohort import prepare_model_input_cohort as selected
    elif name=='sglang_owned_model_cohort_bootstrap':
        from .sglang_reuse_a_model_cohort import model_cohort_bootstrap as selected
    elif name=='sglang_owned_model_authorization_inputs':
        from .sglang_reuse_a_model_inputs import SglangReuseAModelInputPlan as selected
    elif name=='sglang_owned_buffer_inputs':
        from .sglang_reuse_a_buffer_preparation import SglangReuseABufferInputPlan as selected
    elif name=='sglang_owned_input_gateway_shapes':
        from .sglang_reuse_a_input_gateway_support import probe_gateway_input_shapes as selected
    elif name=='sglang_owned_input_gateway_cohort':
        from .sglang_reuse_a_input_gateway_support import prepare_source_compatible_gateway_cohort as selected
    elif name=='sglang_owned_identity_route_probe':
        from .sglang_reuse_a_identity_trials import identity_route_probe as selected
    elif name=='sglang_owned_identity_trial_plan':
        from .sglang_reuse_a_identity_trials import SglangReuseAIdentityPlan as selected
    elif name=='sglang_owned_sampling_route_probe':
        from .sglang_reuse_a_sampling_trials import sampling_route_probe as selected
    elif name=='sglang_owned_template_route_probe':
        from .sglang_reuse_a_template_trials import template_route_probe as selected
    elif name=='sglang_owned_template_trial_plan':
        from .sglang_reuse_a_template_trials import SglangReuseATemplatePlan as selected
    elif name=='sglang_owned_template_trial_cohort':
        from .sglang_reuse_a_template_trials import prepare_template_cohort as selected
    elif name=='sglang_owned_template_trial_collector':
        from .sglang_reuse_a_template_trials import SglangReuseATemplateTrialCollector as selected
    elif name=='sglang_owned_template_trials_executor':
        from .sglang_reuse_a_template_trials import SglangReuseATemplateTrialsExecutor as selected
    elif name=='sglang_owned_template_case_review':
        from .sglang_reuse_a_template_trials import review_template_original as selected
    elif name=='sglang_owned_template_native_review':
        from .sglang_reuse_a_template_trials import review_template_native_originals as selected
    elif name=='sglang_owned_sampling_trial_plan':
        from .sglang_reuse_a_sampling_trials import SglangReuseASamplingPlan as selected
    elif name=='sglang_owned_sampling_trial_collector':
        from .sglang_reuse_a_sampling_trials import SglangReuseASamplingTrialCollector as selected
    elif name=='sglang_owned_sampling_trial_cohort':
        from .sglang_reuse_a_sampling_trials import prepare_strict_sampling_cohort as selected
    elif name=='sglang_owned_sampling_trials_executor':
        from .sglang_reuse_a_sampling_trials import SglangReuseASamplingTrialsExecutor as selected
    elif name=='sglang_owned_sampling_case_review':
        from .sglang_reuse_a_sampling_trials import review_sampling_case as selected
    elif name=='sglang_owned_sampling_trial_native_review':
        from .sglang_reuse_a_sampling_trial_native import review_sampling_native_original as selected
    elif name=='sglang_owned_sampling_health_request':
        from .sglang_reuse_a_sampling_health import sampling_health_request as selected
    elif name=='sglang_owned_sampling_health_original':
        from .sglang_reuse_a_sampling_health import sampling_health_original as selected
    elif name=='sglang_owned_sampling_health_review':
        from .sglang_reuse_a_sampling_health import review_sampling_health as selected
    elif name=='sglang_owned_sampling_processing_site':
        from .sglang_reuse_a_sampling_processing import prepare_processing_site as selected
    elif name=='sglang_owned_sampling_processing_review':
        from .sglang_reuse_a_sampling_processing import review_processing_events as selected
    elif name=='sglang_owned_template_count_preflight':
        from .sglang_reuse_a_template_count import template_count_source_preflight as selected
    elif name=='sglang_owned_template_count_probe':
        from .sglang_reuse_a_template_count import SglangReuseARenderLengthProbe as selected
    elif name=='sglang_owned_template_count_inputs':
        from .sglang_reuse_a_template_count import prepare_template_inputs_with_count_api as selected
    elif name=='sglang_owned_template_count_projection':
        from .sglang_reuse_a_tokenize_count_stream import project_tokenize_count as selected
    elif name=='sglang_owned_renderer_review':
        from .sglang_reuse_a_renderer_recording import review_renderer_events as selected
    elif name=='sglang_owned_renderer_input_candidates':
        from .sglang_reuse_a_renderer_recording import renderer_input_candidates as selected
    elif name=='sglang_owned_renderer_originals':
        from .sglang_reuse_a_renderer_recording import renderer_original_candidates as selected
    elif name=='sglang_owned_strict_reused_executor':
        from .sglang_reuse_a_reused_executor import SglangReuseAStrictReusedInputExecutor as selected
    elif name=='sglang_owned_reused_trial_collector':
        from .sglang_reuse_a_reused_collection import SglangReuseAReusedTrialCollector as selected
    elif name=='sglang_owned_reused_normal_originals':
        from .sglang_reuse_a_reused_collection import normal_receipts_from_originals as selected
    elif name=='sglang_owned_sampling_worker_bootstrap':
        from .sglang_reuse_a_sampling_preparation import sampling_worker_bootstrap as selected
    elif name=='sglang_owned_sampling_worker_site':
        from .sglang_reuse_a_sampling_worker import prepare_sampling_site as selected
    elif name=='sglang_owned_sampling_host_review':
        from .sglang_reuse_a_sampling_worker import review_sampling_host_calls as selected
    elif name=='sglang_owned_sampling_session_prepare':
        from .sglang_reuse_a_sampling_preparation import prepare_sampling_session as selected
    elif name=='sglang_owned_sampling_install_spec':
        from .sglang_reuse_a_sampling_preparation import sampling_install_spec as selected
    elif name=='sglang_owned_sampling_capture':
        from .sglang_reuse_a_sampling_collection import sampling_capture_contract as selected
    elif name=='sglang_owned_sampling_parse':
        from .sglang_reuse_a_sampling_collection import parse_sampling_recording as selected
    elif name=='sglang_owned_sampling_frontend_review':
        from .sglang_reuse_a_sampling_normalized import review_sampling_frontend as selected
    elif name=='sglang_owned_sampling_normalized_host':
        from .sglang_reuse_a_sampling_normalized import compare_normalized_host_arguments as selected
    elif name=='sglang_owned_reused_trials':
        from .sglang_reuse_a_reused_executor import review_reused_trials as selected
    elif name=='sglang_owned_normal_input_receipt':
        from .sglang_reuse_a_reused_executor import normal_input_receipt as selected
    elif name=='sglang_owned_token_fixture_preparer':
        from .sglang_reuse_a_reused_executor import owned_token_fixture_preparer as selected
    elif name=='sglang_owned_gateway_permit_records':
        from .sglang_reuse_a_gateway_permits import SglangOwnedPermitRecords as selected
    elif name=='sglang_owned_live_target_identity':
        from .sglang_reuse_a_live_target import from_startup_confirmation as selected
    elif name=='sglang_owned_gateway_case_binding':
        from .sglang_reuse_a_gateway_case_binding import SglangOwnedGatewayCaseBinding as selected
    elif name=='sglang_owned_token_witness_review':
        from .sglang_reuse_a_token_witness import review_token_witness_events as selected
    elif name=='sglang_owned_token_transfer_sources':
        from .sglang_reuse_a_token_transfer import transfer_source_release as selected
    elif name=='sglang_owned_token_transfer_review':
        from .sglang_reuse_a_token_transfer import review_transfer_events as selected
    elif name=='sglang_owned_token_transfer_candidates':
        from .sglang_reuse_a_token_transfer import frontend_transfer_candidates as selected
    elif name=='sglang_owned_token_forward_sources':
        from .sglang_reuse_a_token_forward import forward_source_release as selected
    elif name=='sglang_owned_token_forward_review':
        from .sglang_reuse_a_token_forward import review_forward_events as selected
    elif name=='sglang_owned_token_forward_model_candidates':
        from .sglang_reuse_a_token_forward import staged_forward_model_candidates as selected
    elif name=='sglang_owned_gateway_case_header':
        from .sglang_reuse_a_gateway_case_binding import signed_gateway_case_header as selected
    elif name=='sglang_owned_gateway_app_class':
        from .sglang_reuse_a_gateway_permits import make_gateway_app_class as selected
    elif name=='sglang_owned_case_pipe_publisher':
        from .sglang_reuse_a_permit_pipe import SglangPermitPipePublisher as selected
    elif name=='sglang_owned_case_pipe_relay':
        from .sglang_reuse_a_permit_pipe import SglangPermitPipeRelay as selected
    elif name=='sglang_owned_normal_code_candidates':
        from .sglang_reuse_a_normal_code import normal_code_candidates as selected
    elif name=='sglang_owned_approved_normal_code':
        from .sglang_reuse_a_normal_code import approved_normal_code_receipt as selected
    elif name=='sglang_owned_strict_gateway_preflight':
        from .sglang_reuse_a_field_review import gateway_source_preflight as selected
    elif name=='sglang_owned_field_trials':
        from .sglang_reuse_a_field_review import review_field_trials as selected
    elif name=='sglang_owned_strict_code_executor':
        from .sglang_reuse_a_field_executor import SglangReuseAStrictCodeSelectionExecutor as selected
    elif name=='sglang_owned_input_matrix_source_probe':
        from .sglang_reuse_a_input_matrix_preparation import probe_input_format_source as selected
    elif name=='sglang_owned_input_matrix_normal_inputs':
        from .sglang_reuse_a_input_matrix_preparation import SglangReuseAInputMatrixPlan as selected
    elif name=='sglang_owned_field_inputs':
        from .sglang_reuse_a_field_inputs import prepare_field_inputs as selected
    elif name=='sglang_owned_tokenizer_control_request':
        from .sglang_reuse_a_field_inputs import tokenizer_control_request as selected
    elif name=='sglang_owned_token_fixture':
        from .sglang_reuse_a_field_inputs import token_fixture_from_original as selected
    elif name=='sglang_owned_model_session':
        from .sglang_reuse_a_model_preparation import candidate_session as selected
    elif name=='sglang_owned_model_exact_selection_bind':
        from .sglang_reuse_a_model_preparation import bind_exact_selection as selected
    elif name=='sglang_owned_model_capture':
        from .sglang_reuse_a_model_collection import model_capture_contract as selected
    elif name=='sglang_owned_model_parse':
        from .sglang_reuse_a_model_recording import parse_recording as selected
    elif name=='sglang_owned_input_session':
        from .sglang_reuse_a_input_preparation import candidate_session as selected
    elif name=='sglang_owned_input_exact_selection_bind':
        from .sglang_reuse_a_input_preparation import bind_exact_selection as selected
    elif name=='sglang_owned_input_cohort_selection_bind':
        from .sglang_reuse_a_input_preparation import bind_cohort_selection as selected
    elif name=='sglang_owned_input_cohort_bootstrap':
        from .sglang_reuse_a_input_preparation import cohort_bootstrap as selected
    elif name=='sglang_owned_reused_input_cohort_prepare':
        from .sglang_reuse_a_input_preparation import prepare_reused_cohort as selected
    elif name=='sglang_owned_input_native_membership':
        from .sglang_reuse_a_input_preparation import native_membership_bootstrap as selected
    elif name=='sglang_owned_input_membership_capture':
        from .sglang_reuse_a_membership_collection import membership_capture_contract as selected
    elif name=='sglang_owned_input_capture':
        from .sglang_reuse_a_input_collection import input_capture_contract as selected
    elif name=='sglang_owned_input_parse':
        from .sglang_reuse_a_input_recording import parse_recording as selected
    elif name=='sglang_owned_sampling_inputs':
        from .sglang_reuse_a_options_preparation import prepare_sampling_inputs as selected
    elif name=='sglang_owned_template_inputs':
        from .sglang_reuse_a_options_preparation import prepare_template_inputs as selected
    elif name=='sglang_owned_options_review':
        from .sglang_reuse_a_options_review import review_options_capture as selected
    elif name=='sglang_owned_request_options_bind':
        from .sglang_reuse_a_identity_preparation import bind_request_options as selected
    elif name=='sglang_owned_request_lifetime':
        from .sglang_reuse_a_request_lifetime import analyze as selected
    elif name=='sglang_owned_request_terminal_lineage':
        from .sglang_reuse_a_request_terminal_lineage import review_terminal_lineage as selected
    elif name=='sglang_owned_active_retry_branch':
        from .sglang_reuse_a_request_terminal_lineage import prepare_active_retry_branch as selected
    elif name=='sglang_owned_request_window_parse':
        from .sglang_reuse_a_request_window import parse_window_recording as selected
    elif name=='sglang_owned_request_window_gate':
        from .sglang_reuse_a_request_window import request_window_evidence_inputs as selected
    elif name=='sglang_owned_identity_capture':
        from .sglang_reuse_a_identity_collection import identity_capture_contract as selected
    elif name=='sglang_owned_identity_session':
        from .sglang_reuse_a_identity_preparation import candidate_session as selected
    elif name=='sglang_owned_identity_parse':
        from .sglang_reuse_a_identity_recording import parse_recording as selected
    elif name=='sglang_owned_exact_selection_bind':
        from .sglang_reuse_a_identity_preparation import bind_exact_selection as selected
    elif name=='sglang_owned_identity_source_bundle':
        from .sglang_reuse_a_source_bundle import identity_source_bundle as selected
    elif name=='sglang_owned_retry_effective':
        from .sglang_reuse_a_retry import review_retry_effective_originals as selected
    elif name=='sglang_owned_termination_receipts':
        from .sglang_reuse_a_termination import sglang_reuse_a_review_termination_provider_receipts as selected
    elif name=='sglang_owned_termination_producer_join':
        from .sglang_reuse_a_termination_join import sglang_reuse_a_join_request_termination_producers as selected
    elif name=='sglang_owned_termination_scope_deadlines':
        from .sglang_reuse_a_termination_join import sglang_reuse_a_review_termination_scope_deadlines as selected
    elif name=='sglang_owned_termination_completion':
        from .sglang_reuse_a_termination_join import sglang_reuse_a_review_request_termination_completion as selected
    elif name=='sglang_owned_retry_source_join':
        from .sglang_reuse_a_retry_join import join_retry_source_producers as selected
    elif name=='sglang_owned_retry_attempt_cost_join':
        from .sglang_reuse_a_retry_join import join_retry_attempt_costs as selected
    elif name=='sglang_owned_retry_run_binding':
        from .sglang_reuse_a_retry_join import sglang_reuse_a_review_retry_run_binding as selected
    elif name=='sglang_owned_retry_effective_join':
        from .sglang_reuse_a_retry_join import review_retry_effective_join as selected
    elif name=='sglang_owned_model_descriptor':
        from .sglang_reuse_a_model_consumer import sglang_reuse_a_analyze_model_descriptor_artifacts as selected
    elif name=='sglang_owned_input_boundaries':
        from .sglang_reuse_a_input_consumer import analyze as selected
    elif name=='sglang_owned_asgi_send_wait':
        from .sglang_reuse_a_send_wait import review_send_wait_originals as selected
    else:
        raise ValueError('SGLANG_A_EVIDENCE_CONTRACT_UNSUPPORTED')
    return selected(*args,**kwargs)
