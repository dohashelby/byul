"""Pinned SGLang source facts for offline reporting-input review, not a producer."""
import ast
from guard.models import sha256_hex
from .sglang_usage_network_sources import source_profile


def reporting_source(version, trace_source):
    profile = source_profile(version)
    expected = profile['sources']['sglang/srt/observability/trace.py']
    if type(trace_source) is not bytes or len(trace_source) != expected['size'] or sha256_hex(trace_source) != expected['sha256']:
        raise ValueError('SGLANG_USAGE_PLAN_SOURCE_MISMATCH')
    tree = ast.parse(trace_source)
    functions = {node.name: node for node in tree.body if isinstance(node, ast.FunctionDef)}
    names = ('process_tracing_init', 'get_otlp_span_exporter', 'fastapi_telemetry_disabled_kwargs')
    if not all(name in functions for name in names):
        raise ValueError('SGLANG_USAGE_PLAN_FUNCTION_UNAVAILABLE')
    return {'source_commit': profile['source_commit'], 'source_sha256': expected['sha256'],
            'source_status': 'TAG_SOURCE_CANDIDATE', 'functions': list(names),
            'report_path_source': 'operator-capture-required', 'installed_source_verified': False,
            'usage_feature_absence_proven': False}


def review_forbidden_inputs(version, trace_source, policy, *, report_paths=None, settings=None):
    """An explicit [] is a declaration; it is never evidence of feature absence."""
    facts = reporting_source(version, trace_source)
    if type(policy) is not dict or policy.get('usage_allowed') is not False:
        raise ValueError('SGLANG_USAGE_FORBIDDEN_POLICY_REQUIRED')
    declared = policy.get('usage_report_paths')
    if type(declared) is not list or any(type(p) is not str for p in declared):
        raise ValueError('SGLANG_USAGE_REPORT_POLICY_INPUT_REQUIRED')
    gaps = ['actual_send_absence_unverified', 'fresh_process_effective_settings_unverified',
            'initial_periodic_and_non_python_reporting_unverified']
    if report_paths is None:
        gaps.append('sglang_report_paths_input_missing')
    elif type(report_paths) is not list or any(type(p) is not str or not p.startswith('/') for p in report_paths):
        raise ValueError('SGLANG_USAGE_REPORT_PATHS_INVALID')
    elif report_paths != declared:
        gaps.append('policy_report_paths_do_not_match_sglang_declaration')
    if settings is not None:
        keys = {'source_sha256', 'record_sha256', 'process_start_ticks', 'tracing_enabled', 'fresh_process'}
        if (type(settings) is not dict or set(settings) != keys or settings['source_sha256'] != facts['source_sha256']
                or type(settings['record_sha256']) is not str or len(settings['record_sha256']) != 64
                or any(ch not in '0123456789abcdef' for ch in settings['record_sha256'])
                or type(settings['process_start_ticks']) is not int or settings['process_start_ticks'] <= 0
                or settings['tracing_enabled'] is not None and type(settings['tracing_enabled']) is not bool
                or settings['fresh_process'] is not None and type(settings['fresh_process']) is not bool):
            raise ValueError('SGLANG_USAGE_SETTINGS_CAPTURE_INVALID')
        if settings['tracing_enabled'] is True:
            gaps.append('tracing_enabled_while_usage_forbidden_requires_scope_review')
    return {'source': facts, 'policy_forbids_usage': True, 'declared_report_paths': report_paths,
            'settings_capture': settings, 'gaps': sorted(gaps), 'send_sensor_available': False,
            'whole_scope_complete': False, 'data_origin': 'DECLARED'}
