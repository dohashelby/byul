"""Explicit SGLang Kubernetes stdout metadata extension of the strict grammar.

The persisted source kind stays kubernetes_pod_logs. Only an ephemeral grammar
view uses the existing stream shape, and semantic equivalence is rechecked by
the original analyzer. No reader, source authority or stderr stream is invented.
"""
from copy import deepcopy
from guard.executors.log_projection import PROFILE,PUBLIC_MARKERS,validate_projection
from guard.executors.log_analysis_contract import STRICT_JSON_PROFILE,analyze_log_captures

SGLANG_PROFILE='guard-sglang-kubernetes-log-predicate-projection/1'


def select_source_projection(sample,values):
    if any(c['source']['kind']=='kubernetes_pod_logs' for c in sample['captures']):
        sample['projection_profile']=SGLANG_PROFILE
        for capture in sample['captures']:capture['projection_profile']=SGLANG_PROFILE
    validate_source_projection(sample,values)
    return sample


def validate_source_projection(sample,values):
    if sample.get('projection_profile')==PROFILE:
        return validate_projection(sample,values)
    if sample.get('projection_profile')!=SGLANG_PROFILE or type(sample.get('captures')) is not list:
        raise ValueError('C_LOG_SOURCE_PROJECTION_UNSUPPORTED')
    view=deepcopy(sample);view['projection_profile']=PROFILE;kubernetes=0
    for original,capture in zip(sample['captures'],view['captures']):
        if type(original) is not dict or original.get('projection_profile')!=SGLANG_PROFILE or type(original.get('source')) is not dict:
            raise ValueError('C_LOG_SOURCE_PROJECTION_CHANGED')
        capture['projection_profile']=PROFILE
        if original['source'].get('kind')=='kubernetes_pod_logs':
            kubernetes+=1
            if any(k=='stderr_text' or k.startswith('stderr_text_') for k in original):
                raise ValueError('C_LOG_SOURCE_KUBERNETES_SINGLE_STREAM_REQUIRED')
            capture['source']['kind']='docker_logs'  # validation-only, never persisted/returned
    if not kubernetes:raise ValueError('C_LOG_SOURCE_PROJECTION_CHANGED')
    validate_projection(view,values)
    args=dict(initial_gaps=sample['initial_gaps'],profile=STRICT_JSON_PROFILE)
    if analyze_log_captures(sample['captures'],values,PUBLIC_MARKERS,sample['correlation'],**args)!=analyze_log_captures(
            view['captures'],values,PUBLIC_MARKERS,view['correlation'],**args):
        raise ValueError('C_LOG_SOURCE_PROJECTION_SEMANTICS_CHANGED')
