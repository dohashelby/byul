"""Shared request identity and failure counters for the KV audit hooks."""

from serving_runtime.audit_plugin.context import external_request_id, gateway_request_id
from serving_runtime.common.request_ids import vllm_gateway_id


def kv_request_id(request):
    core_id = request.request_id
    derived = vllm_gateway_id(gateway_request_id(core_id, explicit_external_id=external_request_id(core_id)))
    explicit = getattr(request, "external_req_id", None)
    if not explicit:
        return derived
    observed = vllm_gateway_id(gateway_request_id(core_id, explicit_external_id=explicit))
    return observed if derived is None or derived == observed else None


def record_kv_safely(writer, callback, *args):
    try:
        return callback(*args)
    except Exception:
        writer.kv_hook_errors = getattr(writer, "kv_hook_errors", 0) + 1
        return None


def install_kv_safely(writer, installer, *args):
    try:
        return installer(*args)
    except Exception:
        writer.kv_hook_install_errors = getattr(writer, "kv_hook_install_errors", 0) + 1
        return None
