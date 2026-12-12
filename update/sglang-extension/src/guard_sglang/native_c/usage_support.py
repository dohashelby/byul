"""Pinned source applicability probe; no engine import, send or absence verdict."""
import ast
import json
from pathlib import Path
import re
from guard.adapters.vllm_file_read_sensor import dependency
from guard.models import sha256_hex

CATALOG_SHA256='c0ea27608a61b6aa7dd981bad86b00868e5f3b1ea49aa0559a08a482d7aa8db9'
PRIVATE='sglang/private/managers/request_metrics_exporter_factory.py'


def profile(version):
    raw=Path(__file__).with_name('assets').joinpath('usage_interface_pins.json').read_bytes()
    if sha256_hex(raw)!=CATALOG_SHA256:raise ValueError('SGLANG_USAGE_INTERFACE_CATALOG_CHANGED')
    rows=[r for r in json.loads(raw)['sources'] if r['version']==version]
    if version not in {'0.5.22','0.5.23'} or len(rows)!=10:raise ValueError('SGLANG_USAGE_INTERFACE_VERSION_UNREVIEWED')
    return rows


def probe_usage_interfaces(version,source_root):
    """Inspect fixed installed files without importing parent engine packages.

    A missing optional extension at one path is not a global extension absence
    proof. Source defaults do not establish a running process's effective values.
    """
    root=Path(source_root);rows=profile(version);sources={};diagnostics=[]
    for row in rows:
        try:
            raw=dependency(root/row['path'],row['sha256'])
            if len(raw)!=row['bytes']:raise ValueError
        except (OSError,ValueError,RuntimeError):
            diagnostics.append({'path':row['path'],'state':'MISSING_OR_CHANGED_SOURCE_REVIEW_REQUIRED'})
            continue
        sources[row['path']]=ast.parse(raw)
    result={'schema':'guard-sglang-usage-interface-probe/1','version':version,
        'expected_commit':rows[0]['commit'],'source_pins':[{'path':r['path'],'sha256':r['sha256']} for r in rows],
        'source_bytes_verified':not diagnostics,'diagnostics':diagnostics,
        'current_installation_and_process_binding_verified':False,'actual_selected_sender_verified':False,
        'approved_JSON_sender_trial_ready':False,'effective_settings_verified':False,
        'usage_feature_absence_proven':False,'whole_check_verified':False,'engine_imported':False,
        'network_operation':False,'required_live_inputs':['current process/source/image binding',
            'effective setting read and selection record','extension/exporter selection inventory']}
    if diagnostics:return result
    fields=sources['sglang/srt/arg_groups/fields/observability.py'];defaults={}
    wanted={'enable_metrics','enable_trace','export_metrics_to_file','export_metrics_to_file_dir','otlp_traces_endpoint'}
    for node in ast.walk(fields):
        if isinstance(node,ast.AnnAssign) and isinstance(node.target,ast.Name) and node.target.id in wanted:
            try:value=ast.literal_eval(node.value)
            except (ValueError,TypeError):continue
            defaults[node.target.id]=value
    exporter=sources['sglang/srt/observability/request_metrics_exporter.py']
    factory=next((n for n in exporter.body if isinstance(n,ast.FunctionDef) and n.name=='create_request_metrics_exporters'),None)
    if factory is None:raise ValueError('SGLANG_USAGE_EXPORTER_FACTORY_UNREVIEWED')
    calls=sorted({n.func.id for n in ast.walk(factory) if isinstance(n,ast.Call) and isinstance(n.func,ast.Name)})
    private_import=any(isinstance(n,ast.ImportFrom) and n.module=='sglang.private.managers.request_metrics_exporter_factory' for n in ast.walk(exporter))
    if calls!=['FileRequestMetricsExporter'] or not private_import:
        raise ValueError('SGLANG_USAGE_EXPORTER_FACTORY_CONTRACT_CHANGED')
    private=root/PRIVATE
    if private.exists():
        # This is an unreviewed extension. Hash metadata only; do not execute it.
        raw=dependency(private,None)
        private_state={'state':'PRESENT_REQUIRES_INDEPENDENT_SELECTION_AND_SOURCE_REVIEW','source_sha256':sha256_hex(raw)}
    else:private_state={'state':'NOT_PRESENT_AT_THIS_SOURCE_PATH_ONLY','source_sha256':None}
    result.update(source_declared_defaults=defaults,standard_factory_constructors=calls,
        standard_request_metrics_transport='file',private_extension=private_state,
        known_interfaces={'OpenAI_usage':'response-only token accounting',
            'request_metrics':'local FileRequestMetricsExporter plus optional private extension',
            'tracing':'OTLP grpc/http-protobuf endpoint, distinct from approved JSON receiver',
            'prometheus':'pull metrics exposure, not JSON report sender'},
        standard_compatible_JSON_sender='NOT_PROVIDED_BY_REVIEWED_STANDARD_FACTORY',
        source_selection_probe_complete=True)
    return result
