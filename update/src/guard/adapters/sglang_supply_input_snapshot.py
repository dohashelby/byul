"""Reviewed Environment S configuration and installed model source identities."""

from pathlib import Path
from functools import partial
import json

from guard.models import sha256_hex
from .sglang_graph_capture import verify_launch
from .sglang_serving_sources import assess_inventory, source_profile

MODEL = ("Qwen/Qwen2.5-VL-3B-Instruct", "66285546d2b821cf421d4f5eb2576359d3770cd3")
CONFIG = {"bytes": 1373, "sha256": "7ed3eed5be6924cc800e8a5e53fc405c1aab1aaf36bad65c33403b36c56827f5"}
ARCHITECTURE = "Qwen2_5_VLForConditionalGeneration"
COMMAND = ["python3", "/guard-lifecycle/combined-launch.py"]
QWEN = "sglang/srt/models/qwen2_5_vl.py"
QWEN_SOURCES = {
    "0.5.22": (37839, "7c48b1bab6d3c14dc5013c05b4c7d310dcb9375e1e0b9937d2847270ecb66ab2"),
    "0.5.23": (37726, "9affbfa757f067ee13e7bb0cbe41e53e46b2e70b1fbc4c3f70536978bb8dbb5c"),
}


def sglang_reuse_b_analyze_live_inputs(capture, target_sha256, *, environment_ref, check_id):
    """Bind metadata sampled inside native calls to the same owned boot.

    File snapshots do not establish parser consumption, class bytecode origin,
    import enforcement or template rendering; those limits remain explicit.
    """
    if (check_id not in {'SUP-05', 'SUP-09', 'SUP-11', 'SUP-13'}
            or capture.get('schema') != 'guard-bound-candidate-initialization-collection/1'
            or capture.get('environment_ref') != environment_ref or capture.get('target_sha256') != target_sha256
            or capture.get('container_identity_stable') is not True):
        raise ValueError('SGLANG_LIVE_INPUT_BINDING_UNVERIFIED')
    projection = capture.get('projection', {})
    if (projection.get('component') != 'stages' or projection.get('sealed_observer_files_collected') is not True
            or projection.get('all_current_process_contexts_verified') is not True):
        raise ValueError('SGLANG_LIVE_INPUT_COLLECTION_UNVERIFIED')
    observations = []
    expected_arch = sha256_hex(json.dumps([ARCHITECTURE], ensure_ascii=True, separators=(',', ':')).encode())
    for record in projection['recordings']:
        summary = record['summary']
        if summary.get('physical_process_binding_verified') is not True:
            continue
        calls = {c['operation']: c for c in summary['calls']}
        for row in summary.get('live_input_metadata', []):
            call = calls.get(row['operation'])
            if (not call or not row['source_pair_verified'] or not call['source_pair_verified']
                    or call['phase'] != 'RETURN' or row['point'] != call['point']):
                continue
            point = 'TokenizerManager.is_ready' if check_id == 'SUP-13' else 'ModelRunner.load_model'
            if call['point'] != point:
                continue
            if check_id != 'SUP-13' and (call['tp_rank'] != 0 or call['pp_rank'] != 0
                    or call['process_operation'] is None or call['state_after']['model_present'] is not True):
                continue
            item = {'context': summary['context'], 'recording_sha256': record['sha256'],
                'point': call['point'], 'operation': row['operation'], 'sample_event_ns': row['event_ns'],
                'config_file_consumption_verified': False, 'class_source_bytes_consumed_verified': False,
                'template_rendering_verified': False, 'dynamic_import_enforcement_verified': False}
            if check_id == 'SUP-05':
                item.update(config_architectures_sha256=row['config_architectures_sha256'],
                    expected_architecture_metadata_matches=row['config_architectures_sha256'] == expected_arch)
            elif check_id == 'SUP-09':
                item.update(model_class_module_sha256=row['model_class_module_sha256'],
                    model_class_qualname_sha256=row['model_class_qualname_sha256'],
                    expected_model_class_metadata_matches=(row['model_class_module_sha256'] == sha256_hex(
                        b'sglang.srt.models.qwen2_5_vl') and row['model_class_qualname_sha256'] == sha256_hex(ARCHITECTURE.encode())))
            elif check_id == 'SUP-11':
                item['python_flags'] = row['python_flags']
            else:
                item['selected_tokenizer_template_sha256'] = row['tokenizer_template_sha256']
            observations.append(item)
    selected_fields = {'SUP-05': ('config_architectures_sha256',),
        'SUP-09': ('model_class_module_sha256', 'model_class_qualname_sha256'),
        'SUP-11': ('python_flags',), 'SUP-13': ('selected_tokenizer_template_sha256',)}[check_id]
    available = any(all(row[key] is not None for key in selected_fields) for row in observations)
    gaps = ([] if available else ['live_input_sample_present_but_selected_metadata_unavailable']
            if observations else ['source_bound_live_input_metadata_unobserved'])
    return {'schema': 'guard-sglang-live-startup-input-correspondence/1', 'check_id': check_id,
        'observations': observations, 'sample_observed': bool(observations), 'metadata_observed': available,
        'native_producer_registered': False, 'whole_scope_complete': False,
        'gaps': gaps}


def sglang_reuse_b_live_input_contract(env, check_id):
    from .sglang_initialization_collection import contract as collection
    from .sglang_supply_collection import contract as supply_collection, sglang_reuse_b_analyze_consumption
    strategy = {'collection': partial(collection, env, component='stages', action='read'),
            'analyze': partial(sglang_reuse_b_analyze_live_inputs,
                environment_ref=env.ref().model_dump(mode='json'), check_id=check_id),
            'consumption_collection': partial(supply_collection, env, slot='supconsumption', action='read'),
            'analyze_consumption': partial(sglang_reuse_b_analyze_consumption,
                environment_ref=env.ref().model_dump(mode='json'), check_id=check_id),
            'partial_failure': partial(sglang_reuse_b_partial_input_failure,
                environment_ref=env.ref().model_dump(mode='json'))}
    if check_id in {'SUP-05', 'SUP-09'}:
        strategy['reader_collection'] = partial(supply_collection, env, slot='sup12', action='read')
    return strategy


def sglang_reuse_b_partial_input_failure(error,capture,target_sha256,*,environment_ref,stage,collector_diagnostics):
    """Only independent input may survive these named optional-observer gaps.

    This does not admit an unsealed record, an unknown process or a consumer.
    Direct transport/source/asset/permission/binding errors remain blocking.
    A reader's fixed unavailable packet admits no record or seal/permission
    proof; only the separately checked input is eligible for preservation.
    """
    if type(error) is not ValueError:return None
    if stage in {'startup_collection','consumption_collection'}:
        if (error.args==('PROFILER_RECORD_CAPTURE_UNVERIFIED',)
                and type(collector_diagnostics) is list
                and collector_diagnostics in (['OWNED_OBSERVER_READER_UNAVAILABLE'],
                    ['OWNED_OBSERVER_READER_UNAVAILABLE','PROFILER_RECORD_NOT_CLOSED'])):
            return {'reason':'closed_recording_unavailable','collection_retained':False}
        return None
    expected={'startup_analysis':('guard-bound-candidate-initialization-collection/1',
            'SGLANG_LIVE_INPUT_COLLECTION_UNVERIFIED','component','stages'),
        'consumption_analysis':('guard-bound-candidate-supply-collection/1',
            'SGLANG_CONSUMPTION_COLLECTION_UNVERIFIED','slot','supconsumption')}.get(stage)
    if (expected is None or error.args!=(expected[1],) or type(capture) is not dict
            or capture.get('schema')!=expected[0] or capture.get('environment_ref')!=environment_ref
            or capture.get('target_sha256')!=target_sha256 or capture.get('container_identity_stable') is not True):return None
    projection=capture.get('projection')
    if (type(projection) is not dict or projection.get(expected[2])!=expected[3]
            or projection.get('sealed_observer_files_collected') is not True
            or projection.get('all_current_process_contexts_verified') is not False
            or type(projection.get('recordings')) is not list or not 1<=len(projection['recordings'])<=16):return None
    summaries=[r.get('summary') for r in projection['recordings'] if type(r) is dict]
    if len(summaries)!=len(projection['recordings']) or any(type(row) is not dict for row in summaries):return None
    unverified=sum(row.get('physical_process_binding_verified') is not True for row in summaries)
    if not unverified:return None
    return {'reason':'process_scope_incomplete','collection_retained':False,
        'sealed_observer_files_collected':True,'all_current_process_contexts_verified':False,
        'unverified_process_recordings':unverified,
        'collection_gaps':sorted(set(projection.get('gaps',[])) & {
            'current_process_context_unverified','sealed_cutoff_unverified','supply_cutoff_unverified',
            'initialization_call_pair_unobserved','supply_consumption_call_unobserved','native_producer_unregistered',
            'per_check_policy_and_trial_binding_unverified','startup_delay_and_gate_correspondence_unverified',
            'cache_integrity_writer_or_reader_effect_scope_unverified'})}


def contract(env, check_id):
    if (env.engine.version not in QWEN_SOURCES or (env.model.id, env.model.revision) != MODEL
            or env.model.inventory_sha256 is None):
        raise ValueError("SGLANG_SUPPLY_INPUT_SNAPSHOT_SCOPE_INVALID")
    asset = (Path(__file__).with_name("assets") / "sglang_supply_input_snapshot_v1.py.txt").read_text(encoding="utf-8")
    reader = f"CHECK = {check_id!r}\nARCH = {ARCHITECTURE!r}\n" + asset
    result = {"reader": reader, "config": CONFIG, "command": COMMAND,
              "startup_inputs": sglang_reuse_b_live_input_contract(env, check_id)}

    def launch(target, container, *, declaration_only=False):
        if container.get("command") != COMMAND:
            raise ValueError("SGLANG_SUPPLY_INPUT_LAUNCH_UNVERIFIED")
        args = container.get("args")
        options = {arg.partition("=")[0].replace("_", "-") for arg in args if type(arg) is str}
        if (args.count("--model-path") != 1 or args[args.index("--model-path") + 1:][:1] != ["/models"]
                or options & {"--trust-remote-code", "--json-model-override-args", "--model-impl"}):
            raise ValueError("SGLANG_SUPPLY_INPUT_LAUNCH_UNVERIFIED")
        verify_launch(target, container, version=env.engine.version, candidate_command=COMMAND,
                      declaration_only=declaration_only)

    result["verify_launch"] = launch
    if check_id == "SUP-09":
        profile = source_profile(env.engine.version)
        source, marker, _ = profile["inventory_script"].rpartition('if __name__ == "__main__":')
        if not marker:
            raise ValueError("SGLANG_SUPPLY_INPUT_SOURCE_READER_INVALID")
        source += f"FILES = {(QWEN.removeprefix('sglang/'),)!r}\nprint(json.dumps(collect(), sort_keys=True))\n"
        size, digest = QWEN_SOURCES[env.engine.version]
        profile.update(inventory_script=source, inventory_script_sha256=sha256_hex(source.encode()),
                       sources={QWEN: {"size": size, "sha256": digest}}, groups={"selected_model": [QWEN]})
        result.update(source_profile=profile, assess_inventory=assess_inventory)
    return result
