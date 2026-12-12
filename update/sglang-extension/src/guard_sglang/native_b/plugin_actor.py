"""Fresh per-process plugin observation assets; no new engine/plugin calls."""
from importlib.resources import files
from guard.models import canonical_json, sha256_hex
from . import parser_support,plugin_actor_runtime


def plugin_actor_bootstrap_support():
    """Read current stdlib state without selecting/changing a start method."""
    return plugin_actor_runtime.snapshot()


def prepare_plugin_actor_assets(preparation):
    """Main reuses these exact assets in its existing selected sitecustomize.

    A fresh interpreter needs a fresh probe/context/private sink before vendor
    imports. Controllers are None for this observe-only role; parent trial
    control is not inherited. Actual scheduler role and same-attempt evidence
    are collected separately. Config hash is not runtime approval.
    """
    recipe = parser_support.parser_support_contract(preparation,'normal_start')
    assets = {'guard_plugin_actor_probe.py':recipe['source'],
        'guard_plugin_actor_loader.py':recipe['loader_base_source'],
        'plugin-actor-runtime.py':files(__package__).joinpath('plugin_actor_runtime.py').read_bytes(),
        'plugin-actor-settings.json':canonical_json(recipe['config'])}
    receipt = {'schema':'guard-sglang-plugin-actor-assets/1','version':preparation['version'],
        'preparation_sha256':sha256_hex(canonical_json(preparation)),
        'assets':{name:{'sha256':sha256_hex(raw),'bytes':len(raw)} for name,raw in assets.items()},
        'raw_entry':'ParserSupportProbe','delegate_method':'shared_delegate',
        'runtime_probe':'plugin-actor-runtime.py (stdlib-only; source/actor/transport binding still Main-owned)',
        'bootstrap_factory':'plugin-actor-runtime.create_current_actor_probe(module,loader_base,config,context_reader=...,source_reader=...,on_record=...,before_vendor=Main_protected_barrier)',
        'per_process_context_and_sink_required':True,'control_callbacks_required_to_be_None':True,
        'parent_observer_reused_as_worker':False,'installed':False,'whole_check_verified':False}
    return {'assets':assets,'receipt':receipt,'receipt_raw':canonical_json(receipt),
        'project':'guard_sglang.native_b.plugin_selection.plugin_selection_evidence_inputs(..., collection_kind="source_actor")',
        'requires':['Main protected existing fresh-interpreter sitecustomize executes once per current actor before vendor import',
            'Construct fresh private loader/probe using exact bytes; context_reader=current actor and protected fresh on_record sink; on_snapshot=None,on_prepare_return=None',
            'Use runtime create_current_actor_probe: protected Main before_vendor holds until independent actor-before capture completes; exception aborts before vendor exec. Do not use passive on_record error handling as a control gate.',
            'Append CheckedLoader-compatible shared delegate only after old finder count/removal, before constructing existing SharedFinder; no second vendor execution',
            'Collect current source/actor/raw/transport envelope and original startup scheduler-role receipt independently; no PID-name/parent inference',
            'Do not reuse inherited fork probe. A nonfresh interpreter or already imported module needs a separately proven ownership/reinstallation path, not an automatic exemption'],
        'engine_or_plugin_imported_or_executed':False,'execution_authorized':False}
