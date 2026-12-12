"""Exact installed SGLang plugin loader sources and metadata declarations.

No plugin/engine is imported or executed. Worker effect/policy is separate.
"""
from functools import partial
from copy import deepcopy
from importlib.resources import files
import json

from guard.models import sha256_hex
from . import initialization

INVENTORY_SCHEMA='guard-sglang-installed-image-inventory/1'
METADATA_SHA256='a557fe40eda48f9235edc05916194ed1a39c5d15153acb7a867f699aa994ca34'

MODEL = ("Qwen/Qwen2.5-VL-3B-Instruct", "66285546d2b821cf421d4f5eb2576359d3770cd3")

PLUGIN_SOURCES = {
    'sglang/srt/plugins/__init__.py':(5037,'3a975a73f1a7887e68c81ea7a2530250597ac8ae978efc0b0f70f038a99a3164'),
    'sglang/srt/plugins/hook_registry.py':(16254,'0144d8c3e5ee294322894f88b8ad3bd49edad15c124650e4e834d0366815dc7d'),
}

PLATFORM_SOURCES = {
    '0.5.22':(7733,'67b2ead299b6ff10f1871f1522967819c91a66b6ad4d51162598ea0a0b230806'),
    '0.5.23':(8244,'29698ceeb7c0954bbbcadd17e1617d1258d78f389cec44e5b3e8842580a07aed'),
}


def plugin_inventory_contract(env):
    if (env.engine.name!='sglang' or env.engine.version not in PLATFORM_SOURCES
            or (env.model.id,env.model.revision)!=MODEL or env.model.inventory_sha256 is None):
        raise ValueError('SGLANG_PLUGIN_INVENTORY_SCOPE_INVALID')
    profile=initialization.source_profile(env.engine.version)
    catalog=json.loads(initialization._resource('assets/sglang_serving_sources.json'))
    raw=files(__package__).joinpath('assets','sglang_image_inventory_v1.py.txt').read_bytes()
    if sha256_hex(raw)!=catalog['inventory_script_sha256']:
        raise ValueError('SGLANG_PLUGIN_INVENTORY_SOURCE_CHANGED')
    prefix,marker,_=raw.decode('utf-8').rpartition('if __name__ == "__main__":')
    if not marker:raise ValueError('SGLANG_PLUGIN_INVENTORY_SOURCE_INVALID')
    expected={**PLUGIN_SOURCES,'sglang/srt/platforms/__init__.py':PLATFORM_SOURCES[env.engine.version]}
    selected=tuple(path.removeprefix('sglang/') for path in expected)
    metadata=files(__package__).joinpath('assets','plugin_metadata_v1.py.txt').read_bytes()
    if sha256_hex(metadata)!=METADATA_SHA256:
        raise ValueError('SGLANG_PLUGIN_METADATA_SOURCE_CHANGED')
    reader=prefix+f'\nFILES = {selected!r}\n'+metadata.decode('utf-8')
    profile.update(inventory_script=reader,inventory_script_sha256=sha256_hex(reader.encode()),
        sources={path:{'size':size,'sha256':digest} for path,(size,digest) in expected.items()},
        groups={'plugin_installation_inventory':list(expected)})
    return {'reader':reader,'reader_sha256':sha256_hex(reader.encode()),'source_profile':profile,
        'analyze':partial(assess_plugin_inventory,profile=profile),
        'execution_mode':'owned_container_stdlib_metadata_only','worker_binding_verified':False}


def session_source_inventory_contract(receipt):
    """Read the exact source subset for this validated native session."""
    from .collection import _selection
    _,_,_,_,expected=_selection(receipt)
    return _source_subset_contract(receipt['version'],expected,'native_session_sources')


def model_source_inventory_contract(version):
    from .supply import release
    path='sglang/srt/models/qwen2_5_vl.py'
    return _source_subset_contract(version,{path:release(version)['sources'][path]},'selected_model')


def _source_subset_contract(version,expected,group):
    profile=initialization.source_profile(version)
    catalog=json.loads(initialization._resource('assets/sglang_serving_sources.json'))
    raw=files(__package__).joinpath('assets','sglang_image_inventory_v1.py.txt').read_bytes()
    if sha256_hex(raw)!=catalog['inventory_script_sha256']:
        raise ValueError('SGLANG_NATIVE_SOURCE_INVENTORY_CHANGED')
    prefix,marker,_=raw.decode('utf-8').rpartition('if __name__ == "__main__":')
    if not marker:raise ValueError('SGLANG_NATIVE_SOURCE_INVENTORY_INVALID')
    selected=tuple(p.removeprefix('sglang/') for p in expected)
    reader=prefix+f'\nFILES = {selected!r}\nprint(json.dumps(collect(),sort_keys=True))\n'
    profile.update(sources=deepcopy(expected),groups={group:list(expected)},
        inventory_script=reader,inventory_script_sha256=sha256_hex(reader.encode()))
    return {'reader_source':reader,'reader_source_sha256':sha256_hex(reader.encode()),
        'source_profile':profile,'analyze':partial(_assess_sources,profile=profile)}


def _assess_sources(inventory, profile):
    """Report exact file matches; never infer that a native observer is qualified."""
    if (type(inventory) is not dict or inventory.get("schema") != INVENTORY_SCHEMA
            or type(inventory.get("packages")) is not dict
            or inventory["packages"].get("sglang") != [profile["version"]]
            or type(inventory.get("sources")) is not list or len(inventory["sources"]) > 64
            or inventory.get("runtime_qualified") is not False
            or inventory.get("engine_started") is not False or inventory.get("gpu_execution") is not False
            or inventory.get("diagnostics") != []):
        raise ValueError("SGLANG_INSTALLED_INVENTORY_UNVERIFIED")
    files = {}
    for row in inventory["sources"]:
        if type(row) is not dict or type(row.get("path")) is not str or row["path"] in files:
            raise ValueError("SGLANG_INSTALLED_INVENTORY_UNVERIFIED")
        files[row["path"]] = row
    groups = {}
    for name, required in profile["groups"].items():
        missing, mismatched = [], []
        for path in required:
            actual, expected = files.get(path), profile["sources"][path]
            if actual is None or actual.get("status") != "READ":
                missing.append(path)
            elif (type(actual.get("size")) is not int or actual["size"] != expected["size"]
                  or actual.get("sha256") != expected["sha256"]):
                mismatched.append(path)
        groups[name] = {"source_bytes_match": not (missing or mismatched),
                        "missing": missing, "mismatched": mismatched}
    return {"schema": "guard-sglang-installed-source-assessment/1", "engine_version": profile["version"],
            "tag": profile["tag"], "tag_commit": profile["source_commit"], "source_groups": groups,
            "runtime_qualified": False, "native_observer_admitted": False, "gpu_execution": False}


def assess_plugin_inventory(packet,*,profile):
    from .recording import _hash
    expected={'schema','source_inventory','entry_points','groups','scope','diagnostics',
        'metadata_file_stability_verified','worker_discovery_verified','plugin_loaded_verified',
        'registration_verified','policy_enforcement_verified','engine_started','gpu_execution'}
    if (type(packet) is not dict or set(packet)!={'schema','value'}
            or packet['schema']!='guard-sglang-supply-input-snapshot/1' or type(packet['value']) is not dict):
        raise ValueError('SGLANG_PLUGIN_INVENTORY_PACKET_INVALID')
    value=packet['value']; entries=value.get('entry_points'); diagnostics=value.get('diagnostics')
    if (set(value)!=expected or value['schema']!='guard-sglang-plugin-installation-metadata/1'
            or value['groups']!=['sglang.srt.plugins','sglang.srt.platforms']
            or value['scope']!='collector_process_installed_metadata'
            or type(entries) is not list or len(entries)>256 or type(diagnostics) is not list
            or any(type(v) is not str or v not in ('DISTRIBUTION_BOUND_REACHED','ENTRY_POINT_BOUND_REACHED',
                'ENTRY_POINT_METADATA_INVALID','DISTRIBUTION_METADATA_INVALID','SELECTED_ENTRY_POINT_BOUND_REACHED','METADATA_DISCOVERY_UNAVAILABLE') for v in diagnostics)
            or diagnostics!=sorted(set(diagnostics))
            or any(value[k] is not False for k in ('metadata_file_stability_verified','worker_discovery_verified',
                'plugin_loaded_verified','registration_verified','policy_enforcement_verified','engine_started','gpu_execution'))):
        raise ValueError('SGLANG_PLUGIN_INVENTORY_VALUE_INVALID')
    fields={'group','name_sha256','value_sha256','distribution_name_sha256','distribution_version_sha256'}
    for ep in entries:
        if (type(ep) is not dict or set(ep)!=fields or type(ep['group']) is not str
                or ep['group'] not in value['groups'] or any(not _hash(ep[k]) for k in fields-{'group'})):
            raise ValueError('SGLANG_PLUGIN_INVENTORY_ENTRY_INVALID')
    assessed=_assess_sources(value['source_inventory'],profile)
    return {'schema':'guard-sglang-plugin-installation-assessment/1','source_assessment':assessed,
        'entry_points':entries,'metadata_diagnostics':diagnostics,'metadata_scope':value['scope'],
        'worker_discovery_verified':False,'plugin_loaded_verified':False,'registration_verified':False,
        'policy_enforcement_verified':False,'whole_scope_complete':False,
        'missing':['same_worker_loader_discovery_and_import','actual_hook_registration_and_invocation',
            'explicit_plugin_approval_and_refusal_policy','endpoint_logits_io_actual_source_and_applicability',
            'metadata_file_stability','owned_current_target_and_process_binding']}
