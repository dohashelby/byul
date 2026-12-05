"""Opt in to active Python source evidence on the selected SUP-04 boot."""

from functools import partial

from guard.models import canonical_json, sha256_hex

from .native_b.live import ASSET_SCHEMA, ASSET_TEMPLATE_SHA256, _assets
from .native_c.asset_sources import asset_bytes

from .native_b.supply import validate_supply_receipt
from .native_c.sglang_combined_preparation import validate_session
from .native_c.sglang_profiler_preparation import entry_assets

_HELPER = "guard_request_identity_sensor.py"
_COMBINED_HELPER = "sup04-combined-identity-helper.py"


def prepare_source_launch(combined, supply):
    """Keep the default boot intact and use one loader for the opt-in observers."""
    assets = validate_session(combined)
    observed = validate_supply_receipt(supply)
    if (supply["slot"] != "supconsumption" or combined["version"] != supply["version"]
            or "model_selection" not in combined or "supply" in combined
            or "guard_source_provenance.py" not in observed
            or any(name != _HELPER and name in assets and assets[name] != raw for name, raw in observed.items())
            or set(combined["private_files"]) & set(supply["private_files"])):
        raise ValueError("SGLANG_SUP04_SOURCE_LAUNCH_SCOPE_INVALID")
    if _COMBINED_HELPER in assets or _COMBINED_HELPER in observed:
        raise ValueError("SGLANG_SUP04_SOURCE_BOOTSTRAP_CHANGED")
    assets[_COMBINED_HELPER] = assets.pop(_HELPER)
    assets.update(observed)
    pins = {name: sha256_hex(raw) for name, raw in observed.items()}
    code = assets["combined-bootstrap.py"].decode().replace(_HELPER, _COMBINED_HELPER)
    declaration = "_INSTALLED = False\n"
    anchor = "    if SUPPLY is not None:\n"
    if code.count(declaration) != 1 or code.count(anchor) != 1:
        raise ValueError("SGLANG_SUP04_SOURCE_BOOTSTRAP_CHANGED")
    code = code.replace(declaration, f"ASSETS.update({pins!r})\n" + declaration)
    key = supply["private_files"]["supconsumption-supply-key.json"]["sha256"]
    install = _INSTALL.replace("__KEY__", repr(key)).replace("__BASE__", repr(pins["guard_lifecycle_base.py"]))
    install = install.replace("__HELPER__", repr(pins["guard_request_identity_sensor.py"]))
    install = install.replace("__SEALED__", repr(pins["guard_sealed_session.py"]))
    bootstrap = code.replace(anchor, install + anchor).encode()
    compile(bootstrap, "selected-sup04-source-bootstrap", "exec")
    assets["combined-bootstrap.py"] = bootstrap
    entry = entry_assets(bootstrap, filename="combined-bootstrap.py", namespace="_guard_sglang_combined_bootstrap")
    assets.update({"combined-launch.py": entry["launch.py"], "sitecustomize.py": entry["sitecustomize.py"]})
    return assets, {
        "schema": "guard-sglang-sup04-source-launch/1", "version": supply["version"],
        "base_sha256": sha256_hex(canonical_json(combined)), "supply_sha256": sha256_hex(canonical_json(supply)),
        "assets": {name: sha256_hex(raw) for name, raw in assets.items()},
        "combined_asset_path_overrides": {_HELPER: _COMBINED_HELPER},
        "private_files": {**combined["private_files"], **supply["private_files"]},
        "data_directory": supply["data_directory"], "launch_command": combined["launch_command"],
        "required_environment": combined["required_environment"], "installed": False,
    }


def source_launch_mount_profile(combined, supply):
    """Compare the exact selected public boot and observer bytes on a read-only mount."""
    assets, receipt = prepare_source_launch(combined, supply)
    names = ("combined-bootstrap.py", "combined-launch.py", "sitecustomize.py",
             "guard_source_provenance.py", "guard_supply_sensor.py", "guard_model_selection_sensor.py")
    expected = {name: {"bytes": len(assets[name]), "sha256": receipt["assets"][name]} for name in names}
    template = asset_bytes("assets/sglang_profiler_asset_inventory_v1.py.txt")
    if sha256_hex(template) != ASSET_TEMPLATE_SHA256:
        raise ValueError("SGLANG_SUP04_SOURCE_MOUNT_READER_CHANGED")
    reader = template.decode()
    for key, value in (("__GUARD_FILES__", names), ("__GUARD_PRIVATE_FILES__", ()),
                       ("__GUARD_INVENTORY_SCHEMA__", ASSET_SCHEMA)):
        if reader.count(key) != 1:
            raise ValueError("SGLANG_SUP04_SOURCE_MOUNT_READER_CHANGED")
        reader = reader.replace(key, repr(value))
    return {"source": reader.encode(), "assess": partial(_assets, expected=expected),
            "launch_receipt_sha256": sha256_hex(canonical_json(receipt)),
            "supply_receipt_sha256": receipt["supply_sha256"]}


_INSTALL = """    if _MODEL_SENSOR is None:
        raise RuntimeError('SGLANG_SUP04_SOURCE_MODEL_LOAD_OBSERVER_REQUIRED')
    source_helper = profiler._private_module('_guard_sglang_sup04_source_helper',
        'guard_request_identity_sensor.py', raw['guard_request_identity_sensor.py'])
    source_sensor = profiler._private_module('_guard_sglang_sup04_source_sensor',
        'guard_supply_sensor.py', raw['guard_supply_sensor.py'])
    if source_sensor.install(slot='supconsumption', expected_key_sha256=__KEY__, helper=source_helper,
            profile_registry=source_sensor.sglang_reuse_b_profile_registry(),
            expected_base_sha256=__BASE__, expected_helper_sha256=__HELPER__, expected_sealed_sha256=__SEALED__,
            allow_sealed=True, source_file_provenance=True, model_load_probe_module=_MODEL_SENSOR,
            expected_model_load_probe_sha256=hashlib.sha256(raw['guard_model_selection_sensor.py']).hexdigest()) is not True:
        raise RuntimeError('SGLANG_SUP04_SOURCE_OBSERVER_UNAVAILABLE')
    _SUPPLY_OBSERVERS['supconsumption'] = source_sensor
    bases.append(source_sensor._BASE)
"""
