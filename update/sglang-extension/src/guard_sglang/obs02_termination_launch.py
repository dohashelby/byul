"""Add the separately sealed OBS-02 termination observer to the selected SGLang boot."""

from guard.models import canonical_json, sha256_hex

from .native_b.termination import validate_termination_receipt
from .native_c.sglang_combined_preparation import validate_session
from .native_c.sglang_profiler_preparation import entry_assets


_INSTALL = """    sensor = profiler._private_module('_guard_sglang_termination',
        'guard_termination_sensor.py', raw['guard_termination_sensor.py'])
    if sensor.install(allow_sealed=True) is not True:
        raise RuntimeError('SGLANG_COMBINED_TERMINATION_OBSERVER_UNAVAILABLE')
    _TERMINATION_SENSOR = sensor
    bases.append(sensor._BASE)
"""


def prepare_obs02_termination_launch(combined, termination):
    """Keep the prior combined bytes intact and generate one explicitly selected variant."""
    assets = validate_session(combined)
    additions = validate_termination_receipt(termination)
    if combined["version"] != termination["version"]:
        raise ValueError("SGLANG_OBS02_TERMINATION_VERSION_CHANGED")
    if any(name in assets and assets[name] != raw for name, raw in additions.items()):
        raise ValueError("SGLANG_OBS02_TERMINATION_ASSET_CONFLICT")
    assets.update(additions)
    pins = {name: sha256_hex(raw) for name, raw in additions.items()}
    code = assets["combined-bootstrap.py"].decode("utf-8")
    code = _insert(code, "_INSTALLED = False\n",
                   f"ASSETS.update({pins!r})\n_TERMINATION_SENSOR = None\n_INSTALLED = False\n")
    code = _insert(code, "def install():\n", "def install():\n    global _TERMINATION_SENSOR\n")
    code = _insert(code, "    if _INSTALLED:\n", """    if _INSTALLED:
        if _TERMINATION_SENSOR is None or _TERMINATION_SENSOR._BASE is None:
            raise RuntimeError('SGLANG_COMBINED_TERMINATION_OBSERVER_LOST')
""")
    anchor = "    # Remove only these newly installed private finders"
    code = _insert(code, anchor, _INSTALL + anchor)
    bootstrap = code.encode()
    compile(bootstrap, "selected-obs02-combined-bootstrap", "exec")
    assets["combined-bootstrap.py"] = bootstrap
    entry = entry_assets(bootstrap, filename="combined-bootstrap.py", namespace="_guard_sglang_combined_bootstrap")
    assets.update({"combined-launch.py": entry["launch.py"], "sitecustomize.py": entry["sitecustomize.py"]})
    return assets, {
        "schema": "guard-sglang-obs02-combined-termination-launch/1", "version": combined["version"],
        "base_combined_sha256": sha256_hex(canonical_json(combined)),
        "termination_receipt_sha256": sha256_hex(canonical_json(termination)),
        "termination_directory": termination["data_directory"], "termination_directory_mode": "0700",
        "assets": {name: {"bytes": len(raw), "sha256": sha256_hex(raw)} for name, raw in assets.items()},
        "private_files": combined["private_files"], "launch_command": combined["launch_command"],
        "required_environment": combined["required_environment"], "installed": False,
    }


def _insert(source, anchor, replacement):
    if source.count(anchor) != 1:
        raise ValueError("SGLANG_OBS02_COMBINED_BOOTSTRAP_CHANGED")
    return source.replace(anchor, replacement)
