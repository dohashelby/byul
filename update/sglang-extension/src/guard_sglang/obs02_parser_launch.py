"""Build the opt-in OBS-02 parser path from an approved startup selection."""

from importlib.resources import files

from guard.models import canonical_json, sha256_hex

from .native_b.parser_support import parser_support_contract
from .native_b.process_analysis import PROCESS_SOURCE_SHA256
from .native_b.startup_inputs import startup_trial_arguments
from .native_c.sglang_combined_preparation import validate_session
from .native_c.sglang_profiler_preparation import entry_assets
from .obs02_startup_control import prepare_selected_startup
from .obs02_termination_launch import prepare_obs02_termination_launch


def prepare_selected_parser_launch(store, plan_ref, env, target, *, combined, termination=None, case,
                                   normal_arguments, normal_launch, attempt_id, require_release=False):
    if type(require_release) is not bool:
        raise ValueError("SGLANG_OBS02_PARSER_RELEASE_SELECTION_INVALID")
    prepared = prepare_selected_startup(
        store, plan_ref, env, target, normal_arguments=normal_arguments, attempt_id=attempt_id,
        normal_launch=normal_launch)
    if combined["version"] != prepared["version"]:
        raise ValueError("SGLANG_OBS02_PARSER_LAUNCH_VERSION_CHANGED")
    if (case == "normal_start") != (termination is not None):
        raise ValueError("SGLANG_OBS02_PARSER_LAUNCH_CASE_UNVERIFIED")
    recipe = parser_support_contract(prepared, case)
    arguments = startup_trial_arguments(prepared, case, normal_arguments)
    assets = (validate_session(combined) if termination is None
              else prepare_obs02_termination_launch(combined, termination)[0])
    package = files(__package__)
    process = package.joinpath("native_b", "process_observation.py").read_bytes()
    if sha256_hex(process) != PROCESS_SOURCE_SHA256:
        raise ValueError("SGLANG_OBS02_PARSER_PROCESS_SOURCE_CHANGED")
    directory = f"/guard-lifecycle/data/obs02-cli-{case}-{prepared['attempt_sha256'][:24]}"
    added = {
        "obs02-parser-agent.py": package.joinpath("obs02_parser_boot.py").read_bytes(),
        "obs02-parser-probe.py": recipe["source"],
        "obs02-parser-process.py": process,
        "obs02-parser-loader.py": recipe["loader_base_source"],
    }
    if not added.keys().isdisjoint(assets):
        raise ValueError("SGLANG_OBS02_PARSER_ASSET_CONFLICT")
    assets.update(added)
    pins = {name: sha256_hex(raw) for name, raw in added.items()}
    code = assets["combined-bootstrap.py"].decode()
    anchor = "    install()\n    import runpy\n"
    selected_entry = "    install()\n" + _RUN.format(
        pins=pins, config=recipe["config"], directory=directory, require_release=require_release)
    prefix, present, _ = code.partition(anchor)
    if not present or code.count(anchor) != 1:
        raise ValueError("SGLANG_OBS02_PARSER_BOOTSTRAP_CHANGED")
    code = prefix + selected_entry
    bootstrap = code.encode()
    compile(bootstrap, "selected-obs02-parser-bootstrap", "exec")
    assets["combined-bootstrap.py"] = bootstrap
    entry = entry_assets(bootstrap, filename="combined-bootstrap.py", namespace="_guard_sglang_combined_bootstrap")
    assets.update({"combined-launch.py": entry["launch.py"], "sitecustomize.py": entry["sitecustomize.py"]})
    receipt = {
        "schema": "guard-sglang-obs02-parser-launch/1", "version": prepared["version"], "case": case,
        "preparation": prepared, "asset_sha256": {name: sha256_hex(raw) for name, raw in assets.items()},
        "parser_record_directory": directory, "directory_mode": "0700", "file_mode": "0600",
        "combined_sha256": sha256_hex(canonical_json(combined)),
        "termination_directory": termination["data_directory"] if termination is not None else None,
        "termination_sha256": sha256_hex(canonical_json(termination)) if termination is not None else None,
        "private_files": combined["private_files"], "launch_command": combined["launch_command"],
        "required_environment": combined["required_environment"],
        "requires_owned_release_pipe": require_release,
        "installed": False, "control_issued": False, "whole_check_verified": False,
    }
    return assets, receipt, arguments


_RUN = """    profiler = _profiler()
    selected = {{name: profiler.verified_bytes(ROOT / name, digest) for name, digest in {pins!r}.items()}}
    agent = profiler._private_module('_guard_sglang_obs02_parser_agent',
        'obs02-parser-agent.py', selected['obs02-parser-agent.py'])
    return agent.run_selected(argv, config={config!r}, directory={directory!r}, finder=_FINDER,
        finder_type=SharedFinder, profiler=profiler, sources=selected, require_release={require_release!r})
"""
