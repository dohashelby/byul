"""Compare the optional KV hooks with an installed vLLM 0.34.0 distribution."""

from importlib.metadata import PackageNotFoundError, version
from types import SimpleNamespace

import pytest

from serving_runtime.audit_plugin.kv_contract import check_kv_signatures, load_kv_contract
from serving_runtime.audit_plugin.kv_observation import install_kv_safely
from serving_runtime.audit_plugin.kv_prefix import install_prefix_audit


def test_installed_vllm_034_signatures():
    try:
        installed = version("vllm")
    except PackageNotFoundError:
        pytest.skip("vLLM 0.34.0 distribution is not installed")
    if installed != "0.34.0":
        pytest.skip(f"vLLM {installed} installed, expected 0.34.0")
    assert len(load_kv_contract()) == 3


def test_signature_mismatch_leaves_engine_methods_unwrapped(monkeypatch):
    from serving_runtime.audit_plugin import kv_contract

    class ChangedScheduler:
        def schedule(self, renamed_argument=False):
            return "engine still runs"

    original = ChangedScheduler.schedule

    def changed_contract():
        check_kv_signatures(ChangedScheduler, object, object)

    monkeypatch.setattr(kv_contract, "load_kv_contract", changed_contract)
    writer = SimpleNamespace()
    assert install_kv_safely(writer, install_prefix_audit, {}, writer) is None
    assert writer.kv_hook_install_errors == 1
    assert ChangedScheduler.schedule is original
    assert ChangedScheduler().schedule() == "engine still runs"


def test_downloaded_wheel_signatures_and_calls():
    _check_wheel("BYUL_VLLM_KV_WHEEL", "7d96231fc141ad4b3a441292b77362b285b335ca7d1b0e2ab441d4ebde82f405")


def test_x86_64_wheel_signatures_and_calls():
    _check_wheel("BYUL_VLLM_034_WHEEL", "79ca4b3cd74aec08c4bf476bdf0cb15735b605ae5368526a2faae1e30f044ca2")


def _check_wheel(variable, digest):
    import ast
    import hashlib
    import os
    from zipfile import ZipFile

    from serving_runtime.audit_plugin.kv_contract import MANAGER, POOL, SCHEDULER

    path = os.environ.get(variable)
    if not path:
        pytest.skip(f"{variable} not supplied")
    with open(path, "rb") as wheel_file:
        assert hashlib.file_digest(wheel_file, "sha256").hexdigest() == digest
    with ZipFile(path) as wheel:
        def source(name):
            return ast.parse(wheel.read("vllm/v1/" + name + ".py"))

        def methods(module, class_name):
            cls = next(n for n in module.body if isinstance(n, ast.ClassDef) and n.name == class_name)
            return {n.name: n for n in cls.body if isinstance(n, ast.FunctionDef)}

        scheduler = methods(source("core/sched/scheduler"), "Scheduler")
        manager = methods(source("core/kv_cache_manager"), "KVCacheManager")
        pool = methods(source("core/block_pool"), "BlockPool")
        for extracted, contract in ((scheduler, SCHEDULER), (manager, MANAGER), (pool, POOL)):
            for name, (names, defaults) in contract.items():
                args = extracted[name].args
                assert not (args.posonlyargs or args.kwonlyargs or args.vararg or args.kwarg), name
                assert [arg.arg for arg in args.args] == names.split(), name
                assert tuple(ast.literal_eval(d) for d in args.defaults) == defaults, name

        def calls(tree, name):
            return [n for n in ast.walk(tree) if isinstance(n, ast.Call)
                    and isinstance(n.func, ast.Attribute) and n.func.attr == name]

        alloc_calls = calls(scheduler["schedule"], "allocate_slots")
        assert len(alloc_calls) == 2
        assert all(len(c.args) == 2 for c in alloc_calls)
        assert sum({"new_computed_blocks", "delay_cache_blocks"} <= {k.arg for k in c.keywords}
                   for c in alloc_calls) == 1
        cache_calls = calls(source("core/single_type_kv_cache_manager"), "cache_full_blocks")
        assert cache_calls and all(
            not c.args and {k.arg for k in c.keywords} == set(POOL["cache_full_blocks"][0].split()[1:])
            for c in cache_calls
        )
