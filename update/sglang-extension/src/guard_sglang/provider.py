"""Register SGLang without loading observation or engine dependencies."""

from functools import partial
from pathlib import Path

from guard.adapters.engine_provider import EngineProvider
from guard.adapters.openai_engine import SGLangAdapter

from .catalog import (
    OWNED_COHORT_BUDGET_IMPL, OWNED_STORED_ORIGINALS_IMPL, RELEASES,
    SAVED_GATEWAY, SAVED_GATEWAY_IMPL, SAVED_USAGE_IMPL,
)

_OWNED_EVIDENCE_CONTRACTS = frozenset({
    "sglang_owned_asgi_send_wait", "sglang_owned_input_boundaries",
    "sglang_owned_model_descriptor", "sglang_owned_termination_receipts",
    "sglang_owned_retry_effective",
})


class SGLangProvider(EngineProvider):
    def __init__(self):
        super().__init__("sglang", SGLangAdapter)

    def executor(self, executor, implementation, version=None):
        if (implementation == SAVED_GATEWAY_IMPL and version in RELEASES.values()
                and executor in SAVED_GATEWAY.values()):
            return partial(_saved_gateway, executor)
        if implementation == OWNED_COHORT_BUDGET_IMPL and executor == "stream_buffer" and version in RELEASES.values():
            from .native_a.sglang_reuse_a_factory import executor_factory

            return executor_factory(executor, implementation, version)
        if implementation == OWNED_STORED_ORIGINALS_IMPL and executor == "stored_responses" and version in RELEASES.values():
            from .native_c import stored_factory

            return stored_factory
        if implementation == SAVED_USAGE_IMPL and executor == "boundary_egress" and version in RELEASES.values():
            from .native_c.usage_review import usage_factory

            return usage_factory
        return super().executor(executor, implementation, version)

    def execution_recipe_files(self, factory):
        from .native_c import recipe_files as stored_recipe_files

        root = Path(__file__).parent
        return (super().execution_recipe_files(factory) | set(root.glob("*.py"))
                | {path for package in ("native_a", "native_b") for path in (root / package).rglob("*")
                   if path.is_file() and path.suffix in {".py", ".txt", ".json"}}
                | stored_recipe_files(factory))

    def evidence_contract(self, name, *args, **kwargs):
        if name in _OWNED_EVIDENCE_CONTRACTS:
            from .native_a.sglang_reuse_a_factory import evidence_contract

            return evidence_contract(name, *args, **kwargs)
        if name == "sglang_owned_identity_source_bundle":
            from .native_a.sglang_reuse_a_source_bundle import identity_source_bundle

            return identity_source_bundle(*args, **kwargs)
        if name == "supply_observer_session":
            from .native_b.supply import prepare_supply_session

            return prepare_supply_session(*args, **kwargs)
        if name == "sglang_owned_plugin_inventory":
            from .native_b.inventory import plugin_inventory_contract

            return plugin_inventory_contract(*args, **kwargs)
        if name == "sglang_owned_recording_capture":
            from .native_b.collection import recording_capture_contract
            from .native_c.asset_sources import asset_bytes

            reader = asset_bytes("assets/sglang_profiler_recording_reader_v1.py.txt")
            return recording_capture_contract(*args, reader_template=reader, **kwargs)
        return super().evidence_contract(name, *args, **kwargs)


def _saved_gateway(executor, config):
    from .saved_gateway import SavedGatewayExecutor

    if config.get("lab_activation") or config.get("record_attestation"):
        raise ValueError("SGLANG_SAVED_GATEWAY_CONFIGURATION_INVALID")
    return SavedGatewayExecutor(executor, config.get(executor))


def contribution():
    return SGLangProvider()
