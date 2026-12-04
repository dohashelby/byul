"""Register SGLang without loading observation or engine dependencies."""

from functools import partial
from pathlib import Path

from guard.adapters.engine_provider import EngineProvider
from guard.adapters.openai_engine import SGLangAdapter

from .catalog import OWNED_COHORT_BUDGET_IMPL, RELEASES, SAVED_GATEWAY, SAVED_GATEWAY_IMPL


class SGLangProvider(EngineProvider):
    def __init__(self):
        super().__init__("sglang", SGLangAdapter)

    def executor(self, executor, implementation, version=None):
        if (implementation == SAVED_GATEWAY_IMPL and version in RELEASES.values()
                and executor in SAVED_GATEWAY.values()):
            return partial(_saved_gateway, executor)
        if implementation == OWNED_COHORT_BUDGET_IMPL and executor == "stream_buffer" and version in RELEASES.values():
            return _cohort_budget
        return super().executor(executor, implementation, version)

    def execution_recipe_files(self, factory):
        root = Path(__file__).parent
        return (super().execution_recipe_files(factory) | set(root.glob("*.py"))
                | {path for package in ("native_a", "native_b") for path in (root / package).rglob("*")
                   if path.is_file() and path.suffix in {".py", ".txt", ".json"}})

    def evidence_contract(self, name, *args):
        if name == "supply_observer_session":
            from .native_b.supply import prepare_supply_session

            return prepare_supply_session(*args)
        return super().evidence_contract(name, *args)


def _saved_gateway(executor, config):
    from .saved_gateway import SavedGatewayExecutor

    if config.get("lab_activation") or config.get("record_attestation"):
        raise ValueError("SGLANG_SAVED_GATEWAY_CONFIGURATION_INVALID")
    return SavedGatewayExecutor(executor, config.get(executor))


def _cohort_budget(config):
    from .native_a.sglang_reuse_a_factory import factory

    return factory("stream_buffer", config)


def contribution():
    return SGLangProvider()
