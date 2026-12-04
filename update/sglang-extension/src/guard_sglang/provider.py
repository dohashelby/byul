"""Register SGLang without loading observation or engine dependencies."""

from functools import partial
from pathlib import Path

from guard.adapters.engine_provider import EngineProvider
from guard.adapters.openai_engine import SGLangAdapter

from .catalog import RELEASES, SAVED_GATEWAY, SAVED_GATEWAY_IMPL


class SGLangProvider(EngineProvider):
    def __init__(self):
        super().__init__("sglang", SGLangAdapter)

    def executor(self, executor, implementation, version=None):
        if (implementation == SAVED_GATEWAY_IMPL and version in RELEASES.values()
                and executor in SAVED_GATEWAY.values()):
            return partial(_saved_gateway, executor)
        return super().executor(executor, implementation, version)

    def execution_recipe_files(self, factory):
        return super().execution_recipe_files(factory) | set(Path(__file__).parent.glob("*.py"))


def _saved_gateway(executor, config):
    from .saved_gateway import SavedGatewayExecutor

    if config.get("lab_activation") or config.get("record_attestation"):
        raise ValueError("SGLANG_SAVED_GATEWAY_CONFIGURATION_INVALID")
    return SavedGatewayExecutor(executor, config.get(executor))


def contribution():
    return SGLangProvider()
