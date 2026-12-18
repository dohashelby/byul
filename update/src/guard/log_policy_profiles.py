"""Pure versioned manual-evidence ceilings; no engine/runtime imports.

An existing contract never acquires newly supported collectors. New collectors
need a new contract ID in a new CheckDef/judge parameter revision.
"""
from dataclasses import dataclass


@dataclass(frozen=True)
class LogPolicyContract:
    collectors: frozenset[str]
    client_request_id_trust: str
    trusted_fields: frozenset[str]


CONTRACTS = {
    'legacy-native-info/1': LogPolicyContract(frozenset({'guard-vllm-native-info-v1'}),
        'untrusted_correlation', frozenset({'process', 'level', 'source'})),
    # SGLang request log reference collector (2026-12-18 user decision "SGLang 새 정책"): its own contract
    # ID; the legacy contract never acquires this collector.
    'sglang-request-log/1': LogPolicyContract(frozenset({'guard-sglang-request-log-v1'}),
        'untrusted_correlation', frozenset({'timestamp', 'event'})),
}


def policy_supported(values, contract='legacy-native-info/1'):
    selected = CONTRACTS.get(contract)
    return (selected is not None and values.get('collector_profile') in selected.collectors
            and values.get('client_request_id_trust') == selected.client_request_id_trust
            and set(values.get('required_trusted_fields', ())) <= selected.trusted_fields)
