"""CLI for exact-hash local saved Runtime normal originals. No live collection."""
import argparse
import inspect
import json
from pathlib import Path

from guard.adapters.vllm_file_read_sensor import dependency
from guard.models import canonical_json, sha256_hex
from guard.runtime.bounded import strict_json
from tools.sglang_reuse_c_gateway_evidence import collect_existing_runtime_attempt


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--inputs', required=True, type=Path)
    parser.add_argument('--inputs-sha256', required=True)
    parser.add_argument('--out', required=True, type=Path)
    args = parser.parse_args(argv)
    pin = args.inputs_sha256
    if len(pin) != 64 or any(ch not in '0123456789abcdef' for ch in pin):
        raise ValueError('C_RUNTIME_INPUT_PIN_REQUIRED')
    raw = dependency(args.inputs, pin)
    values = strict_json(raw, limit=65536)
    if type(values) is not dict or set(values) != set(inspect.signature(collect_existing_runtime_attempt).parameters):
        raise ValueError('C_RUNTIME_INPUT_FIELDS_INVALID')
    result = collect_existing_runtime_attempt(**values)
    result['input_declaration_sha256'] = pin
    encoded = canonical_json(result)
    # Exclusive output preserves existing reports and originals.
    with args.out.open('xb') as stream:
        stream.write(encoded)
    receipt = {'artifact_sha256': sha256_hex(encoded),
               'same_gateway_attempt_correlated': result['attempt']['same_gateway_attempt_correlated'],
               'handler_execution_verified': False, 'whole_scope_complete': False}
    print(json.dumps(receipt, sort_keys=True))
    return receipt


if __name__ == '__main__':
    main()
