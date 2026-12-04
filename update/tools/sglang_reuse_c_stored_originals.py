"""Reconcile existing normal-owner proof/summary originals; no HTTP operations."""
import argparse
import inspect
from pathlib import Path
import re

from guard.adapters.vllm_file_read_sensor import dependency
from guard.executors.stored_response_contract import stamp
from guard.models import canonical_json,sha256_hex
from guard.runtime.bounded import strict_json

_HASH=re.compile('[0-9a-f]{64}')


from guard.adapters.sglang_audit_auth_stored_originals import review, review_saved_pod_gpu_state


def collect(*,proof_path,proof_sha256,batch_path,batch_sha256,policy_path,policy_sha256,side):
    if side not in {'baseline','candidate'}:raise ValueError('C_STORED_ORIGINAL_SCOPE_INVALID')
    for pin in (proof_sha256,batch_sha256,policy_sha256):
        if type(pin) is not str or not _HASH.fullmatch(pin):raise ValueError('C_STORED_ORIGINAL_PIN_REQUIRED')
    policy=strict_json(dependency(policy_path,policy_sha256),limit=128*1024)
    return review(dependency(proof_path,proof_sha256),dependency(batch_path,batch_sha256),side=side,
        version=policy['scope']['versions'][side],environment_sha256=policy['scope']['environment_refs'][side]['sha256'],
        policy_sha256=policy_sha256)


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--inputs',required=True,type=Path)
    parser.add_argument('--inputs-sha256',required=True)
    parser.add_argument('--out',required=True,type=Path)
    args=parser.parse_args(argv)
    if not _HASH.fullmatch(args.inputs_sha256):raise ValueError('C_STORED_ORIGINAL_PIN_REQUIRED')
    values=strict_json(dependency(args.inputs,args.inputs_sha256),limit=65536)
    if type(values) is not dict or set(values)!=set(inspect.signature(collect).parameters):
        raise ValueError('C_STORED_ORIGINAL_INPUT_FIELDS_INVALID')
    result=collect(**values);result['inputs_sha256']=args.inputs_sha256
    with args.out.open('xb') as stream:stream.write(canonical_json(result))
    return result


if __name__=='__main__':main()
