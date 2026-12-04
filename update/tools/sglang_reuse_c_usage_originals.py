"""Exact-hash local collection of existing usage originals; never send a report."""
import argparse
import inspect
from pathlib import Path
import re

from guard.adapters.sglang_usage_network_delivery import project_originals
from guard.adapters.vllm_file_read_sensor import dependency
from guard.models import canonical_json,sha256_hex
from guard.runtime.bounded import strict_json


def _read_optional(path,pin,limit):
    if path is None and pin is None:return None
    if type(pin) is not str or not re.fullmatch('[0-9a-f]{64}',pin) or path is None:
        raise ValueError('C_USAGE_ORIGINAL_PIN_REQUIRED')
    raw=dependency(path,pin)
    if len(raw)>limit:raise ValueError('C_USAGE_ORIGINAL_TOO_LARGE')
    return raw


def collect(*, policy_path,policy_sha256,receiver_plan_path,receiver_plan_sha256,side,
            receipts_path,receipts_sha256,digests_path,digests_sha256,
            sender_candidate_path,sender_candidate_sha256,expected_target_sha256,
            sender_payload_files=None):
    if side not in {'baseline','candidate'}:raise ValueError('C_USAGE_SIDE_INVALID')
    raw=_read_optional(policy_path,policy_sha256,128*1024)
    plan_raw=_read_optional(receiver_plan_path,receiver_plan_sha256,65536)
    if raw is None or plan_raw is None:raise ValueError('C_USAGE_APPROVED_POLICY_REQUIRED')
    policy,plan=strict_json(raw,limit=128*1024),strict_json(plan_raw,limit=65536)
    scope=policy['scope'];version=scope['versions'][side]
    if (scope['environment']!='S' or scope['region']!='ap-northeast-2' or scope['strict_gateway'] is not True
            or plan.get('schema')!='byul-env-s-owned-usage-receiver/1' or plan.get('policy_sha256')!=policy_sha256):
        raise ValueError('C_USAGE_APPROVED_POLICY_BINDING_INVALID')
    name=side+'-usage-receiver-pod.json'
    manifest_raw=_read_optional(Path(receiver_plan_path).parent/name,plan['sha256_by_file'][name],128*1024)
    manifest=strict_json(manifest_raw,limit=128*1024)
    container,=manifest['spec']['containers'];command=container['command']
    if (manifest['metadata']['namespace']!=scope['namespace'] or len(command)!=7
            or command[:5]!=['python3','-I','-S','-B','-c'] or command[6]!=version
            or sha256_hex(command[5].encode())!=plan['source_sha256']):
        raise ValueError('C_USAGE_RECEIVER_DECLARATION_MISMATCH')
    receipts=_read_optional(receipts_path,receipts_sha256,2*1024**2)
    digests=_read_optional(digests_path,digests_sha256,2*1024**2)
    candidate_raw=_read_optional(sender_candidate_path,sender_candidate_sha256,4*1024**2)
    candidate=strict_json(candidate_raw,limit=4*1024**2) if candidate_raw is not None else None
    payloads=None
    if sender_payload_files is not None:
        if type(sender_payload_files) is not list or len(sender_payload_files)>512:
            raise ValueError('C_USAGE_PAYLOAD_FILES_INVALID')
        payloads={}
        for row in sender_payload_files:
            if type(row) is not dict or set(row)!={'path','sha256'} or row['sha256'] in payloads:
                raise ValueError('C_USAGE_PAYLOAD_FILES_INVALID')
            payload=_read_optional(row['path'],row['sha256'],2048)
            if payload is None:raise ValueError('C_USAGE_PAYLOAD_FILES_INVALID')
            payloads[row['sha256']]=payload
    result=project_originals(version=version,namespace=scope['namespace'],allowed_policy=policy['policy_values']['OBS-05'],
        receipts_raw=receipts,digests_raw=digests,sender_payloads=payloads,sender_candidate=candidate,
        expected_environment_sha256=scope['environment_refs'][side]['sha256'],expected_target_sha256=expected_target_sha256)
    result.update(operating_policy_sha256=policy_sha256,receiver_plan_sha256=receiver_plan_sha256,
        receiver_manifest_sha256=sha256_hex(manifest_raw),declared_receiver_source_sha256=plan['source_sha256'],
        original_sha256={'receipts':receipts_sha256,'digests':digests_sha256,'candidate':sender_candidate_sha256},
        actual_receiver_deployment_verified=False)
    return result


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--inputs',required=True,type=Path)
    parser.add_argument('--inputs-sha256',required=True)
    parser.add_argument('--out',required=True,type=Path)
    args=parser.parse_args(argv)
    raw=_read_optional(args.inputs,args.inputs_sha256,65536)
    values=strict_json(raw,limit=65536)
    if type(values) is not dict or set(values)!=set(inspect.signature(collect).parameters):
        raise ValueError('C_USAGE_INPUT_FIELDS_INVALID')
    result=collect(**values);result['inputs_sha256']=args.inputs_sha256
    with args.out.open('xb') as stream:stream.write(canonical_json(result))
    return result


if __name__=='__main__':main()
