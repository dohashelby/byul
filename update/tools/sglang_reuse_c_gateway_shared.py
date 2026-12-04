"""One saved approved normal request for four checks; no request or send code."""
import argparse
import inspect
from pathlib import Path
import re

from guard.adapters.sglang_audit_auth_gateway_reuse import receipt_reference_link,shared_views
from guard.adapters.vllm_file_read_sensor import dependency
from guard.models import canonical_json,sha256_hex
from guard.runtime.bounded import strict_json
from tools.sglang_reuse_c_gateway_evidence import collect_existing_runtime_attempt


def _read(path,pin,limit):
    if type(pin) is not str or not re.fullmatch('[0-9a-f]{64}',pin):
        raise ValueError('C_GATEWAY_SHARED_ORIGINAL_PIN_REQUIRED')
    raw=dependency(path,pin)
    if len(raw)>limit:raise ValueError('C_GATEWAY_SHARED_ORIGINAL_TOO_LARGE')
    return raw


def collect(*,normal_inputs=None,projection_inputs=None,reader_inputs=None):
    normal=projection=reader=None;approval=None
    if normal_inputs is not None:
        if type(normal_inputs) is not dict or set(normal_inputs)!=set(inspect.signature(collect_existing_runtime_attempt).parameters):
            raise ValueError('C_GATEWAY_SHARED_NORMAL_FIELDS_INVALID')
        # Called once. Native feed absence does not prevent these normal-only views.
        normal=collect_existing_runtime_attempt(**normal_inputs)
        approval=sha256_hex(canonical_json({'source':normal_inputs['source'],
            'approved_roles':normal_inputs['approved_roles'],'policy':normal_inputs['policy']}))
    if projection_inputs is not None:
        fields={'policy_path','policy_sha256','support_path','support_sha256','version','test_policy_sha256',
                'private_path','private_sha256'}
        if type(projection_inputs) is not dict or set(projection_inputs)!=fields:
            raise ValueError('C_GATEWAY_SHARED_PROJECTION_FIELDS_INVALID')
        values=projection_inputs;private=None
        if values['private_path'] is not None or values['private_sha256'] is not None:
            if values['private_path'] is None:raise ValueError('C_GATEWAY_SHARED_ORIGINAL_PIN_REQUIRED')
            private=_read(values['private_path'],values['private_sha256'],2*1024**2)
        projection=receipt_reference_link(_read(values['policy_path'],values['policy_sha256'],65536),
            _read(values['support_path'],values['support_sha256'],65536),version=values['version'],
            test_policy_sha256=values['test_policy_sha256'],private_raw=private)
    if reader_inputs is not None:
        if type(reader_inputs) is not dict or set(reader_inputs)!={'path','sha256'}:
            raise ValueError('C_GATEWAY_SHARED_READER_FIELDS_INVALID')
        reader=strict_json(_read(reader_inputs['path'],reader_inputs['sha256'],256*1024),limit=256*1024)
    common=shared_views(normal,approval_sha256=approval,reader=reader)
    return {'schema':'guard-sglang-shared-gateway-normal-review/1','shared':common,'normal':normal,
        'receipt_reference_link':projection,'reader_original_sha256':reader_inputs['sha256'] if reader_inputs else None,
        'projection_link_is_same_request_proof':False,
        'input_missing':{'normal':normal_inputs is None,'projection':projection_inputs is None,'reader':reader_inputs is None},
        'producer_authenticated':False,'handler_execution_verified':False,'independent_arrival_time_verified':False,
        'whole_scope_complete':False}


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--inputs',required=True,type=Path)
    parser.add_argument('--inputs-sha256',required=True)
    parser.add_argument('--out',required=True,type=Path)
    args=parser.parse_args(argv)
    values=strict_json(_read(args.inputs,args.inputs_sha256,65536),limit=65536)
    if type(values) is not dict or set(values)!=set(inspect.signature(collect).parameters):
        raise ValueError('C_GATEWAY_SHARED_INPUT_FIELDS_INVALID')
    result=collect(**values);result['inputs_sha256']=args.inputs_sha256
    with args.out.open('xb') as stream:stream.write(canonical_json(result))
    return result


if __name__=='__main__':main()
