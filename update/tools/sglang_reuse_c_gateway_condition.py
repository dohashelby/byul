"""Read pinned historical normal Gateway originals; no HTTP or raw export."""
import argparse
from pathlib import Path
import re

from guard.adapters.sglang_audit_auth_gateway_originals import review_saved_normal_condition
from guard.adapters.vllm_file_read_sensor import dependency
from guard.models import canonical_json,sha256_hex
from guard.runtime.bounded import strict_json


def assess(inputs,*,read_original=dependency):
    if (type(inputs) is not dict or set(inputs)!={'schema','version','source_cycle','originals'}
            or inputs['schema']!='guard-saved-gateway-normal-condition-input/1'
            or inputs['version'] not in ('0.5.22','0.5.23')
            or type(inputs['source_cycle']) is not str or re.fullmatch(r'R[1-9][0-9]*',inputs['source_cycle']) is None
            or type(inputs['originals']) is not dict
            or set(inputs['originals'])!={'wire','receipt','journal','capture','ready','runtime_policy'}):
        raise ValueError('C_GATEWAY_CONDITION_INPUT_INVALID')
    raws={}
    for name,ref in inputs['originals'].items():
        if (type(ref) is not dict or set(ref)!={'path','sha256'} or type(ref['path']) is not str
                or not ref['path'] or type(ref['sha256']) is not str
                or re.fullmatch('[0-9a-f]{64}',ref['sha256']) is None):
            raise ValueError('C_GATEWAY_CONDITION_REFERENCE_INVALID')
        data=read_original(ref['path'],ref['sha256'])
        if type(data) is not bytes or not 0<len(data)<=256*1024 or sha256_hex(data)!=ref['sha256']:
            raise ValueError('C_GATEWAY_CONDITION_ORIGINAL_INVALID')
        raws[name]=data
    return review_saved_normal_condition(raws,version=inputs['version'],source_cycle=inputs['source_cycle'])


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--inputs',required=True)
    parser.add_argument('--inputs-sha256',required=True)
    parser.add_argument('--out',required=True,type=Path)
    args=parser.parse_args(argv)
    inputs=strict_json(dependency(args.inputs,args.inputs_sha256),limit=65536)
    result=assess(inputs)
    with args.out.open('xb') as stream:stream.write(canonical_json(result))
    return result


if __name__=='__main__':main()
