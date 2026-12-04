"""Exact local originals for already captured normal Runtime record hops."""
import re

from guard.adapters.vllm_file_read_sensor import dependency
from guard.models import sha256_hex
from guard.runtime.bounded import strict_json

_HASH=re.compile('[0-9a-f]{64}')


def read_hop_originals(path,pin,*,env,target_sha256,session,runtime_path):
    """Verify byte references only, without decoding payloads or granting TLS."""
    if type(pin) is not str or not _HASH.fullmatch(pin):
        raise ValueError('RUNTIME_HOP_ORIGINAL_MANIFEST_PIN_REQUIRED')
    raw=dependency(path,pin)
    value=strict_json(raw,limit=128*1024)
    if (type(value) is not dict or set(value)!={'schema','environment_sha256','target_sha256','session','originals'}
            or value['schema']!='guard-runtime-hop-original-files/1' or not env.hash_ok()
            or value['environment_sha256']!=env.ref().sha256 or value['target_sha256']!=target_sha256
            or value['session']!=session or runtime_path['target_sha256']!=target_sha256
            or runtime_path['session']!=session or type(value['originals']) is not list
            or len(value['originals'])>512):
        raise ValueError('RUNTIME_HOP_ORIGINAL_MANIFEST_SCOPE_INVALID')
    expected={row['capture_sha256'] for row in runtime_path['hop_captures']}
    originals={}
    for ref in value['originals']:
        if (type(ref) is not dict or set(ref)!={'path','sha256'}
                or type(ref['path']) is not str or not ref['path']
                or type(ref['sha256']) is not str or not _HASH.fullmatch(ref['sha256'])
                or ref['sha256'] not in expected or ref['sha256'] in originals):
            raise ValueError('RUNTIME_HOP_ORIGINAL_SET_INVALID')
        body=dependency(ref['path'],ref['sha256'])
        if not 0<len(body)<=65536:
            raise ValueError('RUNTIME_HOP_ORIGINAL_SIZE_INVALID')
        expected_rows=[row for row in runtime_path['hop_captures'] if row['capture_sha256']==ref['sha256']]
        parsed=strict_json(body,limit=65536)
        if any(parsed!={'schema':'guard-owned-runtime-hop-capture/1',
                **{k:v for k,v in row.items() if k!='capture_sha256'}} for row in expected_rows):
            raise ValueError('RUNTIME_HOP_ORIGINAL_DESCRIPTION_MISMATCH')
        originals[ref['sha256']]={'sha256':sha256_hex(body),'bytes':len(body)}
    if set(originals)!=expected:
        raise ValueError('RUNTIME_HOP_ORIGINAL_SET_INCOMPLETE')
    return {'schema':'guard-runtime-hop-original-review/1','manifest_sha256':pin,
        'originals':list(originals.values()),'reference_bytes_reverified':True,
        'sender_process_verified':False,'TLS_peer_or_channel_verified':False,
        'receiver_provenance_verified':False,'whole_scope_complete':False}
