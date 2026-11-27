"""Two ordinary owned completions with different client-generated identifiers."""

import hashlib
import hmac
import ipaddress
import json
import secrets
import sys
import time
import urllib.request
import uuid


def capture(url, expected_ip, model):
    if url != 'http://' + str(ipaddress.IPv4Address(expected_ip)) + ':8000':
        raise ValueError('normal completion target differs from the owned engine Pod')
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    key = secrets.token_bytes(32)
    rows = []
    for _ in range(2):
        request_id = 'byul-owned-normal-' + uuid.uuid4().hex
        request = urllib.request.Request(url+'/v1/completions',
            json.dumps({'model':model,'prompt':'hello','max_tokens':1,'temperature':0,'stream':False}).encode(),
            {'Content-Type':'application/json','X-Request-Id':request_id,'Connection':'close'},method='POST')
        start = time.monotonic_ns()
        with opener.open(request,timeout=8) as response:
            raw = response.read(65537)
            if len(raw) > 65536:
                raise ValueError('normal completion response exceeds the fixed cap')
            body = json.loads(raw)
            choices = body.get('choices')
            rows.append({'http':response.status,'model_matches':body.get('model')==model,
                         'normal_shape':type(choices) is list and len(choices)==1 and
                                        (body.get('usage') or {}).get('completion_tokens')==1,
                         'request_session_hmac_sha256':hmac.new(key,b'byul-owned-req12/1\0'+request_id.encode(),hashlib.sha256).hexdigest(),
                         'body_bytes':len(raw),'elapsed_ns':time.monotonic_ns()-start,'finished_utc_ns':time.time_ns()})
    if rows[0]['request_session_hmac_sha256'] == rows[1]['request_session_hmac_sha256']:
        raise ValueError('two distinct normal request IDs are required')
    return rows


if __name__ == '__main__':
    print(json.dumps(capture(*sys.argv[1:])))
