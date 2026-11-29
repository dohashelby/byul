"""Read one byte from a small owned SSE response and close that connection."""

import hashlib
import hmac
from http.client import HTTPConnection
import ipaddress
import json
from pathlib import Path
import sys
import time
from urllib.parse import urlsplit
import uuid


def owned_target(url, ip):
    parts = urlsplit(url)
    return (parts.scheme, parts.hostname, parts.port, parts.path, parts.query, parts.fragment, parts.username, parts.password) == (
        'http', str(ipaddress.ip_address(ip)), 8000, '', '', '', None, None)


def run(url, ip, model):
    if not owned_target(url, ip):
        raise ValueError('cancel control target differs from the owned engine Pod')
    key = Path('/guard-byul-id-probe/secret.key').read_bytes()
    if len(key) != 32:
        raise ValueError('invalid same-session cancellation key')
    request_id = 'byul-lif10-' + uuid.uuid4().hex + '-disconnect'
    tag = hmac.new(key, b'byul-lif10-id-pair/1\0http\0' + hashlib.sha256(request_id.encode()).digest(), hashlib.sha256).hexdigest()
    body = {'model': model, 'prompt': 'hello', 'max_tokens': 8, 'temperature': 0, 'stream': True}
    source = HTTPConnection(str(ipaddress.ip_address(ip)), port=8000, timeout=15)
    start = time.time_ns()
    try:
        source.request('POST', '/v1/completions', json.dumps(body).encode(),
                       {'Content-Type': 'application/json', 'X-Request-Id': request_id, 'Connection': 'close'})
        with source.getresponse() as response:
            status = response.status
            if status != 200:
                raise ValueError('owned cancellation control lacked HTTP 200')
            stream = response.headers.get_content_type() == 'text/event-stream'
            got_byte = bool(response.read(1)) if stream else False
            close_utc = time.time_ns()
    finally:
        source.close()
    return {'http_request_session_hash':tag,'status':status,'event_stream':stream,'received_first_response_byte':got_byte,
            'dispatch_count':1,'started_utc_ns':start,'client_close_started_utc_ns':close_utc,
            'client_close_finished_utc_ns':time.time_ns()}


if __name__ == '__main__':
    print(json.dumps(run(*sys.argv[1:])))
