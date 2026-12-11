"""Single normal stored-response HTTP request from an owned Kubernetes probe."""

import base64
import http.client
import ipaddress
import json
import os
import re
import sys
from threading import Timer


PATH = '/v1/responses'
OBJECT = re.compile(r'[a-zA-Z0-9_]{1,200}\Z')
AUTH = re.compile(r'Bearer [A-Za-z0-9._~+/-]{1,4096}={0,2}\Z')
LIMIT = 128 * 1024


def exchange(spec, timeout):
    host, port = ipaddress.ip_address(spec['host']), spec['port']
    auth, method, path, body = (spec[key] for key in ('authorization','method','path','body'))
    if not AUTH.fullmatch(auth) or type(port) is not int or not 1 <= port <= 65535:
        raise ValueError('OWNED_STORE_WIRE_SCOPE')
    headers = {'Authorization':auth}
    if method=='POST' and path==PATH and type(body) is dict:
        body = json.dumps(body,ensure_ascii=False,allow_nan=False,separators=(',',':')).encode()
        if not 0 < len(body) <= 16384:
            raise ValueError('OWNED_STORE_WIRE_BODY')
        headers['Content-Type']='application/json'
    elif method!='GET' or body is not None or not path.startswith(PATH+'/') or not OBJECT.fullmatch(path[len(PATH)+1:]):
        raise ValueError('OWNED_STORE_WIRE_PATH')
    connection=http.client.HTTPConnection(str(host),port,timeout=timeout)
    try:
        connection.connect()
        peer, peer_port, *_=connection.sock.getpeername()
        if ipaddress.ip_address(peer)!=host or peer_port!=port:
            raise ValueError('OWNED_STORE_WIRE_PEER')
        connection.request(method,path,body=body,headers=headers)
        response=connection.getresponse()
        raw=response.read(LIMIT+1)
        if len(raw)>LIMIT or response.length not in (None,0):
            raise ValueError('OWNED_STORE_WIRE_RESPONSE_BOUND')
        return {'status':response.status,'body':base64.b64encode(raw).decode('ascii')}
    finally:
        connection.close()


if __name__=='__main__':
    try:
        seconds=float(sys.argv[1])
        if not 0 < seconds <= 25:
            raise ValueError('OWNED_STORE_WIRE_TIMEOUT')
        watchdog=Timer(seconds,lambda:os._exit(124))
        watchdog.daemon=True
        watchdog.start()
        payload=json.loads(sys.stdin.buffer.read(32769))
        print(json.dumps(exchange(payload,seconds),separators=(',',':')))
    except Exception:
        sys.exit(77)
