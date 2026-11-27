"""The closed set of normal reads and requests used in one owned namespace."""
import json
import re
import sys
import time
import urllib.error
import urllib.request
import uuid


base, operation = sys.argv[1:3]
assert re.fullmatch(r'http://(?:[0-9]{1,3}\.){3}[0-9]{1,3}:8000', base)
browser = urllib.request.build_opener(urllib.request.ProxyHandler({}))
model = 'test-model'
record = {}


def send(path, body=None, limit=65536):
    start = time.time_ns()
    if body is None:
        request = urllib.request.Request(base + path, headers={'Connection': 'close'})
    else:
        own_request = 'byul-owned-positive-' + uuid.uuid4().hex
        request = urllib.request.Request(base + path, json.dumps(body).encode(), {
            'Content-Type': 'application/json', 'Connection': 'close', 'X-Request-Id': own_request,
        }, method='POST')
    try:
        with browser.open(request, timeout=12) as response:
            raw = response.read(limit + 1)
            if len(raw) > limit:
                raise ValueError('RESPONSE_LIMIT')
            metrics = {'status': response.status, 'response_bytes': len(raw)}
    except urllib.error.HTTPError as error:
        raw = b''
        metrics = {'status': error.code}
    metrics.update(started_utc_ns=start, finished_utc_ns=time.time_ns())
    return metrics, raw


def completion(body, path='/v1/completions'):
    status, raw = send(path, body)
    if status.get('status') != 200:
        return status
    response = json.loads(raw)
    usage = response.get('usage') or {}
    status.update(model_matches=response.get('model') == model,
                  one_choice=isinstance(response.get('choices'), list) and len(response['choices']) == 1,
                  prompt_tokens=usage.get('prompt_tokens'), completion_tokens=usage.get('completion_tokens'))
    return status


if operation == 'health':
    record, _ = send('/health')
elif operation == 'retry-control':
    record = completion({'model': model, 'prompt': 'hello', 'max_tokens': 1, 'temperature': 0})
    record['dispatches'] = 1
elif operation == 'api-schema':
    record, payload = send('/openapi.json', limit=2097152)
    if record.get('status') == 200:
        paths = json.loads(payload).get('paths', {})
        record['advertised'] = {name: name in paths for name in ('/health', '/v1/completions', '/v1/chat/completions',
            '/v1/responses', '/v1/responses/{response_id}', '/tokenize', '/start_profile', '/stop_profile',
            '/sleep', '/wake_up', '/collective_rpc')}
elif operation == 'cache-config':
    record, payload = send('/metrics', limit=1048576)
    record['registered_configuration'] = {}
    record['idle_cache_usage_series'] = []
    if record.get('status') == 200:
        for line in payload.decode().splitlines():
            if line.startswith('vllm:cache_config_info{'):
                for name in ('enable_prefix_caching','block_size','cache_dtype'):
                    if (match := re.search(r'(?:[,{])'+name+r'="([a-zA-Z0-9_.-]{1,32})"',line)):
                        record['registered_configuration'].setdefault(name,[]).append(match.group(1))
            if re.match(r'^vllm:(?:kv|gpu)_cache_usage_perc[\{ ]',line):
                record['idle_cache_usage_series'].append(float(line.rsplit(' ',1)[1]))
elif operation == 'token-normal':
    settings = json.loads(sys.argv[3])
    tokenizer, raw = send('/tokenize', {'model': model, 'prompt': 'ping', 'add_special_tokens': False, 'return_token_strs': False})
    record['tokenizer'] = tokenizer
    if tokenizer.get('status') == 200:
        body = json.loads(raw)
        tokens = body.get('tokens')
        count = len(tokens) if isinstance(tokens, list) else None
        accepted = (count is not None and 1 <= count <= min(64, settings['max_input_tokens'])
                    and body.get('count') == count and body.get('max_model_len') == settings['max_model_len']
                    and all(type(token) is int and 0 <= token < 2**31 for token in tokens))
        tokenizer.update(token_count=count, normal_shape_verified=accepted, max_model_len=body.get('max_model_len'))
        if accepted:
            record['completion'] = completion({'model': model, 'prompt': tokens, 'max_tokens': 1})
            record['completion']['prompt_count_matches_tokenizer'] = record['completion'].get('prompt_tokens') == count
elif operation == 'sampling-normal':
    settings = json.loads(sys.argv[3])
    assert settings['max_tokens'] == 1
    record = completion({'model': model, **settings})
    record['declared_option_names'] = sorted(set(settings) - {'prompt'})
elif operation == 'chat-normal':
    record = completion({'model': model, 'messages': [{'role': 'user', 'content': 'hello'}], 'max_tokens': 1},
                        '/v1/chat/completions')
else:
    raise ValueError('UNEXPECTED_NORMAL_OPERATION')
print(json.dumps(record, sort_keys=True))
