"""REQ-10 sampling limits at the engine entry (2026-12-04 user decision, producer re-qualification).

Candidate observer, V1 engine path. It wraps `EngineCore.add_request` of the pinned
`vllm.v1.engine.core` bytes and records, per request that reaches the engine core:

- `request_sha256`: the session-keyed fingerprint of the internal request ID, the same
  secret and the same fingerprint function as the existing V1 runner consumption rows
  (`vllm_consumption_callback`, unchanged), so runner rows join on it;
- `prompt_sha256`: a session-keyed HMAC of the prompt token-ID list. The host computes
  the same value for each case's fixed prompt, so a case joins its engine request
  without `VLLM_DISABLE_REQUEST_ID_RANDOMIZATION` (an engine behaviour change, not a
  sensor overlay). Token IDs are hashed only; no prompt, token or output value is kept;
- the normalized limits the engine received (max_tokens, min_tokens, temperature and
  top_p in thousandths) and whether the entry returned or raised.

The stop decision (`vllm/v1/core/sched/utils.py` check_stop) and the min_tokens logits
processor are pinned as bytes only (`assets/vllm_requal_observer_pins.json`, observer_use
`not_wrapped`); they are not wrapped and the consumer marks them as unobserved. A
request rejected before the engine core leaves no row here: the consumer accepts that
absence only with a positive control in the same window.
"""
from __future__ import annotations

import hashlib
import hmac
import json
from pathlib import Path

from . import vllm_cache_callback as cache
from .vllm_consumption_callback import _milli

CORE = 'vllm.v1.engine.core'
POINT = 'EngineCore.add_request'
TARGETS = {CORE: (POINT,)}
SCHEMA = 'guard-vllm-sampling-limits-callback/1'
PROFILE = 'source-bound-sampling-limits-callback-candidate-v1'
PINS = json.loads((Path(__file__).with_name('assets') / 'vllm_requal_observer_pins.json').read_bytes())
SOURCES = {CORE: tuple(row['sha256'] for row in PINS['modules'][CORE]['rows'])}
MAX_PROMPT_TOKENS = 1 << 16
LIMIT_FIELDS = ('max_tokens', 'min_tokens', 'temperature_milli', 'top_p_milli')


def prompt_digest(secret, token_ids):
    """Session-keyed HMAC of a prompt token-ID list (host and engine compute the same value)."""
    if (type(token_ids) not in (list, tuple) or not token_ids or len(token_ids) > MAX_PROMPT_TOKENS
            or any(type(v) is not int or not 0 <= v < 2**31 for v in token_ids)):
        return None
    raw = json.dumps(list(token_ids), separators=(',', ':')).encode()
    return hmac.new(secret, b'prompt:' + raw, hashlib.sha256).hexdigest()


def limits(params):
    """Normalized limits of a SamplingParams object; integers only, None where unreadable."""
    if params is None:
        return None
    fields = cache.base.attrs(params)
    return {'max_tokens': cache._uint(fields.get('max_tokens')), 'min_tokens': cache._uint(fields.get('min_tokens')),
            'temperature_milli': _milli(fields.get('temperature')), 'top_p_milli': _milli(fields.get('top_p'))}


class SamplingLimitsObserver(cache.CacheCallbackObserver):
    targets = TARGETS
    sources = SOURCES
    schema = SCHEMA
    profile = PROFILE

    def _snapshot(self, point, args, kwargs, result=None, returned=False):
        if point != POINT:
            return {}
        request = args[1] if len(args) > 1 else kwargs.get('request')
        fields = cache.base.attrs(request)
        row = {'request_sha256': self.fingerprint(fields.get('request_id'))}
        if returned:
            return {**row, 'accepted': True}
        ids = fields.get('prompt_token_ids')
        row.update(prompt_sha256=prompt_digest(self.secret, ids) if ids is not None else None,
                   prompt_tokens=len(ids) if type(ids) in (list, tuple) and len(ids) <= MAX_PROMPT_TOKENS else None,
                   limits=limits(fields.get('sampling_params')))
        if row['prompt_sha256'] is None or row['limits'] is None:
            self.gaps.add('SAMPLING_LIMITS_ENTRY_SHAPE_UNAVAILABLE')
        return row
