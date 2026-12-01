"""Consume only root event/rid from JSON; skip opaque request/output values.

Input is the bounded CRI-time/attach-byte projection, never a daemon file.
The syntax scanner validates skipped JSON without constructing its values.
Only HMACs, boundaries, digests and escape predicates leave this module.
"""
import hashlib
import json
import re

from guard.executors.kubernetes_log_integrity import _instant
from guard.report.candidate_log_values import render_values, verify_values
from .sglang_log_integrity_sensor import fingerprint

PROFILE = 'sglang-json-with-native-handler-candidate/1'
MAX_BYTES, MAX_EVENTS = 131072, 128
_PREFIX = re.compile(r'^(?P<cri>\d{4}-\d{2}-\d{2}T[^ ]{1,48}) '
                     r'\[\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\] (?P<json>\{.*)$')
_STRING = re.compile(r'"(?:[^"\\\x00-\x1f]|\\(?:["\\/bfnrt]|u[0-9a-fA-F]{4}))*"')
_NUMBER = re.compile(r'-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?')


class _JSON:
    def __init__(self, text):
        self.text, self.i, self.nodes = text, 0, 0

    def space(self):
        while self.i < len(self.text) and self.text[self.i] in ' \t\r\n': self.i += 1

    def string(self, *, selected=False, limit=2048):
        found = _STRING.match(self.text, self.i)
        if found is None: raise ValueError('invalid JSON string')
        self.i = found.end()
        if not selected: return None
        token = found.group()
        if len(token) > limit: raise ValueError('selected JSON string bound')
        return json.loads(token)

    def value(self, depth=0):
        self.nodes += 1
        if depth > 32 or self.nodes > 8192: raise ValueError('JSON structural bound')
        self.space()
        c = self.text[self.i:self.i + 1]
        if c == '"':
            self.string()
        elif c in {'{', '['}:
            close = '}' if c == '{' else ']'
            self.i += 1
            self.space()
            if self.text[self.i:self.i + 1] == close:
                self.i += 1
                return
            while True:
                self.space()
                if c == '{':
                    self.string()
                    self.space()
                    if self.text[self.i:self.i + 1] != ':': raise ValueError('missing JSON colon')
                    self.i += 1
                self.value(depth + 1)
                self.space()
                sep = self.text[self.i:self.i + 1]
                self.i += 1
                if sep == close: break
                if sep != ',': raise ValueError('missing JSON separator')
        else:
            found = _NUMBER.match(self.text, self.i)
            if found is not None:
                self.i = found.end()
                return
            for token in ('true', 'false', 'null'):
                if self.text.startswith(token, self.i):
                    self.i += len(token)
                    return
            raise ValueError('invalid JSON value')

    def root(self):
        if not self.text.startswith('{'): raise ValueError('object required')
        self.i = 1
        keys, selected = set(), {}
        while True:
            self.space()
            if self.text[self.i:self.i + 1] == '}':
                self.i += 1
                break
            key = self.string(selected=True, limit=256)
            if key in keys or len(keys) >= 16: raise ValueError('duplicate or excessive root keys')
            keys.add(key)
            self.space()
            if self.text[self.i:self.i + 1] != ':': raise ValueError('root colon required')
            self.i += 1
            self.space()
            if key in {'event', 'rid'} and self.text[self.i:self.i + 1] == '"':
                selected[key] = self.string(selected=True, limit=4096)
            else:
                self.value()
            self.space()
            sep = self.text[self.i:self.i + 1]
            self.i += 1
            if sep == '}': break
            if sep != ',': raise ValueError('root separator required')
            # A native json.dumps object never has a trailing comma.
            self.space()
            if self.text[self.i:self.i + 1] == '}': raise ValueError('root trailing comma')
        self.space()
        if self.i != len(self.text): raise ValueError('extra JSON value')
        return selected


def project_capture(raw, window, key):
    if type(raw) is not bytes or len(raw) > MAX_BYTES or type(key) is not bytes or len(key) != 32:
        raise ValueError('SGLANG_LOG_CAPTURE_BOUND_INVALID')
    try:
        since, until = _instant(window['since']), _instant(window['until'])
        if since[0].tzinfo is None or until[0].tzinfo is None or since > until: raise ValueError
        text = raw.decode('utf-8', 'strict')
    except (ValueError, TypeError, KeyError, AttributeError):
        raise ValueError('SGLANG_LOG_CAPTURE_WINDOW_OR_ENCODING_INVALID') from None
    gaps, events, offset = set(), [], 0
    if len(raw) == MAX_BYTES: gaps.add('stdout_capture_bound_reached')
    if text and not text.endswith('\n'): gaps.add('stdout_final_line_unterminated')
    for physical in text.split('\n')[:-1]:
        encoded = (physical + '\n').encode('utf-8')
        start, offset = offset, offset + len(encoded)
        matched = _PREFIX.fullmatch(physical)
        if matched is None:
            if 'byul-obs09-' in physical: gaps.add('trial_line_prefix_unverified')
            continue
        try:
            point = _instant(matched['cri'])
            if point[0].tzinfo is None: raise ValueError('CRI timezone required')
            if not since <= point <= until: continue
            if '\r' in physical: raise ValueError('physical CR is not native JSON escaping')
            selected = _JSON(matched['json']).root()
        except (ValueError, TypeError, AttributeError):
            gaps.add('native_json_line_or_time_unverified')
            continue
        if selected.get('event') != 'request.received': continue
        rid = selected.get('rid')
        digest = fingerprint(key, rid)
        if digest is None: continue
        if len(events) >= MAX_EVENTS:
            gaps.add('stdout_event_bound_reached')
            break
        # Original input goes only through the transient pure display. The
        # retained evidence contains its HMAC, never the value or other JSON.
        display_rows = [{'case': 'native-rid', 'rid_hmac_sha256': digest, 'value': rid}]
        displayed = verify_values(render_values(display_rows), display_rows)
        events.append({'event_index': len(events), 'rid_hmac_sha256': digest,
            'cri_timestamp': matched['cri'], 'start_offset': start, 'end_offset': offset,
            'physical_lines': 1, 'raw_line_sha256': hashlib.sha256(encoded).hexdigest(),
            'original_value_escape_roundtrip_verified': displayed})
    return {'schema': 'guard-sglang-log-json-projection/1', 'profile': PROFILE,
        'capture_sha256': hashlib.sha256(raw).hexdigest(), 'capture_bytes': len(raw),
        'events': events, 'gaps': sorted(gaps), 'producer_authenticated': False,
        'trusted_fields_verified': False, 'whole_check_complete': False}
