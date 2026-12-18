"""Host-side reader of the SGLang engine-callback release rows and their engine-neutral rows (2026-12-18).

The SGLang callback observer (`sglang_engine_callback_sensor`, profile `sglang-engine-callback-metadata/1`)
writes raw rows of its own points. Projections never read them: `neutral_events` turns the qualified rows of
this profile into the engine-neutral callback rows (`guard-engine-callback-neutral/1`) that REQ-17 and REQ-18
read. Units are named, never translated into another engine's meaning:

- `slot_unit` `kv_request_row`: the request's row in SGLang's request-to-token pool (`req_pool_idx`). Rows are
  taken from and given back to the end of the free list (LIFO), so the next request can take a freed row.
- `sampler_state_unit` `batch_build`: SGLang rebuilds the sampler state (including the batch's logit-bias
  tensor) for each prefill batch from the batch's own requests. The state is batch-wide, not per row.

A row is a tag-source candidate; it never certifies installed bytes, a GPU run or a producer registration.
"""
from __future__ import annotations

import json
import re

from guard.adapters import sglang_engine_callback_sensor as sensor

PROFILE = sensor.PROFILE
OBSERVER_SCHEMA = sensor.OBSERVER_SCHEMA
ROWS_FILE = sensor.rows_path()
ROWS_ASSET = sensor.ROWS_FILE
NEUTRAL_SCHEMA = 'guard-engine-callback-neutral/1'
SLOT_UNIT = 'kv_request_row'
SAMPLER_STATE_UNIT = 'batch_build'
_SHA = re.compile('[0-9a-f]{64}')


def rows():
    return sensor.validate_rows(json.loads(ROWS_FILE.read_bytes()))


def row(version):
    return sensor.release_row(rows(), version)


def request_carrier(version):
    return json.loads(json.dumps(row(version)['request_carrier']))


def _sha(value):
    return type(value) is str and _SHA.fullmatch(value) is not None


def _slot(value):
    return type(value) is int and 0 <= value < 2**63


def _restriction(value):
    return value if type(value) is bool else None


def neutral_events(events, *, release=None):
    """Engine-neutral callback rows, in event order, from the qualified rows of this profile.

    `release` (the prepared manifest's release) selects that row's pins; without it any reviewed row's pins
    qualify. A row qualifies when its schema, point and pinned module source match, its entry stayed
    qualified (at the terminal row too) and its process identity is a digest. A `free` entry row whose call
    raised releases nothing.
    """
    selected = [row(release)] if release is not None else list(rows().values())
    pins, modules, units = {}, {}, {}
    for item in selected:
        for point, name in sensor.point_modules(item).items():
            modules.setdefault(point, set()).add(name)
            pins.setdefault((point, name), set()).add(item['source_sha256'][name])
        units.setdefault('slot', set()).add(item['slot_unit'])
        units.setdefault('sampler', set()).add(item['sampler_state_unit'])
    slot_unit = next(iter(units['slot'])) if len(units['slot']) == 1 else None
    sampler_unit = next(iter(units['sampler'])) if len(units['sampler']) == 1 else None
    raised = {(event.get('process_sha256'), event.get('call_sha256')) for event in events
              if type(event) is dict and event.get('schema') == OBSERVER_SCHEMA and event.get('phase') == 'RAISE'}

    def qualified(event):
        point = event.get('point')
        return (event.get('schema') == OBSERVER_SCHEMA and point in modules
                and any(event.get('source_file_sha256') in pins[(point, name)] for name in modules[point])
                and event.get('entry_qualified_before') is True and _sha(event.get('process_sha256'))
                and _sha(event.get('entry_code_sha256')) and type(event.get('fields')) is dict)

    out = []
    for event in events:
        if type(event) is not dict or not qualified(event):
            continue
        point, phase, fields = event['point'], event.get('phase'), event['fields']
        base = {'schema': NEUTRAL_SCHEMA, 'process_sha256': event['process_sha256']}
        if point == sensor.FREE:
            if (phase == 'CALL' and (event['process_sha256'], event.get('call_sha256')) not in raised
                    and _sha(fields.get('request_sha256')) and _slot(fields.get('slot'))):
                out.append({**base, 'kind': 'slot_release', 'request_sha256': fields['request_sha256'],
                            'slot': fields['slot'], 'slot_unit': slot_unit})
            continue
        if phase != 'RETURN' or event.get('entry_qualified_after') is not True:
            continue
        if point == sensor.MATCH:
            tokens = fields.get('device_prefix_tokens')
            if _sha(fields.get('request_sha256')) and _slot(tokens):
                salt = fields.get('request_cache_salt_sha256')
                out.append({**base, 'kind': 'prefix_lookup', 'request_sha256': fields['request_sha256'],
                            'tokens': tokens, 'salt_sha256': salt if _sha(salt) else None})
        elif point == sensor.ALLOC:
            for item in fields.get('assigned') or ():
                if (type(item) is dict and item.get('new') is True and _sha(item.get('request_sha256'))
                        and _slot(item.get('slot'))):
                    out.append({**base, 'kind': 'slot_assign', 'request_sha256': item['request_sha256'],
                                'slot': item['slot'], 'restricted': _restriction(item.get('restricted')),
                                'slot_unit': slot_unit})
        elif point == sensor.EXTEND:
            batch = fields.get('batch')
            if type(batch) is not list:
                continue
            in_use = fields.get('batch_restriction_in_use')
            for index, item in enumerate(batch):
                if type(item) is not dict or not _sha(item.get('request_sha256')) or not _slot(item.get('slot')):
                    continue
                peers = [peer for other, peer in enumerate(batch) if other != index]
                known = all(type(peer) is dict and type(peer.get('restricted')) is bool for peer in peers)
                out.append({**base, 'kind': 'sampler_state', 'request_sha256': item['request_sha256'],
                            'slot': item['slot'], 'restricted': _restriction(item.get('restricted')),
                            'batch_restriction_in_use': in_use if type(in_use) is bool else None,
                            'batch_peers_restricted': any(peer['restricted'] for peer in peers) if known else None,
                            'sampler_state_unit': sampler_unit})
    return out
