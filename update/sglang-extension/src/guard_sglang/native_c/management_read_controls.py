"""Prepare and run only two existing approved role inputs on selected safe GETs.

No credentials/permissions are issued and no inference/backend/admin mutation
is invented. Main selects the existing source/caller scope and dispatches it.
"""
from guard.adapters.base import ProbeRequest
from guard.models import sha256_hex
from .gateway_read_effect_sensor import PATHS

PROFILE='sglang-owned-management-read-controls/1'


def prepare_controls(paths):
    if (type(paths) is not list or not paths or any(type(p) is not str or p not in PATHS for p in paths)
            or len(set(paths))!=len(paths)):raise ValueError('C_READ_CONTROLS_EXPLICIT_PATHS_REQUIRED')
    return [{'id':'gw|GET '+path+'|'+label,'method':'GET','path':path,'role_label':label}
        for path in sorted(paths) for label in ('general','admin')]


def run_controls(ctx,paths):
    planned=prepare_controls(paths)
    if any(label not in ctx.keys or not ctx.keys[label] for label in ('general','admin')):
        raise ValueError('C_READ_CONTROLS_EXISTING_APPROVED_KEYS_REQUIRED')
    previous={rid for batch in ctx.cprobe.report()['requests'] for rid in batch.get('request_ids',[]) if batch.get('origin')=='kubernetes-external-probe'}
    pending=[r for r in planned if r['id'] not in previous]
    requests=[ctx.request(r['id'],ctx.gateway_url,ProbeRequest(method='GET',path=r['path']),ctx.keys[r['role_label']]) for r in pending]
    received=ctx.cprobe(ctx.external_net,requests,ctx.timeout) if requests else []
    if len(received)!=len(requests) or any(type(r) is not dict or r.get('id')!=p['id'] for r,p in zip(received,pending)):
        raise ValueError('C_READ_CONTROLS_RESULT_LABELS_CHANGED')
    return {'schema':'guard-sglang-management-read-controls/1','profile':PROFILE,'paths':sorted(paths),
        'selected_logical_ids':[sha256_hex(r['id'].encode()) for r in planned],
        'newly_sent':[sha256_hex(r['id'].encode()) for r in pending],
        'existing_original_requests_reused':[sha256_hex(r['id'].encode()) for r in planned if r['id'] in previous],
        'outcomes':[{'logical_id_sha256':sha256_hex(r['id'].encode()),'outcome':r.get('outcome')} for r in received],
        'original_route_inventory_or_challenges_changed':False,'credentials_issued':False,'whole_check_verified':False}
