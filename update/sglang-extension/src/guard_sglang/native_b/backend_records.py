"""Existing closed dispatch counter validation; no backend qualification."""

import re


def _hash(value):
    return type(value) is str and re.fullmatch('[0-9a-f]{64}', value) is not None


def _integer(value, low=0):
    return type(value) is int and low <= value < 2**63


def sglang_reuse_b_dispatch_order(value):
    """Validate a bounded prefix against the original aggregate counters."""
    rows,limited=value['dispatch_order'],value['dispatch_order_bound_reached']
    if type(rows) is not list or len(rows)>32 or type(limited) is not bool or limited and len(rows)!=32:return False
    if rows and not value['profile_hook_installed']:return False
    keys={'python_entry':'python_entries','python_exit':'python_exits','native_c_entry':'native_c_entries',
          'native_c_return':'native_c_returns','native_c_error':'native_c_errors'}
    counts={method:{key:0 for key in keys.values()} for method in value['dispatches']}
    opened={};last_id=0
    for row in rows:
        if (type(row) is not dict or set(row)!={'dispatch_id','method','event','owner_hmac_sha256'}
                or not _integer(row['dispatch_id'],1) or type(row['method']) is not str or row['method'] not in counts
                or type(row['event']) is not str or row['event'] not in keys
                or row['owner_hmac_sha256'] is not None and not _hash(row['owner_hmac_sha256'])):return False
        serial,method,event,owner=(row[k] for k in ('dispatch_id','method','event','owner_hmac_sha256'))
        family='python' if event.startswith('python_') else 'native'
        if event.endswith('_entry'):
            if serial!=last_id+1:return False
            last_id=serial;opened[serial]=(method,family,owner)
        elif opened.pop(serial,None)!=(method,family,owner):return False
        counts[method][keys[event]]+=1
    if any((count>value['dispatches'][method][key] if limited else count!=value['dispatches'][method][key])
            for method,items in counts.items() for key,count in items.items()):return False
    if not limited and any(sum(family==wanted for _,family,_ in opened.values())!=value[key]
            for wanted,key in (('python','unfinished_python_entries'),('native','unfinished_native_entries'))):return False
    return True


def sglang_reuse_b_backend(value, *, methods=('stop','__exit__','export_chrome_trace','_disable_profiler'), owner_counts=False):
    if value is None: return True
    flags = {'dependency_source_verified','gpu_completion_verified','trace_finalization_verified',
             'device_allocator_release_verified'}
    ordered=type(value) is dict and bool({'dispatch_order','dispatch_order_bound_reached'} & value.keys())
    if (type(value) is not dict or set(value) != flags | {'profile_hook_installed','profile_hook_restored',
            'dispatches','unfinished_python_entries','unfinished_native_entries'} | (
                {'per_owner_dispatches','owner_observation_bound_reached'} if owner_counts else set()) | (
                {'dispatch_order','dispatch_order_bound_reached'} if ordered else set())
            or any(value[k] is not False for k in flags)
            or any(type(value[k]) is not bool for k in ('profile_hook_installed','profile_hook_restored'))
            or any(not _integer(value[k]) for k in ('unfinished_python_entries','unfinished_native_entries'))
            or type(value['dispatches']) is not dict
            or set(value['dispatches']) != set(methods)):
        return False
    maps=[value['dispatches']]
    if owner_counts:
        owners=value['per_owner_dispatches']
        if (type(value['owner_observation_bound_reached']) is not bool or type(owners) is not dict
                or len(owners)>16 or any(not _hash(key) for key in owners)):return False
        maps.extend(owners.values())
    for mapping in maps:
        if type(mapping) is not dict or set(mapping)!=set(methods):return False
        for counts in mapping.values():
            if (type(counts) is not dict or set(counts) != {'python_entries','python_exits','native_c_entries',
                    'native_c_returns','native_c_errors'} or any(not _integer(n) for n in counts.values())
                    or counts['python_exits'] > counts['python_entries']
                    or counts['native_c_returns'] + counts['native_c_errors'] > counts['native_c_entries']):
                return False
    # These are invariants of the exact existing Probe, including legacy
    # recordings without dispatch_order. A closed detail prefix cannot fill
    # impossible aggregate counts or a hook that was never installed.
    totals=value['dispatches']
    if (sum(c['python_entries']-c['python_exits'] for c in totals.values())!=value['unfinished_python_entries']
            or sum(c['native_c_entries']-c['native_c_returns']-c['native_c_errors'] for c in totals.values())!=value['unfinished_native_entries']):
        return False
    if owner_counts:
        if value['owner_observation_bound_reached'] and len(value['per_owner_dispatches'])!=16:return False
        if any(sum(owner[method][key] for owner in value['per_owner_dispatches'].values())>count
                for method,counts in totals.items() for key,count in counts.items()):return False
    if not value['profile_hook_installed'] and (any(n for c in totals.values() for n in c.values())
            or value['unfinished_python_entries'] or value['unfinished_native_entries']
            or owner_counts and (value['per_owner_dispatches'] or value['owner_observation_bound_reached'])):
        return False
    if ordered and not sglang_reuse_b_dispatch_order(value):return False
    return True
