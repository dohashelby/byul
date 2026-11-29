"""Match ID pairs to native prefixes captured before the owned Pod was removed."""
import argparse
import hashlib
import hmac
import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def read_run(run, *, run_root=None):
    base = Path(run_root or os.environ.get('BYUL_GPU63_RUN_ROOT', '/srv/byul-a')).resolve()
    root = base / run
    if not re.fullmatch(r'lif10-live-[a-f0-9]{12}', run) or root.resolve() != root:
        raise ValueError('UNEXPECTED_SELECTED_RUN')
    saved=(root/'export/live-result.json').read_bytes()
    live=json.loads(saved)
    if 'cancel_prefix_sha256' in live:
        raw = (root/'export/cancel-prefix.json').read_bytes()
        if sha(raw) != live['cancel_prefix_sha256']:
            raise ValueError('CANCEL_PREFIX_DIGEST_MISMATCH')
        projection = json.loads(raw)
        if (projection['run'] != run or projection['pod_uid'] != live['pod_uid']
                or projection['version'] != live['version'] or projection['observer_session'] != live['observer_session']):
            raise ValueError('CANCEL_PREFIX_SCOPE_MISMATCH')
    elif 'unremoved_staged_keys' in live:
        raise ValueError('CANCEL_PREFIX_UNAVAILABLE')
    else:
        # Legacy runs retained their per-run key instead of a sealed prefix projection.
        projection = project_prefix(root, live, (root/'id-observer/secret.key').read_bytes())
    return {**projection, 'live_result_sha256': sha(saved)}


def project_prefix(root, live, salt):
    raw_pair=(root/'id-observations/pair.jsonl').read_bytes()
    if sha(raw_pair)!=live['observer_pair_recordsha256']:
        raise ValueError('PAIR_RECORD_HASH_MISMATCH')
    pair,=[json.loads(row) for row in raw_pair.splitlines()]
    if pair['pod_uid'] != live['pod_uid'] or pair['http_request_session_hash'] != live['connection']['http_request_session_hash']:
        raise ValueError('PAIR_POD_OR_REQUEST_BINDING_MISMATCH')
    if len(salt) != 32:
        raise ValueError('INVALID_SESSION_KEY')
    known=pair['internal_request_session_hash']

    def matches(value):
        if not isinstance(value,str) or not re.fullmatch('[a-f0-9]{64}',value):
            return False
        projected=hmac.new(salt,b'byul-lif10-id-pair/1\0internal\0'+bytes.fromhex(value),hashlib.sha256).hexdigest()
        return hmac.compare_digest(projected,known)

    assets=root/'assets'
    prep_raw=(assets/'manifest.json').read_bytes()
    prep=json.loads(prep_raw)
    if sha(prep_raw) != live['prepared_sha256'] or prep['session'] != pair['session']:
        raise ValueError('PREPARED_SESSION_BINDING_MISMATCH')
    if sha((assets/'guard_lifecycle_sensor.py').read_bytes())!=prep['assets']['guard_lifecycle_sensor.py']['sha256']:
        raise ValueError('PREPARED_SENSOR_HASH_MISMATCH')
    settings=sha((assets/'settings.json').read_bytes())
    sensor=prep['assets']['guard_lifecycle_sensor.py']['sha256']
    journals={(entry['pid'],entry['start_ticks']):entry for entry in live['journal_seals']}
    receipts, events, changes = [], [], []
    for path in sorted((root/'native-data'/prep['session']).glob('pid-*.jsonl')):
        if path.is_symlink():
            continue
        marker=re.fullmatch(r'pid-([0-9]+)-([0-9]+)\.jsonl',path.name)
        if marker is None:
            continue
        pid,ticks=map(int,marker.groups())
        recorded=journals.get((pid,ticks))
        if recorded is None:
            continue
        raw=path.read_bytes()
        data=sha(raw)
        prefix=hashlib.sha256()
        past='0'*64
        rows=[]
        seen_count=None
        for i, line in enumerate(raw.splitlines(keepends=True)):
            row=json.loads(line)
            if row.get('seq')!=i or row.get('previous_sha256')!=past:
                break
            past=sha(line)
            prefix.update(line)
            rows.append(row)
            if prefix.hexdigest()==recorded['sha256']:
                seen_count=len(rows)
                break
        receipt={'pid':pid,'start_ticks':ticks,'readback_hash':data,'captured_hash':recorded['sha256'],
                 'captured_prefix_record_count':seen_count,'sealed_end_record_seen_in_captured_prefix':False}
        receipts.append(receipt)
        if seen_count is None or rows[0].get('event')!='START':
            continue
        first=rows[0]['payload']
        process=first.get('context') or {}
        if not (first.get('session')==prep['session'] and first.get('settings_sha256')==settings
                and first.get('sensor_sha256')==sensor and process.get('pid')==pid and process.get('start_ticks')==ticks):
            receipt['same_prepared_process_binding']=False
            continue
        receipt['same_prepared_process_binding']=True
        receipt['sealed_end_record_seen_in_captured_prefix']=rows[-1]['event']=='END' and rows[-1]['payload'].get('reason')=='SEALED'
        pools={}
        points={'InputProcessor.assign_request_id','AsyncLLM.abort','EngineCore.abort_requests','Scheduler.finish_requests',
                'Scheduler._free_request_blocks','KVCacheManager.free','BlockPool.free_blocks',
                'InputBatch.remove_request','OutputProcessor.abort_requests'}
        for row in rows:
            content=row['payload']
            point=content.get('point')
            if row['event']!='NATIVE' or point not in points:
                continue
            stage=content.get('phase')
            summary={'pid':pid,'start_ticks':ticks,'time_namespace':process.get('time_namespace'),
                     'monotonic_ns':row['monotonic_ns'],'seq':row['seq'],'point':point,'phase':stage,
                     'source_sha256':content.get('source_sha256')}
            relevant=[{k:v for k,v in request.items() if k not in ('request_sha256', 'external_request_sha256')}
                      for request in content.get('requests',[]) if matches(request.get('request_sha256'))]
            if relevant:
                events.append({**summary,'request_states':relevant})
            if point!='BlockPool.free_blocks':
                continue
            pool=content.get('metadata',{}).get('pool') or {}
            if pool.get('complete') is not True or not (pool_id:=pool.get('pool_sha256')):
                continue
            selected={block['block_sha256']:block['ref_count'] for block in pool.get('blocks',[])
                      if type(block.get('ref_count')) is int and any(matches(v) for v in block.get('observed_request_sha256',[]))}
            if stage=='CALL':
                pools[pool_id]=(summary,selected)
            if stage=='RETURN':
                earlier=pools.pop(pool_id,None)
                valid_callers=any(item.get('point')=='KVCacheManager.free' and any(matches(v) for v in item.get('request_sha256',[]))
                                  for item in content.get('call_chain',[]))
                if earlier and valid_callers:
                    measured=[{'before':earlier[1][b],'after':selected[b]} for b in earlier[1].keys() & selected.keys()]
                    if measured:
                        changes.append({'entry':earlier[0],'return':summary,'values':measured})
    return {'run':root.name,'version':live['version'],'pod_uid':live['pod_uid'],'observer_session':prep['session'],
            'utc':datetime.now(timezone.utc).isoformat(),'prefix_receipts':receipts,
            'matched_native_events':events,'matched_block_refcount_changes':changes}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, help='directory holding archived runs (defaults to BYUL_GPU63_RUN_ROOT)')
    parser.add_argument('run', nargs='+')
    options = parser.parse_args()
    for name in options.run:
        print(json.dumps(read_run(name, run_root=options.root)), flush=True)
