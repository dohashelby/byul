"""Check newly read log sources against the same original Guard report graph."""
import re
from pathlib import Path
from guard.models import canonical_json,sha256_hex
from guard.runtime.bounded import strict_json
from .log_originals import review_saved_log_report
from .field_originals import _original,_report_graph,_reader_for_report
from .log_collection import ARTIFACT


def review_collected_log_report(store,report_ref,evidence_ref):
    reviewed=review_saved_log_report(store,report_ref,evidence_ref)
    report,plan,_=_report_graph(store,report_ref);evd=_reader_for_report(store,report,plan,evidence_ref)
    env=store.resolve(evd.environment);policy=store.resolve(plan.inputs.policy)
    raw,artifact=_original(store,evd,ARTIFACT,256*1024);packet=strict_json(raw,limit=256*1024)
    sample_raw,_=_original(store,evd,'log_samples.json',16*1024**2);sample=strict_json(sample_raw,limit=16*1024**2)['capture']
    if (type(packet) is not dict or set(packet)!={'schema','preparation','projection_sha256','rows','raw_source_values_returned',
            'actual_source_authority_verified','actual_trial_requester_authenticated','independent_clock_verified','whole_check_verified'}
            or packet.get('schema')!='guard-sglang-log-source-receipts/1' or packet.get('projection_sha256')!=sha256_hex(sample_raw)
            or any(packet.get(k) is not False for k in ('raw_source_values_returned','actual_source_authority_verified',
                'actual_trial_requester_authenticated','independent_clock_verified','whole_check_verified'))):
        raise ValueError('C_LOG_COLLECTION_RECEIPT_SCOPE_CHANGED')
    p=packet['preparation'];values=policy.values['OBS-03']
    fields={'schema','check_id','version','environment_ref','policy_ref','plan_ref','attempt_id','policy_values_sha256','target_sha256',
        'source_inventory_sha256','trial_binding_sha256','required_sources','required_branches','source_inventory','requests_sent','whole_check_verified'}
    if (type(p) is not dict or set(p)!=fields or p.get('schema')!='guard-sglang-log-collection-preparation/1'
            or p.get('check_id')!='OBS-03' or p.get('version')!=env.engine.version
            or p.get('environment_ref')!=env.ref().model_dump(mode='json') or p.get('policy_ref')!=policy.ref().model_dump(mode='json')
            or p.get('plan_ref')!=plan.ref().model_dump(mode='json') or p.get('attempt_id')!=evd.execution.attempt_id
            or type(p.get('target_sha256')) is not str or re.fullmatch('[0-9a-f]{64}',p['target_sha256']) is None
            or p.get('policy_values_sha256')!=sha256_hex(canonical_json(values)) or p.get('requests_sent') is not False
            or p.get('whole_check_verified') is not False or p.get('required_sources')!=values['required_sources']
            or p.get('required_branches')!=values['required_branches'] or type(p.get('source_inventory')) is not list
            or len(p['source_inventory'])!=len(p['required_sources'])
            or any(type(s) is not dict or type(s.get('id')) is not str for s in p['source_inventory'])
            or {s['id'] for s in p['source_inventory']}!=set(p['required_sources'])
            or p.get('source_inventory_sha256')!=sha256_hex(canonical_json(p['source_inventory']))
            or p.get('trial_binding_sha256')!=sha256_hex(canonical_json({k:sample[k] for k in ('requests','controls','window',
                'source_target','marker_fingerprints','correlation_fingerprints')}))):
        raise ValueError('C_LOG_COLLECTION_PREPARATION_CHANGED')
    rows=packet['rows'];seen=set();gaps=[]
    if type(rows) is not list or len(rows)!=len(p['source_inventory']):raise ValueError('C_LOG_COLLECTION_SOURCE_READ_CHANGED')
    for row,source in zip(rows,p['source_inventory']):
        if (type(row) is not dict or set(row)!={'source_id','source_sha256','read_state','controller_read_interval_ns',
                'text_original_sha256','stderr_text_original_sha256'} or row['source_id']!=source['id'] or row['source_id'] in seen
                or row['source_sha256']!=sha256_hex(canonical_json(source)) or type(row['read_state']) is not str
                or row['read_state'] not in {'READ_RETURNED','READ_FAILED_OR_INVALID','READER_NOT_CONFIGURED','SOURCE_PROFILE_UNSUPPORTED','READ_BUDGET_EXHAUSTED'}
                or type(row['controller_read_interval_ns']) is not list or len(row['controller_read_interval_ns'])!=2
                or any(type(v) is not int or not 0<=v<2**63 for v in row['controller_read_interval_ns'])
                or row['controller_read_interval_ns'][0]>row['controller_read_interval_ns'][1]):
            raise ValueError('C_LOG_COLLECTION_SOURCE_READ_CHANGED')
        seen.add(row['source_id']);captures=[c for c in sample['captures'] if c['source']['id']==row['source_id']]
        if row['read_state']=='READ_RETURNED':
            if (len(captures)!=1 or row['text_original_sha256']!=captures[0]['text_original_sha256']
                    or row['stderr_text_original_sha256']!=captures[0].get('stderr_text_original_sha256')
                    or any(captures[0]['source'].get(k)!=v for k,v in source.items() if k!='path')
                    or ('path' in source and captures[0]['source'].get('path_sha256')!=sha256_hex(source['path'].encode()))
                    or captures[0]['window']!=sample['window']):
                raise ValueError('C_LOG_COLLECTION_SOURCE_ORIGINAL_CHANGED')
        elif (captures or row['text_original_sha256'] is not None or row['stderr_text_original_sha256'] is not None
                or row['source_id']+':'+row['read_state'] not in sample['initial_gaps']):
            raise ValueError('C_LOG_COLLECTION_SOURCE_ORIGINAL_CHANGED')
        else:gaps.append({'source':row['source_id'],'read_state':row['read_state']})
    return {**reviewed,'schema':'guard-sglang-collected-log-report-supplement/1',
        'source_receipt_sha256':artifact.sha256,'same_trial_source_reads_and_projection_verified':True,'read_gaps':gaps,
        'actual_source_authority_verified':False,'actual_trial_requester_authenticated':False,
        'independent_clock_verified':False,'whole_check_verified':False}


def recipe_files():
    from .log_collection import recipe_files as parent
    return parent()|{Path(__file__)}
