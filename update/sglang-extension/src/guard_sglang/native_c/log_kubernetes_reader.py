"""Existing immutable owned-Pod logs API -> C protected log collection.

GET binding checks and logs only. No HTTP trial, exec, attach, deployment,
source formatter or log writer. Existing trial IDs/windows come from caller.
"""
from copy import deepcopy
import math
import os
from pathlib import Path
import re
import time
from guard.models import DataOrigin,canonical_json,sha256_hex
from guard.runtime import kubernetes_http as kube
from guard.runtime.bounded import strict_json
from guard.executors.base import DraftArtifact
from .response_execution import UPSTREAM_SOURCE
from .log_collection import prepare_log_collection,collect_log_originals,prepare_log_outputs,publish_log_original,ARTIFACT as READS
from .log_collection_report import review_collected_log_report
from .field_originals import _original,_report_graph,_reader_for_report

ARTIFACT='sglang-kubernetes-log-read-receipts.json'
BINDING_ARTIFACT='sglang-kubernetes-log-binding-original.json'
MAX_BYTES=65536


def _source_gate():
    if sha256_hex(Path(kube.__file__).read_bytes())!=UPSTREAM_SOURCE['guard.runtime.kubernetes_http']:
        raise ValueError('C_LOG_KUBERNETES_ORIGINAL_TRANSPORT_CHANGED')


class KubernetesLogSourceReader:
    def __init__(self,env,target,prepared,source,*,runner=None,binary='kubectl'):
        _source_gate()
        if (prepared.get('schema')!='guard-sglang-log-collection-preparation/1'
                or prepared.get('target_sha256')!=sha256_hex(canonical_json(target))
                or prepared.get('environment_ref')!=env.ref().model_dump(mode='json')
                or source not in prepared.get('source_inventory',[]) or source.get('kind')!='kubernetes_pod_logs'
                or source.get('role')!='engine' or type(target.get('kubernetes')) is not dict
                or source.get('container')!=target['kubernetes']['engine']['container']
                or runner is not None and env.data_origin is not DataOrigin.EXAMPLE):
            raise ValueError('C_LOG_KUBERNETES_SELECTED_SOURCE_REQUIRED')
        # Original constructor validates exact topology/profile/ENV; no calls.
        kube.KubernetesHTTP(target,env,profile=kube.LOG_INTEGRITY_PROFILE,runner=runner,binary=binary,duration=30)
        self.env=env;self.target=deepcopy(target);self.prepared=deepcopy(prepared);self.source=deepcopy(source)
        self.runner,self.binary=runner,binary;self.used=False;self.records=[]

    def __call__(self,source,window,*,timeout):
        _source_gate()
        if (self.used or source!=self.source or type(window) is not dict or set(window)!={'since','until'}
                or type(timeout) not in (int,float) or not math.isfinite(timeout) or not 0<timeout<=300
                or self.env.ref().model_dump(mode='json')!=self.prepared['environment_ref']):
            raise ValueError('C_LOG_KUBERNETES_READ_SCOPE_CHANGED_OR_ALREADY_USED')
        self.used=True;started=time.monotonic_ns()
        row={'source_id':source['id'],'source_sha256':sha256_hex(canonical_json(source)),
            'preparation_sha256':sha256_hex(canonical_json(self.prepared)),
            'target_sha256':self.prepared['target_sha256'],'binding_sha256':sha256_hex(canonical_json(self.target['kubernetes'])),
            'window':deepcopy(window),'started_ns':started,'finished_ns':None,'read_state':'SOURCE_READ_UNAVAILABLE',
            'stdout_sha256':None,'stdout_bytes':None,'source_text_sha256':None,'returncode':None,
            'source_complete':False,'original_binding_checks_returned':False,'producer_authenticated':False,
            'independent_clock_verified':False}
        try:
            transport=kube.KubernetesHTTP(self.target,self.env,profile=kube.LOG_INTEGRITY_PROFILE,runner=self.runner,
                binary=self.binary,duration=min(timeout,300))
            result=transport.engine_logs(window['since'],MAX_BYTES)
            # The unchanged method performs exact namespace/Pod checks before
            # AND after logs. Its successful return is a technical binding fact.
            row['original_binding_checks_returned']=True
            raw=result.get('stdout_bytes');pipes=result.get('capture');code=result.get('returncode')
            if (type(raw) is not bytes or len(raw)>MAX_BYTES or type(pipes) is not dict or type(code) is not int):
                raise ValueError('C_LOG_KUBERNETES_BOUNDED_RESULT_REQUIRED')
            row.update(stdout_sha256=sha256_hex(raw),stdout_bytes=len(raw),returncode=code)
            text=raw.decode('utf-8','replace') if code==0 else ''
            complete=(code==0 and len(raw)<MAX_BYTES and pipes.get('bounded_at_source') is True
                and pipes.get('complete') is True and pipes.get('pipes_closed') is True and pipes.get('timed_out') is False
                and pipes.get('truncated') is False and pipes.get('read_errors')==[] and not raw.endswith(b'\r')
                and (not raw or raw.endswith(b'\n')) and '\ufffd' not in text
                and all(re.match(r'^\d{4}-\d{2}-\d{2}T[^\s]+\s+',line) for line in text.splitlines() if line.strip()))
            row.update(read_state='SOURCE_READ_RETURNED',source_text_sha256=sha256_hex(text.encode()),source_complete=complete)
            engine=self.target['kubernetes']['engine']
            return {'source':deepcopy(source),'window':deepcopy(window),'text':text,'returncode':code,
                'identity':{'container_id':engine['container_id'],'image_id':engine['image_id'],'started_at':engine['started_at']},
                'identity_stable':True,'source_complete':complete,'truncated':len(raw)==MAX_BYTES or pipes.get('truncated') is True,
                'timed_out':pipes.get('timed_out') is True,'raw_retained_sha256':sha256_hex(raw),'raw_retained_bytes':len(raw),
                'unredacted_source_capture_sha256':sha256_hex(text.encode())}
        finally:
            row['finished_ns']=time.monotonic_ns();self.records.append(row)


def collect_kubernetes_log_originals(*,check,env,policy,plan,attempt_id,sources,trial,target,workdir,
        runner=None,binary='kubectl',additional_readers=None,max_duration_seconds=30):
    args=dict(check=check,env=env,policy=policy,plan=plan,attempt_id=attempt_id,sources=sources,trial=trial,target=target)
    prepared=prepare_log_collection(**args);readers={} if additional_readers is None else dict(additional_readers);owned=[]
    for source in sources:
        if source['kind']=='kubernetes_pod_logs' and source['role']=='engine':
            if source['id'] in readers:raise ValueError('C_LOG_KUBERNETES_READER_NOT_UNIQUE')
            reader=KubernetesLogSourceReader(env,target,prepared,source,runner=runner,binary=binary)
            readers[source['id']]=reader;owned.append(reader)
    # Snapshot only the closed metadata already validated by the original
    # constructor. Never retain an arbitrary target, credential or log value.
    binding_raw=None
    prepare_log_outputs(workdir,['log_samples.json',READS,ARTIFACT,*([BINDING_ARTIFACT] if owned else [])])
    if owned:
        binding_raw=canonical_json({'schema':'guard-sglang-kubernetes-log-binding-original/1',
            'preparation_sha256':sha256_hex(canonical_json(prepared)),
            'environment_ref':env.ref().model_dump(mode='json'),'plan_ref':plan.ref().model_dump(mode='json'),
            'version':env.engine.version,'attempt_id':attempt_id,'target_sha256':prepared['target_sha256'],
            'trial_binding_sha256':prepared['trial_binding_sha256'],'kubernetes':deepcopy(owned[0].target['kubernetes']),
            'actual_source_authority_verified':False,'independent_clock_verified':False,'whole_check_verified':False})
    draft=collect_log_originals(**args,readers=readers,workdir=workdir,max_duration_seconds=max_duration_seconds)
    packet={'schema':'guard-sglang-kubernetes-log-read-receipts/2' if binding_raw is not None else 'guard-sglang-kubernetes-log-read-receipts/1','preparation_sha256':sha256_hex(canonical_json(prepared)),
        'environment_ref':env.ref().model_dump(mode='json'),'target_sha256':prepared['target_sha256'],
        'attempt_id':attempt_id,'source_transport_sha256':UPSTREAM_SOURCE['guard.runtime.kubernetes_http'],
        'rows':[row for reader in owned for row in reader.records],
        'source_kind':'Kubernetes API combined container log stream; CLI stderr is excluded',
        'actual_source_authority_verified':False,'independent_clock_verified':False,'whole_check_verified':False}
    if binding_raw is not None:
        path=Path(workdir)/BINDING_ARTIFACT
        publish_log_original(path,binding_raw)
        packet['binding_original_sha256']=sha256_hex(binding_raw)
        draft.artifacts.append(DraftArtifact(name=BINDING_ARTIFACT,path=path,collector='sglang-existing-kubernetes-log-binding/1'))
    path=Path(workdir)/ARTIFACT;publish_log_original(path,canonical_json(packet))
    draft.artifacts.append(DraftArtifact(name=ARTIFACT,path=path,collector='sglang-existing-kubernetes-log-reader/1'))
    return draft


def review_kubernetes_log_report(store,report_ref,evidence_ref):
    reviewed=review_collected_log_report(store,report_ref,evidence_ref)
    report,plan,_=_report_graph(store,report_ref);evd=_reader_for_report(store,report,plan,evidence_ref)
    raw,artifact=_original(store,evd,ARTIFACT,256*1024);packet=strict_json(raw,limit=256*1024)
    rr,_=_original(store,evd,READS,256*1024);reads=strict_json(rr,limit=256*1024)
    sr,_=_original(store,evd,'log_samples.json',16*1024**2);sample=strict_json(sr,limit=16*1024**2)['capture']
    fields={'schema','preparation_sha256','environment_ref','target_sha256','attempt_id',
        'source_transport_sha256','rows','source_kind','actual_source_authority_verified','independent_clock_verified','whole_check_verified'}
    current=type(packet) is dict and packet.get('schema')=='guard-sglang-kubernetes-log-read-receipts/2'
    if (type(packet) is not dict or set(packet)!=(fields|{'binding_original_sha256'} if current else fields)
            or packet.get('schema') not in {'guard-sglang-kubernetes-log-read-receipts/1','guard-sglang-kubernetes-log-read-receipts/2'}
            or packet['preparation_sha256']!=sha256_hex(canonical_json(reads['preparation']))
            or packet['environment_ref']!=evd.environment.model_dump(mode='json') or packet['attempt_id']!=evd.execution.attempt_id
            or packet['target_sha256']!=reads['preparation']['target_sha256']
            or packet['source_transport_sha256']!=UPSTREAM_SOURCE['guard.runtime.kubernetes_http']
            or type(packet['rows']) is not list or len(packet['rows'])>16
            or any(packet[k] is not False for k in ('actual_source_authority_verified','independent_clock_verified','whole_check_verified'))):
        raise ValueError('C_LOG_KUBERNETES_RECEIPT_SCOPE_CHANGED')
    binding_sha=None;binding_ref=None
    if current:
        binding_raw,artifact_binding=_original(store,evd,BINDING_ARTIFACT,65536)
        binding=strict_json(binding_raw,limit=65536)
        keys={'schema','preparation_sha256','environment_ref','plan_ref','version','attempt_id','target_sha256',
            'trial_binding_sha256','kubernetes','actual_source_authority_verified','independent_clock_verified','whole_check_verified'}
        if (type(binding) is not dict or set(binding)!=keys
                or binding['schema']!='guard-sglang-kubernetes-log-binding-original/1'
                or sha256_hex(binding_raw)!=packet['binding_original_sha256']
                or any(binding[k]!=packet[k] for k in ('preparation_sha256','environment_ref','attempt_id','target_sha256'))
                or binding['plan_ref']!=plan.ref().model_dump(mode='json')
                or binding['version']!=reads['preparation']['version']
                or binding['trial_binding_sha256']!=reads['preparation']['trial_binding_sha256']
                or any(binding[k] is not False for k in ('actual_source_authority_verified','independent_clock_verified','whole_check_verified'))):
            raise ValueError('C_LOG_KUBERNETES_BINDING_ORIGINAL_CHANGED')
        k=binding['kubernetes']
        try:
            if (type(k) is not dict or set(k)!={'context','run_id','engine','probe'}
                    or type(k['context']) is not str or re.fullmatch(r'[A-Za-z0-9._:@/-]{1,200}',k['context']) is None
                    or type(k['run_id']) is not str or re.fullmatch(r'[a-z0-9][a-z0-9-]{0,62}',k['run_id']) is None):raise ValueError
            for role in ('engine','probe'):kube.validate_container_binding(k[role])
            env=store.resolve(evd.environment)
            if (k['engine']['image']!=env.engine.image_digest
                    or any(k['engine'][key]==k['probe'][key] for key in ('pod_uid','container_id','pod_ip'))
                    or any(s['container']!=k['engine']['container'] for s in reads['preparation']['source_inventory']
                        if s['kind']=='kubernetes_pod_logs' and s['role']=='engine')):raise ValueError
        except (ValueError,TypeError,KeyError,AttributeError):
            raise ValueError('C_LOG_KUBERNETES_BINDING_ORIGINAL_CHANGED') from None
        binding_sha=sha256_hex(canonical_json(k));binding_ref={'name':artifact_binding.name,'sha256':artifact_binding.sha256}
    seen=set();text_bound=set();gaps=[];discarded=[]
    for row in packet['rows']:
        keys={'source_id','source_sha256','preparation_sha256','target_sha256','binding_sha256','window','started_ns','finished_ns',
            'read_state','stdout_sha256','stdout_bytes','source_text_sha256','returncode','source_complete',
            'original_binding_checks_returned','producer_authenticated','independent_clock_verified'}
        matches=[r for r in reads['rows'] if type(row) is dict and r['source_id']==row.get('source_id')]
        if (type(row) is not dict or set(row)!=keys or len(matches)!=1 or row['source_id'] in seen
                or row['source_sha256']!=matches[0]['source_sha256'] or row['preparation_sha256']!=packet['preparation_sha256']
                or row['target_sha256']!=packet['target_sha256'] or row['producer_authenticated'] is not False
                or row['independent_clock_verified'] is not False
                or type(row['binding_sha256']) is not str or re.fullmatch('[0-9a-f]{64}',row['binding_sha256']) is None
                or binding_sha is not None and row['binding_sha256']!=binding_sha
                or any(type(row[k]) is not bool for k in ('source_complete','original_binding_checks_returned'))
                or type(row['read_state']) is not str
                or type(row['started_ns']) is not int or type(row['finished_ns']) is not int
                or not matches[0]['controller_read_interval_ns'][0]<=row['started_ns']<=row['finished_ns']<=matches[0]['controller_read_interval_ns'][1]):
            raise ValueError('C_LOG_KUBERNETES_READ_ORIGINAL_CHANGED')
        seen.add(row['source_id'])
        if row['read_state']=='SOURCE_READ_RETURNED':
            captures=[c for c in sample['captures'] if c['source']['id']==row['source_id']]
            if (row['window']!=sample['window'] or type(row['stdout_bytes']) is not int or not 0<=row['stdout_bytes']<=MAX_BYTES
                    or type(row['returncode']) is not int or any(type(row[k]) is not str
                        or re.fullmatch('[0-9a-f]{64}',row[k]) is None for k in ('stdout_sha256','source_text_sha256'))):
                raise ValueError('C_LOG_KUBERNETES_READ_ORIGINAL_CHANGED')
            if matches[0]['read_state']=='READ_BUDGET_EXHAUSTED':
                # The original outer collector discarded this callback result.
                # Keep its read receipt as metadata, never invent a retained
                # source/projection hash join or invalidate the insufficient EVD.
                if captures or matches[0]['text_original_sha256'] is not None or matches[0]['stderr_text_original_sha256'] is not None:
                    raise ValueError('C_LOG_KUBERNETES_READ_ORIGINAL_CHANGED')
                discarded.append(row['source_id'])
            elif (matches[0]['read_state']!='READ_RETURNED' or row['source_text_sha256']!=matches[0]['text_original_sha256']
                    or len(captures)!=1 or row['stdout_sha256']!=captures[0]['raw_retained_sha256']
                    or row['stdout_bytes']!=captures[0]['raw_retained_bytes'] or row['window']!=captures[0]['window']
                    or row['returncode']!=captures[0]['returncode'] or row['source_complete']!=captures[0]['source_complete']):
                raise ValueError('C_LOG_KUBERNETES_READ_ORIGINAL_CHANGED')
            if row['source_id'] not in discarded and row['returncode']==0 and row['original_binding_checks_returned'] is True:
                text_bound.add(row['source_id'])
        elif row['read_state']!='SOURCE_READ_UNAVAILABLE' or matches[0]['read_state']!='READ_FAILED_OR_INVALID':
            raise ValueError('C_LOG_KUBERNETES_READ_ORIGINAL_CHANGED')
        if row['source_complete'] is not True or row['original_binding_checks_returned'] is not True or row['source_id'] in discarded:
            gaps.append(row['source_id'])
    required={s['id'] for s in reads['preparation']['source_inventory'] if s['kind']=='kubernetes_pod_logs' and s['role']=='engine'}
    missing=sorted(required-seen)
    return {**reviewed,'schema':'guard-sglang-kubernetes-log-report-supplement/1','kubernetes_original_sha256':artifact.sha256,
        'source_read_receipts_correlated':not missing,
        'selected_target_and_source_text_hashes_correlated':bool(required) and required<=text_bound,
        'required_kubernetes_capture_complete':bool(required) and required<=text_bound and not missing and not gaps,
        'binding_sha256_recomputed_from_target_original':False,
        'kubernetes_binding_original_correlated_to_attempt':binding_sha is not None,
        'kubernetes_binding_original':binding_ref,
        'same_attempt_generation_and_source_bytes_correlated':bool(binding_sha and required and required<=text_bound and not missing),
        'incomplete_source_ids':gaps,'missing_kubernetes_read_source_ids':missing,
        'source_result_not_retained_ids':discarded,'whole_check_verified':False}


def recipe_files():
    from .log_collection_report import recipe_files as parent
    return parent()|{Path(__file__),*[p for p in Path(kube.__file__).parent.rglob('*') if p.is_file() and p.suffix in {'.py','.json','.txt'}]}
