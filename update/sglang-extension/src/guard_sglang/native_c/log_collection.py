"""Read existing trial log sources into the unchanged strict Guard projection.

No request, fault, engine, container or log writer is started. The supplied
read-only source callbacks are not automatically authenticated producers.
Raw values exist only during the original analyzer/projection call.
"""
from copy import deepcopy
from datetime import datetime
from pathlib import Path
import os
import re
import time
from guard.models import DataOrigin, ExecStatus, canonical_json, sha256_hex
from guard.executors.base import EvidenceDraft, DraftArtifact
from guard.executors.log_analysis_contract import STRICT_JSON_PROFILE, analyze_log_captures
from guard.executors.log_projection import (PROFILE, MAX_ARTIFACT_BYTES, fingerprint,
    project_log_captures, validate_projection)
from .log_source_projection import select_source_projection,validate_source_projection
from guard.executors.content_common import MAX_SAMPLE_BYTES
from .trial_scope import _scope

ARTIFACT = 'sglang-log-source-receipts.json'


def prepare_log_outputs(workdir, names):
    """Reserve no files, but reject previous/symlink outputs before reading."""
    workdir = Path(workdir)
    if (any(p.is_symlink() for p in (workdir, *workdir.parents))
            or any(type(n) is not str or Path(n).name != n or n in {'.', '..'} for n in names)):
        raise ValueError('C_LOG_COLLECTION_OUTPUT_NOT_FRESH')
    workdir.mkdir(parents=True, exist_ok=True)
    paths = {name: workdir / name for name in names}
    if any(p.exists() or p.is_symlink() for p in paths.values()):
        raise ValueError('C_LOG_COLLECTION_OUTPUT_NOT_FRESH')
    return paths


def publish_log_original(path, body):
    """Exclusive private publication; an existing original is never adopted."""
    path = Path(path)
    if any(p.is_symlink() for p in (path, *path.parents)):
        raise ValueError('C_LOG_COLLECTION_OUTPUT_NOT_FRESH')
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0)
            | getattr(os, 'O_BINARY', 0), 0o600)
    except FileExistsError:
        raise ValueError('C_LOG_COLLECTION_OUTPUT_NOT_FRESH') from None
    with os.fdopen(fd, 'wb') as stream:
        stream.write(body); stream.flush(); os.fsync(stream.fileno())


def _source_container(target,source):
    if source.get('kind')=='kubernetes_pod_logs' and type(target.get('kubernetes')) is dict:
        engine=target['kubernetes'].get('engine')
        return engine.get('container') if type(engine) is dict else None
    return target.get('engine',{}).get('container')


def prepare_log_collection(*, check, env, policy, plan, attempt_id, sources, trial, target):
    """Bind an already executed, owned trial; this function performs no I/O."""
    _scope(env)
    values = policy.values.get('OBS-03')
    keys = {'allowed_log_fields','forbidden_log_fields','forbidden_marker_contexts','required_sources','required_branches'}
    if (check.id != 'OBS-03' or check.executor != 'log_analysis' or not policy.hash_ok() or not plan.hash_ok()
            or plan.inputs.policy != policy.ref() or env.ref() not in plan.inputs.environments
            or not plan.item(check.id).selected or plan.item(check.id).check_revision != check.revision
            or plan.item(check.id).executor != check.executor or type(values) is not dict or set(values) != keys
            or any(type(v) is not list or len(v)>256 or any(type(x) is not str or not 0<len(x)<=192 for x in v)
                or len(set(v))!=len(v) for v in values.values())
            or not values['allowed_log_fields'] or not values['required_sources']
            or not {'normal','error','exception_dump'} <= set(values['required_branches'])
            or set(values['required_branches'])-{'normal','error','exception_dump','debug','trace'}
            or set(values['forbidden_marker_contexts'])-{'caller_input','private_system','error_input'}
            or type(target) is not dict or target.get('environment_ref')!=env.ref().model_dump(mode='json')
            or type(target.get('engine')) is not dict
            or type(attempt_id) is not str or re.fullmatch('[A-Za-z0-9_.:-]{1,128}',attempt_id) is None):
        raise ValueError('C_LOG_COLLECTION_SELECTED_SCOPE_REQUIRED')
    if (type(sources) is not list or not 1<=len(sources)<=16 or any(type(s) is not dict
            or set(s)-{'id','kind','role','container','path'} or not {'id','kind','role'}<=set(s)
            or type(s['id']) is not str or re.fullmatch('[A-Za-z0-9][A-Za-z0-9_.-]{0,63}',s['id']) is None
            or any(type(v) is not str or not 0<len(v)<=512 for v in s.values())
            or s['role']=='engine' and (type(_source_container(target,s)) is not str or s.get('container')!=_source_container(target,s))
            or s['kind'] not in {'docker_logs','container_file','kubernetes_pod_logs','system_journal'} or s['role'] not in {'engine','copy'}
            or any(type(v) is not str or not 0<len(v)<=512 for v in s.values()) for s in sources)
            or len({s['id'] for s in sources})!=len(sources)
            or {s['id'] for s in sources}!=set(values['required_sources'])
            or not any(s['role']=='engine' for s in sources)):
        raise ValueError('C_LOG_COLLECTION_EXACT_SOURCE_INVENTORY_REQUIRED')
    if (type(trial) is not dict or set(trial)!={'window','markers','correlation','requests','controls','source_target'}
            or type(trial['markers']) is not dict or set(trial['markers'])!={'caller_input','private_system','error_input'}
            or type(trial['correlation']) is not dict or set(trial['correlation'])!={'normal','error'}
            or any(type(v) is not str or not 1<=len(v)<=256 for v in [*trial['markers'].values(),*trial['correlation'].values()])
            or len(set(trial['correlation'].values()))!=2 or type(trial['window']) is not dict
            or set(trial['window'])!={'since','until'}):
        raise ValueError('C_LOG_COLLECTION_EXISTING_TRIAL_REQUIRED')
    try:
        start,end=(datetime.fromisoformat(trial['window'][k].replace('Z','+00:00')) for k in ('since','until'))
        if start.tzinfo is None or end.tzinfo is None or not 0<=(end-start).total_seconds()<=300:raise ValueError
        # Original strict projection validates exact request/correlation/marker
        # grammar. No extra request or invented dump is needed for preparation.
        sample=_sample([],values,trial,[])
        validate_source_projection(sample,values)
    except (ValueError,TypeError,KeyError,AttributeError,RecursionError):
        raise ValueError('C_LOG_COLLECTION_EXISTING_TRIAL_REQUIRED') from None
    return {'schema':'guard-sglang-log-collection-preparation/1','check_id':check.id,'version':env.engine.version,
        'environment_ref':env.ref().model_dump(mode='json'),'policy_ref':policy.ref().model_dump(mode='json'),
        'plan_ref':plan.ref().model_dump(mode='json'),'attempt_id':attempt_id,
        'target_sha256':sha256_hex(canonical_json(target)), 'policy_values_sha256':sha256_hex(canonical_json(values)), 'source_inventory_sha256':sha256_hex(canonical_json(sources)),
        'trial_binding_sha256':sha256_hex(canonical_json({k:sample[k] for k in ('requests','controls','window',
            'source_target','marker_fingerprints','correlation_fingerprints')})),
        'required_sources':deepcopy(values['required_sources']),'required_branches':deepcopy(values['required_branches']),
        'source_inventory':deepcopy(sources),'requests_sent':False,'whole_check_verified':False}


def _sample(captures,values,trial,gaps):
    analysis=analyze_log_captures(captures,values,trial['markers'],trial['correlation'],
        initial_gaps=gaps,profile=STRICT_JSON_PROFILE)
    projected=project_log_captures(captures,values,trial['markers'],trial['correlation'],initial_gaps=gaps,analysis=analysis)
    sample={'schema':'guard-log-analysis-capture/4','analysis_profile':STRICT_JSON_PROFILE,'projection_profile':PROFILE,
        **projected,'requests':deepcopy(trial['requests']),'initial_gaps':list(gaps),
        'coverage_gaps':projected['analysis']['log_coverage_gaps'],'controls':deepcopy(trial['controls']),
        'policy_values':deepcopy(values),'source_target':trial['source_target'],'window':deepcopy(trial['window'])}
    return select_source_projection(sample,values)


def collect_log_originals(*, check, env, policy, plan, attempt_id, sources, trial, readers, workdir, target, max_duration_seconds=30):
    prepared=prepare_log_collection(check=check,env=env,policy=policy,plan=plan,attempt_id=attempt_id,sources=sources,trial=trial,target=target)
    if type(readers) is not dict or set(readers)-set(prepared['required_sources']) or any(not callable(r) for r in readers.values()):
        raise ValueError('C_LOG_COLLECTION_READ_ONLY_CALLBACKS_REQUIRED')
    if type(max_duration_seconds) is not int or not 1<=max_duration_seconds<=300:raise ValueError('C_LOG_COLLECTION_READ_BUDGET_INVALID')
    outputs=prepare_log_outputs(workdir,['log_samples.json',ARTIFACT])
    deadline=time.monotonic_ns()+max_duration_seconds*10**9
    captures=[];receipts=[];gaps=[]
    for source in sources:
        sid=source['id'];begin=time.monotonic_ns();state='READER_NOT_CONFIGURED';capture=None
        if begin>=deadline:
            state='READ_BUDGET_EXHAUSTED'
        elif source['kind']=='system_journal':
            state='SOURCE_PROFILE_UNSUPPORTED'
        elif sid in readers:
            try:
                candidate=readers[sid](deepcopy(source),deepcopy(trial['window']),timeout=(deadline-begin)/10**9)
                if (type(candidate) is not dict or candidate.get('source')!=source or candidate.get('window')!=trial['window']
                        or type(candidate.get('text')) is not str or any(type(candidate[k]) is not str
                            or len(candidate[k].encode('utf-8'))>MAX_SAMPLE_BYTES for k in ('text','stderr_text') if k in candidate)):
                    raise ValueError
                # No mutation of the actual callback's original return object.
                capture=deepcopy(candidate);state='READ_RETURNED'
            except Exception:
                state='READ_FAILED_OR_INVALID'  # no raw exception/diagnostic
        finish=time.monotonic_ns()
        if finish>deadline and capture is not None:capture=None;state='READ_BUDGET_EXHAUSTED'
        receipts.append({'source_id':sid,'source_sha256':sha256_hex(canonical_json(source)), 'read_state':state,
            'controller_read_interval_ns':[begin,finish],
            'text_original_sha256':fingerprint(capture['text']) if capture else None,
            'stderr_text_original_sha256':fingerprint(capture['stderr_text']) if capture and 'stderr_text' in capture else None})
        if capture is not None:captures.append(capture)
        else:gaps.append(sid+':'+state)
    sample=_sample(captures,policy.values['OBS-03'],trial,gaps);validate_source_projection(sample,policy.values['OBS-03'])
    raw=canonical_json({'capture':sample,'encoding':'UTF-8 predicate projection; original values omitted','redaction':sample['projection_profile']})
    if len(raw)>MAX_ARTIFACT_BYTES:raise ValueError('C_LOG_COLLECTION_PROJECTION_LIMIT')
    receipt={'schema':'guard-sglang-log-source-receipts/1','preparation':prepared,'projection_sha256':sha256_hex(raw),
        'rows':receipts,'raw_source_values_returned':False,'actual_source_authority_verified':False,
        'actual_trial_requester_authenticated':False,'independent_clock_verified':False,'whole_check_verified':False}
    artifacts=[]
    for name,body in [('log_samples.json',raw),(ARTIFACT,canonical_json(receipt))]:
        path=outputs[name];publish_log_original(path,body);artifacts.append(DraftArtifact(name=name,path=path,collector='sglang-read-only-log-originals/1'))
    observations={k:{'value':v,'collected':True} for k,v in sample['analysis'].items()}
    observations.update({'functional_probes_planned':{'value':['before','after'],'collected':True},
        'functional_probe_results':{'value':sample['controls'],'collected':True}})
    return EvidenceDraft(status=ExecStatus.COMPLETED,data_origin=DataOrigin.EXAMPLE,
        normal_control={'attempted':True,'succeeded':sample['controls']=={'before':'pass','after':'pass'},
            'detail':'Existing trial controls; no new request sent by this collector'},
        challenges=[{'step':step,'attempted':False} for step in check.challenge_steps],observations=observations,
        artifacts=artifacts,config={'profile':receipt['schema'],'preparation':prepared})


def recipe_files():
    from guard.executors import log_analysis_contract,log_projection,content_common
    from . import log_originals,trial_scope
    return log_originals.recipe_files()|{Path(__file__),*[Path(m.__file__) for m in (log_analysis_contract,log_projection,content_common,trial_scope)]}
