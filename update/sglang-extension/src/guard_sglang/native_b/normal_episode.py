"""Normal-start CLI/worker/termination originals using the existing consumers.

No capture/routing is added. An explicit existing owned stderr pipe original
may be retained privately with v2, including genuinely empty streams; default
v1 accepts only the existing structured observers. No raw bytes reach EVD.
The original configuration-rejection archive and its reader stay separate.
"""
import base64
from copy import deepcopy
from importlib.resources import files
from guard.models import canonical_json,sha256_hex
from . import parser_effects,parser_evidence,supply

RECEIPT='normal-episode-receipt.json'
SCHEMA='guard-sglang-normal-startup-episode-evidence/1'
PIPE_SCHEMA='guard-sglang-normal-startup-episode-evidence/2'


def implementation_pins():
    names=(*parser_evidence.IMPLEMENTATIONS,'normal_episode.py','episode_files.py','episode_executor.py','normal_episode_executor.py',
        'historical_cause.py','startup_cause.py','startup_cause_sensor.py','initialization_analysis.py',
        'process_tree.py','process_tree_observation.py','worker_error_log.py','worker_error_log_observation.py',
        'worker_exit_cohort.py','worker_exit_cohort_evidence.py','worker_log_session.py','worker_log_session_observation.py',
        'termination_ancestry.py','termination_ancestry_observation.py','ancestry_journal.py','ancestry_journal_observation.py')
    return {name:sha256_hex(files(__package__).joinpath(name).read_bytes()) for name in names}


def normal_startup_evidence_files(cli_envelope,*,preparation,worker_bundles=(),termination_bundles=(),exit_bundle=None,
        process_tree_bundle=None,worker_error_log_bundles=(),worker_exit_cohort_bundle=None,worker_log_session_bundles=(),stderr_pipe_bundle=None,termination_ancestry_bundles=(),ancestry_journal_bundles=()):
    if type(ancestry_journal_bundles) not in (tuple,list) or len(ancestry_journal_bundles)>16:
        raise ValueError('SGLANG_ANCESTRY_JOURNAL_BUNDLE_BOUND')
    combined_ancestry=list(termination_ancestry_bundles);journal_reviews=[]
    if ancestry_journal_bundles:
        from .ancestry_journal import project_bundle
        for bundle in ancestry_journal_bundles:
            projected=project_bundle(bundle)
            c=bundle['projection_inputs']['ancestry_config']
            if any(c.get(k)!=preparation[k] for k in ('version','environment_sha256','target_sha256','binding_sha256','attempt_sha256')):
                raise ValueError('SGLANG_ANCESTRY_JOURNAL_EPISODE_SCOPE_UNVERIFIED')
            if projected['ancestry_bundle'] is not None:combined_ancestry.append(projected['ancestry_bundle'])
            journal_reviews.append({k:v for k,v in projected.items() if k!='ancestry_bundle'})
    review=parser_effects.review_normal_startup_episode(cli_envelope,preparation=preparation,
        worker_bundles=worker_bundles,termination_bundles=termination_bundles,exit_bundle=exit_bundle,
        process_tree_bundle=process_tree_bundle,worker_error_log_bundles=worker_error_log_bundles,
        worker_exit_cohort_bundle=worker_exit_cohort_bundle,worker_log_session_bundles=worker_log_session_bundles,
        stderr_pipe_bundle=stderr_pipe_bundle,termination_ancestry_bundles=combined_ancestry)
    if journal_reviews:
        review['facts']['termination_ancestry_journal']=journal_reviews
        missing={gap for item in journal_reviews for gap in item['missing']}
        if missing:
            review['missing']=sorted(set(review['missing'])|missing)
            review['observations']['activation_missing']['value']=list(review['missing'])
        review['observations']['activation_steps']['value'].append({
            'component':'source_termination_ancestry_journal_originals','observations':journal_reviews})
    cli=deepcopy(cli_envelope);payloads={'normal-cli-original.jsonl':cli.pop('records_raw'),
        'normal-cli-envelope.json':canonical_json(cli)}
    for prefix,bundles in (('worker',worker_bundles),('termination',termination_bundles)):
        for index,bundle in enumerate(bundles):parser_evidence._pack_bundle(bundle,f'{prefix}-{index:03d}',payloads)
    if exit_bundle is not None:parser_evidence._pack_bundle(exit_bundle,'cli-exit',payloads)
    selection={'schema':'guard-sglang-normal-startup-episode-input/1','preparation':deepcopy(preparation),
        'worker_count':len(worker_bundles),'termination_count':len(termination_bundles),'has_exit':exit_bundle is not None}
    if process_tree_bundle is not None:
        selection['has_process_tree']=True
        payloads['process-tree-config.json']=canonical_json(process_tree_bundle['config'])
        payloads['process-tree-envelope.json']=canonical_json(process_tree_bundle['envelope'])
    if worker_error_log_bundles:
        selection['worker_error_log_count']=len(worker_error_log_bundles)
        for index,bundle in enumerate(worker_error_log_bundles):
            env=deepcopy(bundle['envelope']);raw=env.pop('records_raw');prefix=f'worker-error-log-{index:03d}'
            # Lossless byte container also preserves a genuinely empty input
            # without weakening the existing nonempty archive-file limits.
            payloads[prefix+'-original-bytes.json']=canonical_json({'schema':'guard-sglang-worker-error-log-original-bytes/1',
                'bytes':len(raw),'sha256':sha256_hex(raw),'base64':base64.b64encode(raw).decode()})
            payloads[prefix+'-config.json']=canonical_json(bundle['config'])
            payloads[prefix+'-envelope.json']=canonical_json(env)
    if worker_exit_cohort_bundle is not None:
        from .worker_exit_cohort_evidence import encode_cohort_bundle
        selection['has_worker_exit_cohort']=True
        payloads['worker-exit-cohort-originals.json']=encode_cohort_bundle(worker_exit_cohort_bundle)
    if worker_log_session_bundles:
        selection['worker_log_session_count']=len(worker_log_session_bundles)
        for index,bundle in enumerate(worker_log_session_bundles):
            payloads[f'worker-log-session-{index:03d}-original.json']=canonical_json(bundle)
    if stderr_pipe_bundle is not None:
        selection['has_stderr_pipe']=True
        payloads['selected-stderr-pipe-original.json']=canonical_json(stderr_pipe_bundle)
    if termination_ancestry_bundles:
        from .termination_ancestry import encode_bundle
        selection['termination_ancestry_count']=len(termination_ancestry_bundles)
        for index,bundle in enumerate(termination_ancestry_bundles):
            payloads[f'termination-ancestry-{index:03d}-original.json']=encode_bundle(bundle)
    if ancestry_journal_bundles:
        from .ancestry_journal import encode_bundle
        selection['ancestry_journal_count']=len(ancestry_journal_bundles)
        for index,bundle in enumerate(ancestry_journal_bundles):
            payloads[f'ancestry-journal-{index:03d}-original.json']=encode_bundle(bundle)
    payloads['normal-episode-input.json']=canonical_json(selection)
    payloads['normal-episode-review.json']=canonical_json(review)
    receipt={'schema':PIPE_SCHEMA if stderr_pipe_bundle is not None else SCHEMA,'version':preparation['version'],'data_origin':cli_envelope['data_origin'],
        'preparation_sha256':sha256_hex(canonical_json(preparation)),'implementation_pins':implementation_pins(),
        'files':{name:{'sha256':sha256_hex(raw),'bytes':len(raw)} for name,raw in payloads.items()},
        'structured_originals_only':stderr_pipe_bundle is None,'whole_check_verified':False}
    receipt_raw=canonical_json(receipt);parser_evidence._limits({RECEIPT:receipt_raw,**payloads})
    return {'receipt':receipt,'receipt_raw':receipt_raw,'private_files':payloads,'review':review,'observations':review['observations']}


def replay_normal_startup_files(payloads,*,receipt_sha256):
    parser_evidence._limits(payloads)
    try:
        original=payloads[RECEIPT]
        if sha256_hex(original)!=receipt_sha256:raise ValueError
        receipt=parser_evidence._json(original)
        if (type(receipt) is not dict or set(receipt)!={'schema','version','data_origin','preparation_sha256',
                'implementation_pins','files','structured_originals_only','whole_check_verified'}
                or type(receipt['schema']) is not str or receipt['schema'] not in (SCHEMA,PIPE_SCHEMA) or receipt['implementation_pins']!=implementation_pins()
                or type(receipt['structured_originals_only']) is not bool
                or receipt['structured_originals_only']!=(receipt['schema']==SCHEMA) or receipt['whole_check_verified'] is not False
                or type(receipt['files']) is not dict or set(receipt['files'])!=set(payloads)-{RECEIPT}):raise ValueError
        for name,pin in receipt['files'].items():
            if (type(pin) is not dict or set(pin)!={'bytes','sha256'} or type(pin['bytes']) is not int
                    or pin['bytes']!=len(payloads[name]) or pin['sha256']!=sha256_hex(payloads[name])):raise ValueError
        selected=parser_evidence._json(payloads['normal-episode-input.json'])
        base_keys={'schema','preparation','worker_count','termination_count','has_exit'}
        if (type(selected) is not dict or not base_keys<=set(selected)
                or set(selected)-base_keys-{'has_process_tree','worker_error_log_count','has_worker_exit_cohort','worker_log_session_count','has_stderr_pipe','termination_ancestry_count','ancestry_journal_count'}
                or 'has_stderr_pipe' in selected and selected['has_stderr_pipe'] is not True
                or (selected.get('has_stderr_pipe') is True)!=(receipt['schema']==PIPE_SCHEMA)
                or 'has_process_tree' in selected and selected['has_process_tree'] is not True
                or 'has_worker_exit_cohort' in selected and selected['has_worker_exit_cohort'] is not True
                or 'worker_error_log_count' in selected and (type(selected['worker_error_log_count']) is not int or not 1<=selected['worker_error_log_count']<=16)
                or 'worker_log_session_count' in selected and (type(selected['worker_log_session_count']) is not int or not 1<=selected['worker_log_session_count']<=16)
                or selected['schema']!='guard-sglang-normal-startup-episode-input/1' or type(selected['has_exit']) is not bool
                or any(type(selected[k]) is not int or not 0<=selected[k]<=64 for k in ('worker_count','termination_count'))):raise ValueError
        preparation=selected['preparation']
        if receipt['version']!=preparation['version'] or receipt['preparation_sha256']!=sha256_hex(canonical_json(preparation)):raise ValueError
        cli=parser_evidence._json(payloads['normal-cli-envelope.json'])
        if type(cli) is not dict or 'records_raw' in cli or cli.get('data_origin')!=receipt['data_origin']:raise ValueError
        cli['records_raw']=payloads['normal-cli-original.jsonl']
        used={RECEIPT,'normal-episode-input.json','normal-episode-review.json','normal-cli-envelope.json','normal-cli-original.jsonl'}
        worker=[parser_evidence._unpack_bundle(payloads,f'worker-{i:03d}',used) for i in range(selected['worker_count'])]
        termination=[parser_evidence._unpack_bundle(payloads,f'termination-{i:03d}',used) for i in range(selected['termination_count'])]
        exit_bundle=parser_evidence._unpack_bundle(payloads,'cli-exit',used) if selected['has_exit'] else None
        process_tree_bundle=None
        if selected.get('has_process_tree') is True:
            process_tree_bundle={'config':parser_evidence._json(payloads['process-tree-config.json']),
                'envelope':parser_evidence._json(payloads['process-tree-envelope.json'])}
            used.update({'process-tree-config.json','process-tree-envelope.json'})
        worker_error_log_bundles=[]
        for index in range(selected.get('worker_error_log_count',0)):
            prefix=f'worker-error-log-{index:03d}'
            env=parser_evidence._json(payloads[prefix+'-envelope.json'])
            if type(env) is not dict or 'records_raw' in env:raise ValueError
            original=parser_evidence._json(payloads[prefix+'-original-bytes.json'])
            if (type(original) is not dict or set(original)!={'schema','bytes','sha256','base64'}
                    or original['schema']!='guard-sglang-worker-error-log-original-bytes/1'
                    or type(original['bytes']) is not int or not 0<=original['bytes']<=131072
                    or type(original['base64']) is not str or len(original['base64'])>174764):raise ValueError
            raw=base64.b64decode(original['base64'],validate=True)
            if len(raw)!=original['bytes'] or sha256_hex(raw)!=original['sha256']:raise ValueError
            env['records_raw']=raw
            worker_error_log_bundles.append({'config':parser_evidence._json(payloads[prefix+'-config.json']),'envelope':env})
            used.update({prefix+'-original-bytes.json',prefix+'-config.json',prefix+'-envelope.json'})
        worker_exit_cohort_bundle=None
        if selected.get('has_worker_exit_cohort') is True:
            from .worker_exit_cohort_evidence import decode_cohort_bundle
            worker_exit_cohort_bundle=decode_cohort_bundle(payloads['worker-exit-cohort-originals.json'])
            used.add('worker-exit-cohort-originals.json')
        worker_log_session_bundles=[]
        for index in range(selected.get('worker_log_session_count',0)):
            name=f'worker-log-session-{index:03d}-original.json'
            worker_log_session_bundles.append(parser_evidence._json(payloads[name]));used.add(name)
        stderr_pipe_bundle=None
        if selected.get('has_stderr_pipe') is True:
            name='selected-stderr-pipe-original.json';used.add(name);stderr_pipe_bundle=parser_evidence._json(payloads[name])
        termination_ancestry_bundles=[]
        count=selected.get('termination_ancestry_count',0)
        if type(count) is not int or not 0<=count<=16:raise ValueError
        if count:
            from .termination_ancestry import decode_bundle
            for index in range(count):
                name=f'termination-ancestry-{index:03d}-original.json';used.add(name)
                termination_ancestry_bundles.append(decode_bundle(payloads[name]))
        ancestry_journal_bundles=[];count=selected.get('ancestry_journal_count',0)
        if type(count) is not int or not 0<=count<=16:raise ValueError
        if count:
            from .ancestry_journal import decode_bundle
            for index in range(count):
                name=f'ancestry-journal-{index:03d}-original.json';used.add(name)
                ancestry_journal_bundles.append(decode_bundle(payloads[name]))
        if used!=set(payloads):raise ValueError
        review=normal_startup_evidence_files(cli,preparation=preparation,
            worker_bundles=worker,termination_bundles=termination,exit_bundle=exit_bundle,
            process_tree_bundle=process_tree_bundle,worker_error_log_bundles=worker_error_log_bundles,
            worker_exit_cohort_bundle=worker_exit_cohort_bundle,worker_log_session_bundles=worker_log_session_bundles,
            stderr_pipe_bundle=stderr_pipe_bundle,termination_ancestry_bundles=termination_ancestry_bundles,
            ancestry_journal_bundles=ancestry_journal_bundles)['review']
        if canonical_json(review)!=payloads['normal-episode-review.json']:raise ValueError
    except (ValueError,KeyError,TypeError,IndexError,RecursionError):
        raise ValueError('SGLANG_NORMAL_EPISODE_ARCHIVE_UNVERIFIED') from None
    return {'schema':'guard-sglang-normal-startup-episode-replay/1','receipt_sha256':receipt_sha256,
        'review':review,'observations':review['observations'],'data_origin':receipt['data_origin'],
        'original_files_verified':True,'exact_implementation_files_match':True,
        'installed_wheel_or_actor_authenticated':False,'protected_disk_mode_verified':False,'whole_check_verified':False}


def write_normal_startup_evidence(cli_envelope,*,directory,**kwargs):
    bundle=normal_startup_evidence_files(cli_envelope,**kwargs)
    supply.write_assets_bundle({RECEIPT:bundle['receipt_raw']},bundle['private_files'],directory)
    return bundle['receipt']
