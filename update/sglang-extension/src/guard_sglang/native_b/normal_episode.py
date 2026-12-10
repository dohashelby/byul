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
COLLECTION_SCHEMA='guard-sglang-normal-startup-episode-evidence/3'
READOUT_SCHEMA='guard-sglang-normal-startup-episode-evidence/4'


def implementation_pins(*,ancestry_collection=False,worker_log_collection=False):
    names=(*parser_evidence.IMPLEMENTATIONS,'normal_episode.py','episode_files.py','episode_executor.py','normal_episode_executor.py',
        'historical_cause.py','startup_cause.py','startup_cause_sensor.py','initialization_analysis.py',
        'process_tree.py','process_tree_observation.py','worker_error_log.py','worker_error_log_observation.py',
        'worker_exit_cohort.py','worker_exit_cohort_evidence.py','worker_log_session.py','worker_log_session_observation.py','worker_log_entry_originals.py','config_replay.py','recording.py',
        'termination_ancestry.py','termination_ancestry_observation.py','ancestry_journal.py','ancestry_journal_observation.py')
    if ancestry_collection:names+=('ancestry_journal_collection.py','_journal_collection.py')
    if worker_log_collection:names+=('worker_log_collection.py',)
    return {name:sha256_hex(files(__package__).joinpath(name).read_bytes()) for name in names}


def normal_startup_evidence_files(cli_envelope,*,preparation,worker_bundles=(),termination_bundles=(),exit_bundle=None,
        process_tree_bundle=None,worker_error_log_bundles=(),worker_exit_cohort_bundle=None,worker_log_session_bundles=(),stderr_pipe_bundle=None,termination_ancestry_bundles=(),ancestry_journal_bundles=(),ancestry_collection_bundles=(),worker_log_entry_bundles=(),worker_log_collection_bundles=()):
    if type(worker_log_collection_bundles) not in (tuple,list) or len(worker_log_collection_bundles)>16:
        raise ValueError('SGLANG_WORKER_LOG_COLLECTION_ARCHIVE_BOUND')
    if type(worker_log_entry_bundles) not in (tuple,list) or len(worker_log_entry_bundles)>16:
        raise ValueError('SGLANG_WORKER_ENTRY_ARCHIVE_BOUND')
    combined_sessions=list(worker_log_session_bundles);entry_reviews=[];seen_entries=set()
    for bundle in worker_log_entry_bundles:
        from .worker_log_entry_originals import join_worker_log_entry_originals
        keys={'status_raw','status_sha256','envelope_raw','envelope_sha256','template','directory'}
        if type(bundle) is not dict or set(bundle)!=keys:
            raise ValueError('SGLANG_WORKER_ENTRY_ARCHIVE_INPUT_UNVERIFIED')
        joined=join_worker_log_entry_originals(**bundle)
        config=joined['worker_log_session_bundle']['config']
        if (any(config[k]!=preparation[k] for k in ('version','environment_sha256','target_sha256','binding_sha256','attempt_sha256'))
                or joined['worker_log_session_bundle']['envelope']['data_origin']!=cli_envelope['data_origin']):
            raise ValueError('SGLANG_WORKER_ENTRY_ARCHIVE_SCOPE_UNVERIFIED')
        if bundle['status_sha256'] in seen_entries:
            raise ValueError('SGLANG_WORKER_ENTRY_ARCHIVE_DUPLICATE_ORIGINAL')
        seen_entries.add(bundle['status_sha256']);combined_sessions.append(joined['worker_log_session_bundle'])
        entry_reviews.append({k:v for k,v in joined.items() if k not in ('worker_log_session_bundle','originals','review')})
    readout_reviews=[];seen_readouts=set()
    for bundle in worker_log_collection_bundles:
        from .worker_log_collection import project_worker_log_collection
        fields={'config_raw','config_sha256','directory','capture_raw','capture_sha256',
            'reader_source_sha256','returncode','envelope_inputs'}
        if type(bundle) is not dict or set(bundle)!=fields:
            raise ValueError('SGLANG_WORKER_LOG_COLLECTION_ARCHIVE_INPUT_UNVERIFIED')
        result=project_worker_log_collection(**bundle)
        config=parser_evidence._json(bundle['config_raw'])
        if (any(config[k]!=preparation[k] for k in ('version','environment_sha256','target_sha256','binding_sha256','attempt_sha256'))
                or bundle['envelope_inputs']['data_origin']!=cli_envelope['data_origin']):
            raise ValueError('SGLANG_WORKER_LOG_COLLECTION_ARCHIVE_SCOPE_UNVERIFIED')
        if bundle['config_sha256'] in seen_readouts:
            raise ValueError('SGLANG_WORKER_LOG_COLLECTION_ARCHIVE_DUPLICATE_ORIGINAL')
        seen_readouts.add(bundle['config_sha256'])
        session=result['worker_log_session_bundle']
        if session is not None:
            # Status originals and transport originals may describe the same
            # readout. Consume that session once only when they agree exactly;
            # a different envelope for the same config remains a conflict.
            matches=[s for s in combined_sessions if s['config']==config]
            if matches and any(s!=session for s in matches):
                raise ValueError('SGLANG_WORKER_LOG_COLLECTION_ARCHIVE_SESSION_CONFLICT')
            if not matches:combined_sessions.append(session)
        readout_reviews.append({k:v for k,v in result.items() if k not in
            ('originals','worker_log_session_bundle','collection_review')})
    if len(combined_sessions)>16:raise ValueError('SGLANG_WORKER_ENTRY_ARCHIVE_BOUND')

    if (type(ancestry_journal_bundles) not in (tuple,list) or type(ancestry_collection_bundles) not in (tuple,list)
            or len(ancestry_journal_bundles)+len(ancestry_collection_bundles)>16):
        raise ValueError('SGLANG_ANCESTRY_JOURNAL_BUNDLE_BOUND')
    all_journals=list(ancestry_journal_bundles);collection_facts=[]
    if ancestry_collection_bundles:
        from .ancestry_journal_collection import project_ancestry_journal_collection
        for bundle in ancestry_collection_bundles:
            if (type(bundle) is not dict or set(bundle)!={'config_raw','config_sha256','capture_raw',
                    'capture_sha256','reader_source_sha256','projection_inputs'}):
                raise ValueError('SGLANG_ANCESTRY_COLLECTION_BUNDLE_UNVERIFIED')
            projected=project_ancestry_journal_collection(**bundle)
            all_journals.append(projected['ancestry_journal_bundle'])
            collection_facts.append({'capture_sha256':projected['capture_sha256'],
                'collector_packet':projected['collector_packet'],'producer_authenticated':False,'whole_check_verified':False})
    combined_ancestry=list(termination_ancestry_bundles);journal_reviews=[];seen_journals=set()
    if all_journals:
        from .ancestry_journal import project_bundle
        for bundle in all_journals:
            projected=project_bundle(bundle)
            if ancestry_collection_bundles and projected['original_sha256'] in seen_journals:
                raise ValueError('SGLANG_ANCESTRY_COLLECTION_DUPLICATE_JOURNAL')
            seen_journals.add(projected['original_sha256'])
            c=bundle['projection_inputs']['ancestry_config']
            if any(c.get(k)!=preparation[k] for k in ('version','environment_sha256','target_sha256','binding_sha256','attempt_sha256')):
                raise ValueError('SGLANG_ANCESTRY_JOURNAL_EPISODE_SCOPE_UNVERIFIED')
            if projected['ancestry_bundle'] is not None:combined_ancestry.append(projected['ancestry_bundle'])
            journal_reviews.append({k:v for k,v in projected.items() if k!='ancestry_bundle'})
    review=parser_effects.review_normal_startup_episode(cli_envelope,preparation=preparation,
        worker_bundles=worker_bundles,termination_bundles=termination_bundles,exit_bundle=exit_bundle,
        process_tree_bundle=process_tree_bundle,worker_error_log_bundles=worker_error_log_bundles,
        worker_exit_cohort_bundle=worker_exit_cohort_bundle,worker_log_session_bundles=combined_sessions,
        stderr_pipe_bundle=stderr_pipe_bundle,termination_ancestry_bundles=combined_ancestry)
    if journal_reviews:
        review['facts']['termination_ancestry_journal']=journal_reviews
        missing={gap for item in journal_reviews for gap in item['missing']}
        if missing:
            review['missing']=sorted(set(review['missing'])|missing)
            review['observations']['activation_missing']['value']=list(review['missing'])
        review['observations']['activation_steps']['value'].append({
            'component':'source_termination_ancestry_journal_originals','observations':journal_reviews})
    if collection_facts:
        review['facts']['termination_ancestry_collection']=collection_facts
        review['observations']['activation_steps']['value'].append({
            'component':'independent_ancestry_journal_collection','observations':collection_facts})
    if entry_reviews:
        review['facts']['worker_entry_status_originals']=entry_reviews
        review['missing']=sorted(set(review['missing'])|{gap for item in entry_reviews for gap in item['missing']})
        review['observations']['activation_missing']['value']=list(review['missing'])
        review['observations']['activation_steps']['value'].append({
            'component':'worker_entry_protected_status_and_collection','observations':entry_reviews})
    if readout_reviews:
        review['facts']['worker_log_independent_readouts']=readout_reviews
        review['missing']=sorted(set(review['missing'])|{gap for item in readout_reviews for gap in item['missing']})
        review['observations']['activation_missing']['value']=list(review['missing'])
        review['observations']['activation_steps']['value'].append({
            'component':'independent_worker_log_readout_originals','observations':readout_reviews})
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
    if ancestry_collection_bundles:
        selection['ancestry_collection_count']=len(ancestry_collection_bundles)
        for index,bundle in enumerate(ancestry_collection_bundles):
            prefix=f'ancestry-collection-{index:03d}'
            payloads[prefix+'-config.json']=bundle['config_raw']
            payloads[prefix+'-stdout.json']=bundle['capture_raw']
            payloads[prefix+'-selection.json']=canonical_json({k:v for k,v in bundle.items() if k not in ('config_raw','capture_raw')})
    if worker_log_entry_bundles:
        selection['worker_log_entry_count']=len(worker_log_entry_bundles)
        for index,bundle in enumerate(worker_log_entry_bundles):
            prefix=f'worker-log-entry-{index:03d}'
            payloads[prefix+'-status.json']=bundle['status_raw']
            payloads[prefix+'-collection.json']=bundle['envelope_raw']
            payloads[prefix+'-selection.json']=canonical_json({k:v for k,v in bundle.items() if k not in ('status_raw','envelope_raw')})
    if worker_log_collection_bundles:
        selection['worker_log_collection_count']=len(worker_log_collection_bundles)
        for index,bundle in enumerate(worker_log_collection_bundles):
            prefix=f'worker-log-readout-{index:03d}';raw=bundle['capture_raw']
            payloads[prefix+'-config.json']=bundle['config_raw']
            payloads[prefix+'-stdout-bytes.json']=canonical_json({'schema':'guard-sglang-worker-log-readout-bytes/1',
                'bytes':len(raw),'sha256':sha256_hex(raw),'base64':base64.b64encode(raw).decode()})
            payloads[prefix+'-selection.json']=canonical_json({k:v for k,v in bundle.items() if k not in ('config_raw','capture_raw')})
    payloads['normal-episode-input.json']=canonical_json(selection)
    payloads['normal-episode-review.json']=canonical_json(review)
    receipt={'schema':READOUT_SCHEMA if worker_log_collection_bundles else COLLECTION_SCHEMA if ancestry_collection_bundles else PIPE_SCHEMA if stderr_pipe_bundle is not None else SCHEMA,'version':preparation['version'],'data_origin':cli_envelope['data_origin'],
        'preparation_sha256':sha256_hex(canonical_json(preparation)),'implementation_pins':implementation_pins(ancestry_collection=bool(ancestry_collection_bundles or worker_log_collection_bundles),worker_log_collection=bool(worker_log_collection_bundles)),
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
                or type(receipt['schema']) is not str or receipt['schema'] not in (SCHEMA,PIPE_SCHEMA,COLLECTION_SCHEMA,READOUT_SCHEMA)
                or receipt['implementation_pins']!=implementation_pins(ancestry_collection=receipt['schema'] in (COLLECTION_SCHEMA,READOUT_SCHEMA),worker_log_collection=receipt['schema']==READOUT_SCHEMA)
                or type(receipt['structured_originals_only']) is not bool
                or receipt['schema'] not in (COLLECTION_SCHEMA,READOUT_SCHEMA) and receipt['structured_originals_only']!=(receipt['schema']==SCHEMA)
                or receipt['whole_check_verified'] is not False
                or type(receipt['files']) is not dict or set(receipt['files'])!=set(payloads)-{RECEIPT}):raise ValueError
        for name,pin in receipt['files'].items():
            if (type(pin) is not dict or set(pin)!={'bytes','sha256'} or type(pin['bytes']) is not int
                    or pin['bytes']!=len(payloads[name]) or pin['sha256']!=sha256_hex(payloads[name])):raise ValueError
        selected=parser_evidence._json(payloads['normal-episode-input.json'])
        base_keys={'schema','preparation','worker_count','termination_count','has_exit'}
        if (type(selected) is not dict or not base_keys<=set(selected)
                or set(selected)-base_keys-{'has_process_tree','worker_error_log_count','has_worker_exit_cohort','worker_log_session_count','worker_log_entry_count','worker_log_collection_count','has_stderr_pipe','termination_ancestry_count','ancestry_journal_count','ancestry_collection_count'}
                or 'has_stderr_pipe' in selected and selected['has_stderr_pipe'] is not True
                or (selected.get('has_stderr_pipe') is True)==receipt['structured_originals_only']
                or receipt['schema']==COLLECTION_SCHEMA and 'ancestry_collection_count' not in selected
                or receipt['schema'] not in (COLLECTION_SCHEMA,READOUT_SCHEMA) and 'ancestry_collection_count' in selected
                or (receipt['schema']==READOUT_SCHEMA)!=('worker_log_collection_count' in selected)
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
        worker_log_entry_bundles=[];count=selected.get('worker_log_entry_count',0)
        if type(count) is not int or not 0<=count<=16:raise ValueError
        if 'worker_log_entry_count' in selected and count==0:raise ValueError
        for index in range(count):
            prefix=f'worker-log-entry-{index:03d}'
            bundle=parser_evidence._json(payloads[prefix+'-selection.json'])
            if type(bundle) is not dict or set(bundle)!={'status_sha256','envelope_sha256','template','directory'}:raise ValueError
            bundle.update(status_raw=payloads[prefix+'-status.json'],envelope_raw=payloads[prefix+'-collection.json'])
            worker_log_entry_bundles.append(bundle)
            used.update(prefix+suffix for suffix in ('-selection.json','-status.json','-collection.json'))
        worker_log_collection_bundles=[];count=selected.get('worker_log_collection_count',0)
        if type(count) is not int or not 0<=count<=16 or receipt['schema']==READOUT_SCHEMA and count==0:raise ValueError
        for index in range(count):
            from .worker_log_collection import MAX_CAPTURE_BYTES
            prefix=f'worker-log-readout-{index:03d}'
            bundle=parser_evidence._json(payloads[prefix+'-selection.json'])
            if type(bundle) is not dict or set(bundle)!={'config_sha256','directory','capture_sha256','reader_source_sha256','returncode','envelope_inputs'}:raise ValueError
            original=parser_evidence._json(payloads[prefix+'-stdout-bytes.json'])
            if (type(original) is not dict or set(original)!={'schema','bytes','sha256','base64'}
                    or original['schema']!='guard-sglang-worker-log-readout-bytes/1' or type(original['bytes']) is not int
                    or not 0<=original['bytes']<=MAX_CAPTURE_BYTES or type(original['base64']) is not str
                    or len(original['base64'])>4*((MAX_CAPTURE_BYTES+2)//3)):raise ValueError
            raw=base64.b64decode(original['base64'],validate=True)
            if (base64.b64encode(raw).decode()!=original['base64'] or len(raw)!=original['bytes']
                    or sha256_hex(raw)!=original['sha256']):raise ValueError
            bundle.update(config_raw=payloads[prefix+'-config.json'],capture_raw=raw)
            worker_log_collection_bundles.append(bundle)
            used.update(prefix+suffix for suffix in ('-selection.json','-config.json','-stdout-bytes.json'))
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
        ancestry_collection_bundles=[];count=selected.get('ancestry_collection_count',0)
        if type(count) is not int or not 0<=count<=16 or receipt['schema']==COLLECTION_SCHEMA and count==0:raise ValueError
        for index in range(count):
            prefix=f'ancestry-collection-{index:03d}'
            bundle=parser_evidence._json(payloads[prefix+'-selection.json'])
            if type(bundle) is not dict or set(bundle)!={'config_sha256','capture_sha256','reader_source_sha256','projection_inputs'}:raise ValueError
            bundle.update(config_raw=payloads[prefix+'-config.json'],capture_raw=payloads[prefix+'-stdout.json'])
            ancestry_collection_bundles.append(bundle)
            used.update(prefix+suffix for suffix in ('-selection.json','-config.json','-stdout.json'))
        if used!=set(payloads):raise ValueError
        review=normal_startup_evidence_files(cli,preparation=preparation,
            worker_bundles=worker,termination_bundles=termination,exit_bundle=exit_bundle,
            process_tree_bundle=process_tree_bundle,worker_error_log_bundles=worker_error_log_bundles,
            worker_exit_cohort_bundle=worker_exit_cohort_bundle,worker_log_session_bundles=worker_log_session_bundles,worker_log_entry_bundles=worker_log_entry_bundles,worker_log_collection_bundles=worker_log_collection_bundles,
            stderr_pipe_bundle=stderr_pipe_bundle,termination_ancestry_bundles=termination_ancestry_bundles,
            ancestry_journal_bundles=ancestry_journal_bundles,ancestry_collection_bundles=ancestry_collection_bundles)['review']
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
