"""Protected OBS02 configuration-episode originals -> replayable partial EVD.

Uses the existing private bundle writer unchanged. The archive does not
authenticate a writer, authorize a trial or turn native source RETURN into
device/cleanup completion. Replay requires this exact implementation and all
original receipts, not newly generated sensor/source inputs. No archived code
is executed. Main additionally pins its installed wheel/recipe externally.
"""
import base64
from copy import deepcopy
from importlib.resources import files
import json
from guard.models import canonical_json, sha256_hex
from . import parser_effects, supply

MAX_FILE_BYTES = 2*1024**2
MAX_FILES = 32
MAX_TOTAL_BYTES = 32*1024**2
IMPLEMENTATIONS = ('parser_evidence.py', 'parser_effects.py', 'parser_support.py', 'parser_support_probe.py',
    'startup_inputs.py', 'startup_exit.py', 'startup_exit_observation.py', 'armed_exit.py', 'armed_exit_observation.py',
    'process_analysis.py', 'process_observation.py', 'initialization_recording.py', 'termination_recording.py',
    'stderr_pipe.py','stderr_pipe_observation.py','stderr_route.py','stderr_route_observation.py')


def _implementation_pins():
    return {name: sha256_hex(files(__package__).joinpath(name).read_bytes()) for name in IMPLEMENTATIONS}


def _limits(payloads):
    if (type(payloads) is not dict or not 1 <= len(payloads) <= MAX_FILES
            or any(type(name) is not str or type(raw) is not bytes or not 0 < len(raw) <= MAX_FILE_BYTES
                for name, raw in payloads.items()) or sum(map(len, payloads.values())) > MAX_TOTAL_BYTES):
        raise ValueError('SGLANG_CLI_EPISODE_ARCHIVE_BOUND')


def _json(raw):
    def unique(pairs):
        value = dict(pairs)
        if len(value) != len(pairs): raise ValueError
        return value
    try:
        value = json.loads(raw, object_pairs_hook=unique)
        if canonical_json(value) != raw: raise ValueError
        return value
    except (TypeError, ValueError, RecursionError):
        raise ValueError('SGLANG_CLI_EPISODE_ARCHIVE_JSON_UNVERIFIED') from None


def _pack_bundle(bundle, name, payloads):
    saved = deepcopy(bundle)
    originals = {}
    # The generic process-exit packet has no journal bytes. Its full pinned
    # envelope is retained below; do not manufacture a termination journal.
    recording = saved['envelope']['packet'].get('recording_base64')
    if recording is not None:
        raw = base64.b64decode(recording, validate=True)
        filename = name+'-journal.jsonl'; payloads[filename] = raw
        saved['envelope']['packet']['recording_base64'] = None
        originals['recording_base64'] = filename
    if 'arm_raw' in saved['envelope']:
        filename = name+'-arm.jsonl'; payloads[filename] = saved['envelope']['arm_raw']
        saved['envelope']['arm_raw'] = None
        originals['arm_raw'] = filename
    payloads[name+'.json'] = canonical_json({'bundle': saved, 'originals': originals})


def configuration_episode_evidence_files(cli_envelope, *, preparation, error_original=None,
        worker_bundles=(), termination_bundles=(), exit_bundle=None,stderr_pipe_bundle=None):
    """Build all bounded files before any write; sensitive originals are private.

    Existing consumer validation runs first. Exceeding the existing writer's
    32-file/2MiB per-file boundary rejects this archive without dropping a
    worker, truncating original bytes or changing the review's scope.
    """
    review = parser_effects.review_configuration_episode(cli_envelope, preparation=preparation,
        error_original=error_original, worker_bundles=worker_bundles,
        termination_bundles=termination_bundles, exit_bundle=exit_bundle,stderr_pipe_bundle=stderr_pipe_bundle)
    payloads = {}; cli = deepcopy(cli_envelope)
    payloads['cli-support-original.jsonl'] = cli.pop('records_raw')
    payloads['cli-support-envelope.json'] = canonical_json(cli)
    if error_original is not None:
        error = deepcopy(error_original)
        payloads['protected-stderr-original.bin'] = error.pop('raw')
        payloads['protected-stderr-envelope.json'] = canonical_json(error)
    for prefix, bundles in (('worker',worker_bundles), ('termination',termination_bundles)):
        for index, bundle in enumerate(bundles): _pack_bundle(bundle, f'{prefix}-{index:03d}', payloads)
    if exit_bundle is not None: _pack_bundle(exit_bundle, 'cli-exit', payloads)
    selection = {'schema':'guard-sglang-configuration-episode-archive-input/1', 'preparation':deepcopy(preparation),
        'has_error':error_original is not None, 'has_exit':exit_bundle is not None,
        'worker_count':len(worker_bundles), 'termination_count':len(termination_bundles)}
    if stderr_pipe_bundle is not None:
        selection['has_stderr_pipe']=True
        payloads['selected-stderr-pipe-original.json']=canonical_json(stderr_pipe_bundle)
    payloads['episode-input.json'] = canonical_json(selection)
    payloads['episode-review.json'] = canonical_json(review)
    receipt = {'schema':'guard-sglang-configuration-episode-evidence/1', 'version':preparation['version'],
        'preparation_sha256':sha256_hex(canonical_json(preparation)), 'data_origin':cli_envelope['data_origin'],
        'files':{name:{'sha256':sha256_hex(raw), 'bytes':len(raw)} for name,raw in payloads.items()},
        'implementation_pins':_implementation_pins(), 'raw_error_is_private':True,
        'source_pin_is_not_installed_wheel_authentication':True, 'whole_check_verified':False}
    receipt_raw = canonical_json(receipt)
    _limits({'episode-receipt.json':receipt_raw, **payloads})
    return {'receipt':receipt, 'receipt_raw':receipt_raw, 'private_files':payloads,
        'review':review, 'observations':review['observations']}


def _unpack_bundle(payloads, name, used):
    metadata_name = name+'.json'; used.add(metadata_name)
    metadata = _json(payloads[metadata_name])
    if (type(metadata) is not dict or set(metadata) != {'bundle','originals'}
            or type(metadata['bundle']) is not dict or type(metadata['originals']) is not dict
            or set(metadata['originals']) - {'recording_base64','arm_raw'}): raise ValueError
    bundle = metadata['bundle']; originals = metadata['originals']
    for key, suffix in (('recording_base64','-journal.jsonl'), ('arm_raw','-arm.jsonl')):
        if key not in originals: continue
        filename = originals[key]
        if filename != name+suffix or filename in used: raise ValueError
        used.add(filename); raw = payloads[filename]
        if key == 'recording_base64':
            if bundle['envelope']['packet']['recording_base64'] is not None: raise ValueError
            bundle['envelope']['packet']['recording_base64'] = base64.b64encode(raw).decode('ascii')
        else:
            if bundle['envelope']['arm_raw'] is not None: raise ValueError
            bundle['envelope']['arm_raw'] = raw
    return bundle


def replay_configuration_episode_files(payloads, *, receipt_sha256):
    """In-memory replay. Disk owner/mode/transport authenticity is not inferred."""
    _limits(payloads)
    try:
        receipt_raw = payloads['episode-receipt.json']
        if sha256_hex(receipt_raw) != receipt_sha256: raise ValueError
        receipt = _json(receipt_raw)
        keys = {'schema','version','preparation_sha256','data_origin','files','implementation_pins',
            'raw_error_is_private','source_pin_is_not_installed_wheel_authentication','whole_check_verified'}
        if (type(receipt) is not dict or set(receipt) != keys
                or receipt['schema'] != 'guard-sglang-configuration-episode-evidence/1'
                or type(receipt['files']) is not dict or set(receipt['files']) != set(payloads)-{'episode-receipt.json'}
                or receipt['implementation_pins'] != _implementation_pins()
                or receipt['raw_error_is_private'] is not True
                or receipt['source_pin_is_not_installed_wheel_authentication'] is not True
                or receipt['whole_check_verified'] is not False): raise ValueError
        for name, pin in receipt['files'].items():
            if (type(pin) is not dict or set(pin) != {'sha256','bytes'} or type(pin['bytes']) is not int
                    or pin['bytes'] != len(payloads[name]) or pin['sha256'] != sha256_hex(payloads[name])): raise ValueError
        selected = _json(payloads['episode-input.json'])
        selected_keys={'schema','preparation','has_error','has_exit','worker_count','termination_count'}
        if (type(selected) is not dict or not selected_keys<=set(selected) or set(selected)-selected_keys-{'has_stderr_pipe'}
                or 'has_stderr_pipe' in selected and selected['has_stderr_pipe'] is not True
                or selected['schema'] != 'guard-sglang-configuration-episode-archive-input/1'
                or any(type(selected[key]) is not bool for key in ('has_error','has_exit'))
                or any(type(selected[key]) is not int or not 0 <= selected[key] <= 64 for key in ('worker_count','termination_count'))): raise ValueError
        preparation = selected['preparation']
        if receipt['version'] != preparation['version'] or sha256_hex(canonical_json(preparation)) != receipt['preparation_sha256']: raise ValueError
        cli = _json(payloads['cli-support-envelope.json'])
        if type(cli) is not dict or 'records_raw' in cli or cli.get('data_origin') != receipt['data_origin']: raise ValueError
        cli['records_raw'] = payloads['cli-support-original.jsonl']
        used = {'episode-receipt.json','episode-input.json','episode-review.json','cli-support-envelope.json','cli-support-original.jsonl'}
        error = None
        if selected['has_error']:
            error = _json(payloads['protected-stderr-envelope.json'])
            if type(error) is not dict or 'raw' in error: raise ValueError
            error['raw'] = payloads['protected-stderr-original.bin']
            used.update({'protected-stderr-envelope.json','protected-stderr-original.bin'})
        worker = [_unpack_bundle(payloads,f'worker-{index:03d}',used) for index in range(selected['worker_count'])]
        termination = [_unpack_bundle(payloads,f'termination-{index:03d}',used) for index in range(selected['termination_count'])]
        exit_bundle = _unpack_bundle(payloads,'cli-exit',used) if selected['has_exit'] else None
        stderr_pipe_bundle=None
        if selected.get('has_stderr_pipe') is True:
            name='selected-stderr-pipe-original.json';used.add(name);stderr_pipe_bundle=_json(payloads[name])
        if used != set(payloads): raise ValueError
        review = parser_effects.review_configuration_episode(cli,preparation=preparation,error_original=error,
            worker_bundles=worker,termination_bundles=termination,exit_bundle=exit_bundle,stderr_pipe_bundle=stderr_pipe_bundle)
        if canonical_json(review) != payloads['episode-review.json']: raise ValueError
    except (KeyError, IndexError, TypeError, ValueError, RecursionError):
        raise ValueError('SGLANG_CLI_EPISODE_ARCHIVE_UNVERIFIED') from None
    return {'schema':'guard-sglang-configuration-episode-replay/1', 'review':review,
        'receipt_sha256':receipt_sha256, 'original_files_verified':True, 'exact_implementation_files_match':True,
        'installed_wheel_or_actor_authenticated':False, 'protected_disk_mode_verified':False,
        'data_origin':receipt['data_origin'], 'observations':review['observations'], 'whole_check_verified':False}


def write_configuration_episode_evidence(cli_envelope, *, directory, **kwargs):
    bundle = configuration_episode_evidence_files(cli_envelope, **kwargs)
    supply.write_assets_bundle({'episode-receipt.json':bundle['receipt_raw']}, bundle['private_files'], directory)
    return bundle['receipt']
