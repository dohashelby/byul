"""Selected B original-chunk manifests -> exact bytes, never stored code.

The stored review is inert and never used to qualify a replay. The caller must
rerun the fixed receipt/source/actor/target/clock/policy consumers with its
independent current selection. File modes and byte hashes do not authenticate
the writer, native process, policy authority or original capture attempt.
"""
import os
from pathlib import Path
from guard.models import sha256_hex
from . import parser_evidence
from .episode_files import _identity
from .recording import _hash
import stat


def _executor_class(kind):
    """Static selected type only; absent unrelated SGLang components stay lazy."""
    if type(kind) is not str:raise ValueError('SGLANG_ORIGINAL_BUNDLE_KIND_INVALID')
    if kind=='config_use':
        from .config_executor import ConfigUseReplayExecutor as selected
    elif kind=='consumption':
        from .consumption_executor import ConsumptionOriginalExecutor as selected
    elif kind=='cache_artifacts':
        from .cache_artifacts import CacheArtifactOriginalExecutor as selected
    elif kind=='profiler_trace':
        from .profiler_originals import ProfilerTraceOriginalExecutor as selected
    elif kind=='renderer_consumption':
        from .renderer_originals import RendererOriginalExecutor as selected
    elif kind=='reader_trial':
        from .reader_originals import ReaderTrialOriginalExecutor as selected
    elif kind=='worker_reader':
        from .reader_worker_originals import WorkerReaderOriginalExecutor as selected
    else:raise ValueError('SGLANG_ORIGINAL_BUNDLE_KIND_INVALID')
    return selected


def _format(kind):
    if type(kind) is not str or kind not in ('config_use','consumption','cache_artifacts','profiler_trace','renderer_consumption','reader_trial','worker_reader','plugin_actor','plugin_environment'):
        raise ValueError('SGLANG_ORIGINAL_BUNDLE_KIND_INVALID')
    if kind=='plugin_environment':
        from .plugin_environment import PluginEnvironmentOriginalExecutor
        return (PluginEnvironmentOriginalExecutor.artifact_name,PluginEnvironmentOriginalExecutor.artifact_schema,
            {'config_raw','journal_raw','envelope_raw','review'},set())
    if kind=='plugin_actor':
        from .plugin_originals import PluginActorOriginalExecutor
        return (PluginActorOriginalExecutor.artifact_name,PluginActorOriginalExecutor.artifact_schema,
            {'preparation_raw','envelope_raw','records_raw','review'},set())
    cls=_executor_class(kind)
    required={'receipt_raw','envelope_raw','reader_template','asset_inventory_template','review'}
    optional=set()
    if kind=='config_use':
        required.add('approved_raw');optional={'stage_receipt_raw','stage_envelope_raw','decision_policy',
            'changed_receipt_raw','changed_envelope_raw','official_run_selection_raw','approval_authentication_raw'}
    if kind=='consumption':
        optional={'decision_policy',*(slot+'_'+part for slot in ('stage_bundle','reader_bundle') for part in ('receipt_raw','envelope_raw'))}
    if kind=='cache_artifacts':required|={'artifact_config_raw','artifact_envelope_raw'}
    if kind=='profiler_trace':required|={'trace_config_raw','trace_envelope_raw'}
    if kind=='reader_trial':
        required|={'trial_config_raw','trial_envelope_raw'};optional={'stage_receipt_raw','stage_envelope_raw'}
    if kind=='worker_reader':
        from .reader_worker_originals import PAIRS
        required|={n+'_raw' for n in PAIRS};optional={'stage_receipt_raw','stage_envelope_raw','status_records_raw','status_final_raw','status_envelope_raw'}
    if kind in ('config_use','consumption'):
        optional|={'decision_source_'+n+'_raw' for n in ('probe_config','probe_envelope','approved','modules')}|{'decision_source_limits'}
    return cls.artifact_name,cls.artifact_schema,required,optional


def _manifest(raw,*,kind,manifest_sha256):
    name,schema,required,optional=_format(kind)
    if (not _hash(manifest_sha256) or type(raw) is not bytes or not 0<len(raw)<=parser_evidence.MAX_FILE_BYTES
            or sha256_hex(raw)!=manifest_sha256):raise ValueError('SGLANG_ORIGINAL_BUNDLE_MANIFEST_UNVERIFIED')
    value=parser_evidence._json(raw)
    if (type(value) is not dict or set(value)!={'schema','originals','data_origin','whole_check_verified'}
            or value['schema']!=schema or value['data_origin']!='EXAMPLE' or value['whole_check_verified'] is not False
            or type(value['originals']) is not dict or not required<=set(value['originals'])
            or set(value['originals'])-required-optional):raise ValueError('SGLANG_ORIGINAL_BUNDLE_MANIFEST_INVALID')
    for pair in [('status_records_raw','status_final_raw','status_envelope_raw'),('stage_receipt_raw','stage_envelope_raw'),('stage_bundle_receipt_raw','stage_bundle_envelope_raw'),
            ('reader_bundle_receipt_raw','reader_bundle_envelope_raw'),('changed_receipt_raw','changed_envelope_raw')]:
        if sum(k in value['originals'] for k in pair) not in (0,len(pair)):raise ValueError('SGLANG_ORIGINAL_BUNDLE_PAIR_INCOMPLETE')
    source_keys={'decision_source_'+n+'_raw' for n in ('probe_config','probe_envelope','approved','modules')}|{'decision_source_limits'}
    if set(value['originals'])&source_keys and not source_keys<=set(value['originals']):
        raise ValueError('SGLANG_ORIGINAL_BUNDLE_PAIR_INCOMPLETE')
    names={name};total=len(raw)
    for key,entry in value['originals'].items():
        if (type(entry) is not dict or set(entry)!={'bytes','sha256','ordered_parts'}
                or type(entry['bytes']) is not int or not 0<entry['bytes']<=parser_evidence.MAX_TOTAL_BYTES
                or not _hash(entry['sha256']) or type(entry['ordered_parts']) is not list
                or not 1<=len(entry['ordered_parts'])<parser_evidence.MAX_FILES):
            raise ValueError('SGLANG_ORIGINAL_BUNDLE_INDEX_INVALID')
        remaining=entry['bytes']
        for index,part in enumerate(entry['ordered_parts']):
            if (type(part) is not dict or set(part)!={'name','bytes','sha256'}
                    or part['name']!=f'{key}-{index:03d}.bin' or part['name'] in names
                    or type(part['bytes']) is not int or part['bytes']!=min(parser_evidence.MAX_FILE_BYTES,remaining)
                    or part['bytes']<=0 or not _hash(part['sha256'])):
                raise ValueError('SGLANG_ORIGINAL_BUNDLE_PART_INVALID')
            names.add(part['name']);remaining-=part['bytes'];total+=part['bytes']
        if remaining or len(names)>parser_evidence.MAX_FILES or total>parser_evidence.MAX_TOTAL_BYTES:
            raise ValueError('SGLANG_ORIGINAL_BUNDLE_BOUND')
    return value,names


def restore_replay_original_payloads(payloads,*,kind,manifest_sha256):
    """For independently protected transport bytes, with no physical claim."""
    name,_,_,_=_format(kind);parser_evidence._limits(payloads)
    if name not in payloads:raise ValueError('SGLANG_ORIGINAL_BUNDLE_MANIFEST_MISSING')
    manifest,names=_manifest(payloads[name],kind=kind,manifest_sha256=manifest_sha256)
    if set(payloads)!=names:raise ValueError('SGLANG_ORIGINAL_BUNDLE_FILE_SET_UNVERIFIED')
    originals={}
    for key,entry in manifest['originals'].items():
        pieces=[]
        for part in entry['ordered_parts']:
            raw=payloads[part['name']]
            if len(raw)!=part['bytes'] or sha256_hex(raw)!=part['sha256']:
                raise ValueError('SGLANG_ORIGINAL_BUNDLE_PART_CHANGED')
            pieces.append(raw)
        raw=b''.join(pieces)
        if len(raw)!=entry['bytes'] or sha256_hex(raw)!=entry['sha256']:
            raise ValueError('SGLANG_ORIGINAL_BUNDLE_ORIGINAL_CHANGED')
        originals[key]=raw
    return {'schema':'guard-sglang-restored-replay-originals/1','kind':kind,'manifest_sha256':manifest_sha256,
        'originals':{k:v for k,v in originals.items() if k!='review'},'saved_review_bytes':originals['review'],
        'original_sha256':{k:entry['sha256'] for k,entry in manifest['originals'].items() if k!='review'},
        'private_file_boundary_verified':False,'saved_review_used_for_qualification':False,
        'writer_or_live_actor_authenticated':False,'scope':'selected manifest chunks only','whole_check_verified':False}


def read_replay_original_bundle(directory,*,kind,manifest_sha256):
    """Read selected own0700/0600 files only; no chmod, repair or code load."""
    name,_,_,_=_format(kind)
    if not _hash(manifest_sha256):raise ValueError('SGLANG_ORIGINAL_BUNDLE_MANIFEST_UNVERIFIED')
    if os.name!='posix':raise ValueError('SGLANG_ORIGINAL_BUNDLE_PRIVATE_READ_REQUIRES_POSIX')
    root=Path(directory).absolute()
    if root.parent.resolve()!=root.parent:raise ValueError('SGLANG_ORIGINAL_BUNDLE_PARENT_UNVERIFIED')
    descriptor=None;identities={}
    try:
        descriptor=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        initial=os.fstat(descriptor)
        if not stat.S_ISDIR(initial.st_mode) or initial.st_uid!=os.getuid() or stat.S_IMODE(initial.st_mode)!=0o700:
            raise ValueError('SGLANG_ORIGINAL_BUNDLE_DIRECTORY_NOT_PRIVATE')
        def read(leaf,*,manifest=False):
            fd=os.open(leaf,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=descriptor)
            try:
                before=os.fstat(fd)
                if (not stat.S_ISREG(before.st_mode) or before.st_uid!=os.getuid() or before.st_nlink!=1
                        or stat.S_IMODE(before.st_mode) not in ((0o600,0o644) if manifest else (0o600,))
                        or not 0<before.st_size<=parser_evidence.MAX_FILE_BYTES):
                    raise ValueError('SGLANG_ORIGINAL_BUNDLE_FILE_NOT_PRIVATE_OR_BOUNDED')
                chunks=[];size=0
                while True:
                    part=os.read(fd,min(65536,parser_evidence.MAX_FILE_BYTES+1-size))
                    if not part:break
                    chunks.append(part);size+=len(part)
                    if size>parser_evidence.MAX_FILE_BYTES:raise ValueError('SGLANG_ORIGINAL_BUNDLE_READ_BOUND')
                if (size!=before.st_size or _identity(before)!=_identity(os.fstat(fd))
                        or _identity(before)!=_identity(os.stat(leaf,dir_fd=descriptor,follow_symlinks=False))):
                    raise ValueError('SGLANG_ORIGINAL_BUNDLE_FILE_CHANGED')
                identities[leaf]=_identity(before)
                return b''.join(chunks)
            finally:os.close(fd)
        raw=read(name,manifest=True);manifest,names=_manifest(raw,kind=kind,manifest_sha256=manifest_sha256)
        payloads={name:raw}
        for leaf in sorted(names-{name}):payloads[leaf]=read(leaf)
        # Recheck all selected names after the complete bounded read. An earlier
        # chunk cannot silently change while later chunks are being collected.
        for leaf,expected in identities.items():
            if _identity(os.stat(leaf,dir_fd=descriptor,follow_symlinks=False))!=expected:
                raise ValueError('SGLANG_ORIGINAL_BUNDLE_FILE_CHANGED')
        if (_identity(initial)!=_identity(os.fstat(descriptor))
                or _identity(initial)!=_identity(os.stat(root,follow_symlinks=False))):
            raise ValueError('SGLANG_ORIGINAL_BUNDLE_DIRECTORY_CHANGED')
        result=restore_replay_original_payloads(payloads,kind=kind,manifest_sha256=manifest_sha256)
        result['private_file_boundary_verified']=True
        return result
    except OSError:raise ValueError('SGLANG_ORIGINAL_BUNDLE_PRIVATE_READ_UNAVAILABLE') from None
    finally:
        if descriptor is not None:os.close(descriptor)
