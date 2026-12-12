"""Guard-free opt-in cold buffer installation over existing input install.

The private caller owns the source-qualified spec/PLAN/target/issuer. Package
metadata finds source paths only; exact raw catalog bytes select support.
Nothing here sends requests, starts an engine or certifies client/resource effects.
"""
import importlib.metadata
import json
import os
from pathlib import Path,PurePosixPath
import stat
import sys
from .sglang_reuse_a_buffer_sources import CATALOG_SHA256,TARGETS
from .sglang_reuse_a_buffer_session import validate_buffer_metadata
from .sglang_reuse_a_identity_sensor import _dependency,decode_key
from .sglang_reuse_a_send_wait import canonical_json,sha256_hex,_hash


def probe_installed_buffer_sources(root):
    """Read three pinned installed files without importing Uvicorn/an engine.

    Returned originals are private bootstrap inputs, not public log payloads.
    Run before preparing actual filename/code site receipt, or compare its
    metadata with the already selected receipt during cold installation.
    """
    if sys.version_info[:2]!=(3,12) or sys.flags.optimize!=0:
        raise ValueError('SGLANG_BUFFER_INSTALL_PYTHON_ABI_UNSUPPORTED')
    raw=_dependency(Path(root)/'owned_a/assets/sglang_reuse_a_buffer_uvicorn_sources.json',CATALOG_SHA256)
    catalog=json.loads(raw)
    try:dist=importlib.metadata.distribution('uvicorn')
    except importlib.metadata.PackageNotFoundError:
        raise ValueError('SGLANG_BUFFER_INSTALL_DISTRIBUTION_UNOBSERVED') from None
    paths={name:Path(dist.locate_file(name.replace('.','/')+'.py')) for name in TARGETS}
    if any(not p.is_absolute() or '..' in p.parts for p in paths.values()):
        raise ValueError('SGLANG_BUFFER_INSTALL_SOURCE_PATH_INVALID')
    matches=[]
    for profile in catalog['profiles']:
        originals={}
        try:
            for name,path in paths.items():
                pin=profile['sources'][name];value=_dependency(path,pin['sha256'])
                if len(value)!=pin['bytes']:raise ValueError
                originals[name]=value
        except (OSError,ValueError):continue
        matches.append((profile,originals))
    if len(matches)!=1 or dist.version!=matches[0][0]['uvicorn_profile']:
        raise ValueError('SGLANG_BUFFER_INSTALL_SOURCE_PROFILE_UNMATCHED')
    profile,originals=matches[0]
    return dict(schema='guard-sglang-installed-buffer-source-probe/1',
        source_originals=originals,source_filenames={n:str(p) for n,p in paths.items()},catalog_original=raw,
        metadata=dict(distribution_version=dist.version,source_profile=profile['uvicorn_profile'],
            catalog_sha256=CATALOG_SHA256,sources={n:dict(sha256=sha256_hex(v),bytes=len(v),
                filename_sha256=sha256_hex(str(paths[n]).encode())) for n,v in originals.items()},
            imported_protocol_verified=False,engine_imported=False,producer_authenticated=False))


def configure_selected_buffer(base,*,root,spec,private_key,helper,request_context,native_membership,slot):
    from .sglang_reuse_a_input_path_sensor import SglangReuseANativeMembershipCohort
    from .sglang_reuse_a_buffer_loader import configure_buffer_loader
    keys={'schema','check_id','receipt','asset_metadata'}
    if (type(spec) is not dict or set(spec)!=keys or spec['schema']!='guard-sglang-buffer-input-install/1'
            or spec['check_id']!='LIF-04' or slot!='req08'
            or type(native_membership) is not SglangReuseANativeMembershipCohort
            or helper._BASE is not base):
        raise ValueError('SGLANG_BUFFER_INPUT_INSTALL_SCOPE_INVALID')
    # Freeze the protected recipe before creating a delayed loader closure.
    spec=json.loads(canonical_json(spec));receipt=spec['receipt']
    scopes={name:member.scope for name,member in native_membership.members.items()}
    validate_buffer_metadata(receipt,scopes)
    session,_,digest=decode_key(private_key)
    if session!=receipt['input_session'] or digest!=receipt['private_key_sha256']:
        raise ValueError('SGLANG_BUFFER_INPUT_INSTALL_SESSION_UNMATCHED')
    input_settings='input-path-req08-settings.json'
    input_config=canonical_json(dict(schema='guard-native-lifecycle-settings/1',session=session,
        output_dir='/guard-lifecycle/data/'+session,control_path='/guard-lifecycle/data/'+session+'/SEALED'))
    assets=spec['asset_metadata'];required={input_settings,
        'owned_a/sglang_reuse_a_buffer_install.py','owned_a/sglang_reuse_a_buffer_loader.py',
        'owned_a/sglang_reuse_a_buffer_sensor.py','owned_a/sglang_reuse_a_buffer_sources.py',
        'owned_a/sglang_reuse_a_buffer_session.py','owned_a/guard_immutable_stream_metrics.py',
        'owned_a/assets/sglang_reuse_a_buffer_uvicorn_sources.json'}
    if (type(assets) is not dict or not required<=set(assets) or len(assets)>128
            or set(assets)!=set(receipt['assets'])|{'owned_a/sglang_reuse_a_buffer_install.py','owned_a/sglang_reuse_a_buffer_loader.py',input_settings}
            or any(assets.get(n)!=meta for n,meta in receipt['assets'].items())):
        raise ValueError('SGLANG_BUFFER_INPUT_INSTALL_ASSET_SET_INVALID')
    for name,meta in assets.items():
        path=PurePosixPath(name)
        if (type(name) is not str or path.is_absolute() or '..' in path.parts or '\\' in name or path.as_posix()!=name
                or type(meta) is not dict or set(meta)!={'sha256','bytes'} or not _hash(meta['sha256'])
                or type(meta['bytes']) is not int or not 0<meta['bytes']<=262144
                or len(helper._dependency(Path(root)/name,meta['sha256']))!=meta['bytes']):
            raise ValueError('SGLANG_BUFFER_INPUT_INSTALL_ASSET_UNVERIFIED')
    if assets[input_settings]!=dict(bytes=len(input_config),sha256=sha256_hex(input_config)):
        raise ValueError('SGLANG_BUFFER_INPUT_INSTALL_INPUT_SETTINGS_UNMATCHED')
    settings=Path(root)/('buffer-'+receipt['session']+'.json')
    raw=helper._dependency(settings,receipt['config_sha256']);mode=settings.stat(follow_symlinks=False)
    if (not stat.S_ISREG(mode.st_mode) or mode.st_uid!=os.geteuid() or stat.S_IMODE(mode.st_mode)!=0o600
            or json.loads(raw)!=receipt['config']):
        raise ValueError('SGLANG_BUFFER_INPUT_INSTALL_SETTINGS_UNVERIFIED')
    probe=probe_installed_buffer_sources(root)
    metrics_path=Path(root)/'owned_a/guard_immutable_stream_metrics.py'
    metrics=__import__('types').ModuleType('_guard_sglang_buffer_private_metrics')
    metrics.__file__=str(metrics_path)
    data=helper._dependency(metrics_path,assets['owned_a/guard_immutable_stream_metrics.py']['sha256'])
    exec(compile(data,str(metrics_path),'exec',dont_inherit=True,optimize=0),vars(metrics))
    return configure_buffer_loader(base,receipt=receipt,scopes=scopes,private_key=private_key,
        source_originals=probe['source_originals'],source_filenames=probe['source_filenames'],
        catalog_original=probe['catalog_original'],metrics_module=metrics,request_context=request_context,fields=helper._fields)
