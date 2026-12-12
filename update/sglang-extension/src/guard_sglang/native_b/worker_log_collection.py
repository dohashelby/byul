"""Concrete stdlib private-store readout over the existing B session reader.

No engine import, process control, GPU call, permission change or file write.
Main supplies independent source/target/transport observations; generated pins
are expected assets, never invented measurements of the installed worker.
"""
import base64
from copy import deepcopy
from guard.models import canonical_json,sha256_hex
from . import parser_evidence,supply,worker_error_log_observation as observer,worker_log_session
from .config_replay import _original
from .recording import _hash

MAX_CAPTURE_BYTES=1048576
SCHEMA='guard-sglang-worker-log-readout/1'


def worker_log_collection_contract(*,config_raw,config_sha256,directory):
    if (type(config_raw) is not bytes or not 0<len(config_raw)<=16384
            or not _hash(config_sha256) or sha256_hex(config_raw)!=config_sha256):
        raise ValueError('SGLANG_WORKER_LOG_COLLECTION_CONFIG_UNVERIFIED')
    config=parser_evidence._json(config_raw);observer.validate_input(config)
    template={k:v for k,v in config.items() if k not in ('expected_context','logging_source_sha256','logging_source_bytes')}
    template['schema']='guard-sglang-worker-error-log-template/1'
    recipe=worker_log_session.worker_log_session_contract(template,directory=directory)
    assets={**recipe['assets'],'guard_lifecycle_base.py':supply.lifecycle_base()}
    encoded={name:base64.b64encode(body).decode('ascii') for name,body in assets.items()}
    pins={name:sha256_hex(body) for name,body in assets.items()}
    source=("import base64,hashlib,json,types\n"
        f"encoded={encoded!r}\npins={pins!r}\n"
        "sources={name:base64.b64decode(value,validate=True) for name,value in encoded.items()}\n"
        "if any(hashlib.sha256(value).hexdigest()!=pins[name] for name,value in sources.items()):\n"
        " raise ValueError('SGLANG_WORKER_LOG_COLLECTION_ASSET_UNVERIFIED')\n"
        "modules={}\n"
        "for name,value in sources.items():\n"
        " module=types.ModuleType('_guard_sglang_worker_log_read_'+name[:-3])\n"
        " module.__file__='<'+module.__name__+'>'\n"
        " exec(compile(value,module.__file__,'exec',dont_inherit=True,optimize=0),vars(module))\n"
        " modules[name]=module\n"
        f"config=json.loads({config_raw.decode('utf8')!r})\n"
        "base=modules['guard_lifecycle_base.py']\n"
        f"packet=modules['worker_log_session_observation.py'].collect_worker_log_store(config,directory={directory!r},\n"
        " observer_module=modules['worker_error_log_observation.py'],observer_source=sources['worker_error_log_observation.py'],\n"
        " files_module=modules['startup_exit_observation.py'],files_source=sources['startup_exit_observation.py'],\n"
        " code_digest=base.code_digest,context_reader=base._context)\n"
        "print(json.dumps(packet,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False))\n")
    compile(source,'selected-worker-log-readout','exec')
    return {'schema':SCHEMA,'config_sha256':config_sha256,'directory':directory,
        'directory_sha256':recipe['directory_sha256'],'reader_source':source,
        'reader_source_sha256':sha256_hex(source.encode()),'reader_arguments':['-I','-B','-'],
        'reader_input':'utf8_source_on_stdin','stdout_byte_limit':MAX_CAPTURE_BYTES,
        'expected_session_asset_sha256':recipe['asset_sha256'],'embedded_helper_sha256':pins,
        'source_target_transport_before_after_required':True,
        'writer_need_not_still_be_alive':True,'historical_export_does_not_authenticate_writer':True,
        'producer_authenticated':False,'resource_reclamation_verified':False,'whole_check_verified':False}


def project_worker_log_collection(*,config_raw,config_sha256,directory,capture_raw,capture_sha256,
        reader_source_sha256,returncode,envelope_inputs):
    recipe=worker_log_collection_contract(config_raw=config_raw,config_sha256=config_sha256,directory=directory)
    fields={'source_before_sha256','source_after_sha256','binding_before_sha256','binding_after_sha256',
        'transport_report','data_origin'}
    if (reader_source_sha256!=recipe['reader_source_sha256'] or type(returncode) is not int
            or type(capture_raw) is not bytes or len(capture_raw)>MAX_CAPTURE_BYTES
            or not _hash(capture_sha256) or sha256_hex(capture_raw)!=capture_sha256
            or type(envelope_inputs) is not dict or set(envelope_inputs)!=fields):
        raise ValueError('SGLANG_WORKER_LOG_COLLECTION_CAPTURE_UNVERIFIED')
    originals={'config_raw':config_raw,'capture_raw':capture_raw}
    base={'schema':'guard-sglang-worker-log-readout-review/1','reader_source_sha256':reader_source_sha256,
        'config_sha256':config_sha256,'capture_sha256':capture_sha256,'returncode':returncode,
        'originals':originals,'worker_log_session_bundle':None,'collection_review':None,
        'collector_and_writer_different_contexts_observed':False,
        'reader_exit_is_native_worker_failure':False,'producer_authenticated':False,
        'resource_reclamation_verified':False,'whole_check_verified':False}
    # Preserve even empty stdout for transport failure. It is not a synthetic
    # worker failure, empty valid manifest, or an alternate success packet.
    if returncode!=0:
        base.update(missing=['worker_log_collection_reader_exit_unconfirmed'],collection_usable=False)
        return base
    packet=_original(capture_raw,capture_sha256,MAX_CAPTURE_BYTES)
    config=parser_evidence._json(config_raw)
    envelope={**deepcopy(envelope_inputs),'input_sha256':config_sha256,'packet':packet}
    reviewed=worker_log_session.project_worker_log_session(envelope,config=config,directory=directory)
    missing=sorted(set(reviewed['private_collection_missing'])|set(reviewed['log_review']['missing']))
    contexts=[packet[k] for k in ('collector_before','collector_after')]
    different=bool(all(observer.context(c) for c in contexts) and contexts[0]==contexts[1]
        and contexts[0]!=config['expected_context'] and not reviewed['private_collection_missing'])
    base.update(worker_log_session_bundle={'config':config,'directory':directory,'envelope':envelope},
        collection_review=reviewed,missing=missing,collection_usable=not missing,
        collector_and_writer_different_contexts_observed=different)
    return base
