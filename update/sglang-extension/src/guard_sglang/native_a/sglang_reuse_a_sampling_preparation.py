"""Explicit worker sampling source recipe; no installation or engine import."""
from pathlib import Path
from guard.adapters.vllm_file_read_sensor import dependency
from guard.models import sha256_hex
from .sglang_reuse_a_input_preparation import validate_session,input_source_bundle
from .sglang_reuse_a_sampling_worker import CATALOG_SHA256,sampling_source_release
from .sglang_reuse_a_sampling_binding import CATALOG_SHA256 as BINDING_CATALOG_SHA256,binding_source_release
from .sglang_reuse_a_sampling_processing import CATALOG_SHA256 as PROCESSING_CATALOG_SHA256,processing_source_release
from .sglang_reuse_a_token_transfer import CATALOG_SHA256 as TRANSFER_CATALOG_SHA256,transfer_source_release
from .sglang_reuse_a_token_forward import CATALOG_SHA256 as FORWARD_CATALOG_SHA256,forward_source_release


def sampling_worker_bootstrap(prepared,*,tool_id):
    validate_session(prepared)
    scopes=prepared.get('cohort_selection_scopes')
    if (prepared['slot'] not in {'req08','sup08'} or type(scopes) is not dict
            or type(tool_id) is not int or tool_id not in {3,4}):
        raise ValueError('SGLANG_SAMPLING_BOOTSTRAP_SELECTION_REQUIRED')
    root=Path(__file__).parent;assets=input_source_bundle()
    assets['owned_a/sglang_reuse_a_sampling_worker.py']=dependency(root/'sglang_reuse_a_sampling_worker.py',None)
    assets['owned_a/assets/sglang_reuse_a_sampling_worker_sources.json']=dependency(
        root/'assets/sglang_reuse_a_sampling_worker_sources.json',CATALOG_SHA256)
    for name in ('sglang_reuse_a_sampling_binding.py','sglang_reuse_a_sampling_session.py','sglang_reuse_a_sampling_loader.py',
                 'sglang_reuse_a_sampling_frontend.py','sglang_reuse_a_sampling_processing.py','sglang_reuse_a_token_witness.py','sglang_reuse_a_token_transfer.py','sglang_reuse_a_token_forward.py','sglang_reuse_a_sampling_info_return.py','sglang_reuse_a_sampling_minimum_return.py','sglang_reuse_a_sampling_minimum_apply.py','sglang_reuse_a_sampling_error_site.py','sglang_reuse_a_sampling_auxiliary.py','sglang_reuse_a_sampling_stop.py','sglang_reuse_a_sampling_seed.py'):
        assets['owned_a/'+name]=dependency(root/name,None)
    assets['owned_a/assets/sglang_reuse_a_sampling_binding_sources.json']=dependency(
        root/'assets/sglang_reuse_a_sampling_binding_sources.json',BINDING_CATALOG_SHA256)
    assets['owned_a/assets/sglang_reuse_a_sampling_processing_sources.json']=dependency(
        root/'assets/sglang_reuse_a_sampling_processing_sources.json',PROCESSING_CATALOG_SHA256)
    assets['owned_a/assets/sglang_reuse_a_token_transfer_sources.json']=dependency(
        root/'assets/sglang_reuse_a_token_transfer_sources.json',TRANSFER_CATALOG_SHA256)
    assets['owned_a/assets/sglang_reuse_a_token_forward_sources.json']=dependency(
        root/'assets/sglang_reuse_a_token_forward_sources.json',FORWARD_CATALOG_SHA256)
    release=sampling_source_release(prepared['version'])
    return {'schema':'guard-sglang-sampling-worker-bootstrap/1','version':prepared['version'],
        'input_session':prepared['session'],'scopes':scopes,'tool_id':tool_id,
        'assets':assets,'asset_metadata':{name:{'sha256':sha256_hex(raw),'bytes':len(raw)} for name,raw in assets.items()},
        'required_installed_sources':release['points'],
        'required_binding_sources':binding_source_release(prepared['version'])['modules'],
        'required_processing_source':processing_source_release(prepared['version']),
        'required_transfer_sources':transfer_source_release(prepared['version']),
        'required_forward_source':forward_source_release(prepared['version']),
        'module':'owned_a.sglang_reuse_a_sampling_worker','prepare':'prepare_sampling_site',
        'monitor':'SglangReuseASamplingCallMonitor','source_digest_helper':'existing immutable private base.code_digest',
        'session_module':'owned_a.sglang_reuse_a_sampling_session','session_class':'SglangReuseASamplingSession',
        'binding_provider':'owned_a.sglang_reuse_a_sampling_binding.SglangReuseASamplingBindingProvider',
        'loader_contract':'After exact current source load, pass original classmethod.__func__ / _prepare function; never invoke it to set up the monitor.',
        'binding_contract':'Exact actual ScheduleBatch row -> same private membership witness and native request HMAC; source-qualified current worker context. Main does not deserialize row authority from JSON.',
        'emit_contract':'Dedicated source-bound bounded sealed metadata sink, same PLAN/attempt/target/current worker; sampling scalars and opaque object references only. Minimum _apply records existing where/add CALL/C_RETURN and native Python RETURN, no mask/logits values. The separate STOP_COMPARE schema preserves only same-Req requested-stop HMAC and an already-computed tail comparison bool, never tail/output/token values. Never append unsupported events into an old parser.',
        'lifecycle':'Reserve only selected vacant tool_id. Local CALL/PY_RETURN on original SamplingBatchInfo/minimum-prepare code and one separately fixed-source minimum _apply code. One finite Req._check_str_based_finish local INSTRUCTION observer reads the reviewed comparison position or exact empty-list guard false edge; these remain separate boundaries. Three existing generic processing/staging/forward callbacks retain bound3; no arbitrary fourth generic hook, new slot or global events. close clears own local events/callbacks before freeing slot; inherited child closes copied slot and needs its own bootstrap.',
        'argument_qualification':'CALL observes actual host scalar-list argument; C_RETURN proves callable return. Bound native parent PY_RETURN identifies the exact resulting SamplingBatchInfo and four original tensor references. Same sampler reference snapshots remain provenance, not materialized numeric values, H2D/GPU completion or resource return.',
        'seed_helper_contract':'At most3 original sampler helper bodies use local PY_START/PY_RETURN in the same tool. Exact fixed source parent CALL position, same live forward info and private Req rows precede argument inspection. Entry observes only None/opaque seed reference; return ignores the tensor result. Known source body/constructor generation and reference are joined. Compiled paths without supported original Python entry stay unobserved. SEED_DISPATCH observes only actual selected export at at most3 separately fixed parent CALL codes, not arguments, helper entry, wrapper source or device effects. Its independent256 metadata bound cannot exhaust the helper event budget. No global PY_UNWIND event is enabled; missing returns remain incomplete and private metadata is bounded.',
        'remaining_owned':['Current checked-loader bootstrap callback integration and whole REQ10 normalized frontend/worker/policy scenario/judge.'],
        'installed':False,'producer_authenticated':False,'device_execution_verified':False,'whole_scope_complete':False}


def prepare_sampling_session(prepared,*,tool_id,session=None):
    import uuid,re
    from guard.models import canonical_json
    recipe=sampling_worker_bootstrap(prepared,tool_id=tool_id)
    session=uuid.uuid4().hex if session is None else session
    if (type(session) is not str or re.fullmatch('[0-9a-f]{32}',session) is None
            or session==prepared['session']):raise ValueError('SGLANG_SAMPLING_PREPARED_SESSION_INVALID')
    settings='sampling-host-'+session+'.json'
    config=dict(schema='guard-native-lifecycle-settings/1',session=session,
        output_dir='/guard-lifecycle/data/'+session,control_path='/guard-lifecycle/data/'+session+'/SEALED')
    assets=dict(recipe['assets']);assets[settings]=canonical_json(config)
    receipt=dict(schema='guard-sglang-sampling-session-receipt/1',version=prepared['version'],session=session,
        input_session=prepared['session'],cohort_sha256=sha256_hex(canonical_json(prepared['cohort_selection_scopes'])),
        tool_id=tool_id,settings_name=settings,config=config,config_sha256=sha256_hex(assets[settings]),
        assets={name:dict(sha256=sha256_hex(raw),bytes=len(raw)) for name,raw in assets.items()},
        private_directory_mode='0700',recording_mode='0600',settings_mode='0600',
        producer_authenticated=False,installed=False,whole_scope_complete=False)
    return assets,receipt


def validate_sampling_session(receipt,prepared):
    if type(receipt) is not dict:raise ValueError('SGLANG_SAMPLING_SESSION_RECEIPT_INVALID')
    try:
        assets,expected=prepare_sampling_session(prepared,tool_id=receipt['tool_id'],session=receipt['session'])
        if receipt!=expected:raise ValueError()
        return assets
    except (KeyError,ValueError,TypeError):
        raise ValueError('SGLANG_SAMPLING_SESSION_RECEIPT_INVALID') from None


def sampling_install_spec(receipt,prepared,*,source_receipt_sha256):
    from .sglang_reuse_a_send_wait import _hash
    validate_sampling_session(receipt,prepared)
    if not _hash(source_receipt_sha256):raise ValueError('SGLANG_SAMPLING_BOOTSTRAP_SOURCE_RECEIPT_REQUIRED')
    names={'owned_a/'+name for name in ('sglang_reuse_a_sampling_worker.py','sglang_reuse_a_sampling_binding.py',
        'sglang_reuse_a_sampling_session.py','sglang_reuse_a_sampling_loader.py','sglang_reuse_a_sampling_frontend.py',
        'sglang_reuse_a_sampling_processing.py','sglang_reuse_a_token_witness.py','sglang_reuse_a_token_transfer.py','sglang_reuse_a_token_forward.py','sglang_reuse_a_sampling_info_return.py','sglang_reuse_a_sampling_minimum_return.py','sglang_reuse_a_sampling_minimum_apply.py','sglang_reuse_a_sampling_error_site.py','sglang_reuse_a_sampling_auxiliary.py','sglang_reuse_a_sampling_stop.py','sglang_reuse_a_sampling_seed.py')}
    names|={'owned_a/assets/'+name for name in ('sglang_reuse_a_sampling_worker_sources.json','sglang_reuse_a_sampling_binding_sources.json',
        'sglang_reuse_a_sampling_processing_sources.json','sglang_reuse_a_token_transfer_sources.json','sglang_reuse_a_token_forward_sources.json')}
    return dict(session=receipt['session'],input_session=receipt['input_session'],cohort_sha256=receipt['cohort_sha256'],
        tool_id=receipt['tool_id'],config=receipt['config'],config_sha256=receipt['config_sha256'],
        source_receipt_sha256=source_receipt_sha256,asset_metadata={name:receipt['assets'][name] for name in sorted(names)})
