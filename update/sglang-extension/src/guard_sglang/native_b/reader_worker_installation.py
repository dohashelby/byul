"""Existing per-worker runtime config/public receipt/current POL -> fixed recipe."""
from copy import deepcopy
from importlib.resources import files
from guard.models import canonical_json,sha256_hex
from . import supply,reader_trials,loaded_dependencies_observation as dependency,reader_worker_install_observation as worker
from .recording import _hash

ASSETS={'guard_reader_worker.py':('reader_worker.py',worker.WORKER_SOURCE),
        'guard_reader_status.py':('reader_worker_status.py',worker.STATUS_SOURCE),
        'guard_reader_trials.py':('reader_trials.py','36572218870ea26a718cd5211a1e2552a34b187f1da04b2a0990980523c18f0d'),
        'guard_loaded_dependencies.py':('loaded_dependencies_observation.py',worker.DEPENDENCY_SOURCE)}


def prepare_worker_header_installation(runtime_config,*,header_receipt,environment_ref,expected_extension_sha256,
        expected_package_version,supply_allowed_readers,policy_values_sha256):
    dependency.dependencies(runtime_config);supply.validate_supply_receipt(header_receipt);c=runtime_config['artifact_config']
    source=supply.release(c['version'])['sources']['sglang/srt/model_executor/model_runner.py']['sha256']
    if source!=worker.MODEL_SOURCES.get(c['version']):raise ValueError('SGLANG_READER_INSTALL_MODEL_SOURCE_CHANGED')
    if (header_receipt['slot']!='sup12' or header_receipt['version']!=c['version']
            or type(environment_ref) is not dict or environment_ref.get('sha256')!=c['environment_sha256']
            or not _hash(policy_values_sha256) or policy_values_sha256!=sha256_hex(canonical_json({'supply_allowed_readers':supply_allowed_readers}))):
        raise ValueError('SGLANG_READER_INSTALL_SELECTION_UNVERIFIED')
    header=reader_trials.prepare_trial_input(version=c['version'],session=header_receipt['session'],environment_ref=environment_ref,
        target_sha256=c['target_sha256'],binding_sha256=c['binding_sha256'],attempt_sha256=c['attempt_sha256'],
        extension_sha256=expected_extension_sha256,package_version=expected_package_version,
        supply_allowed_readers=supply_allowed_readers,input_kind=c['input_kind'])
    return {'schema':'guard-sglang-worker-reader-installation-input/1','header_config':header,
        'runtime_config_sha256':sha256_hex(dependency.canonical(runtime_config)),
        'policy_values_sha256':policy_values_sha256,'expected_model_source_sha256':worker.MODEL_SOURCES[c['version']]}


def worker_header_installation_recipe(config):
    fields={'schema','header_config','runtime_config_sha256','policy_values_sha256','expected_model_source_sha256'}
    if type(config) is not dict or set(config)!=fields or config['schema']!='guard-sglang-worker-reader-installation-input/1':
        raise ValueError('SGLANG_READER_INSTALL_INPUT_UNVERIFIED')
    reader_trials.validate_input(config['header_config']);assets={};pins={}
    c=config['header_config']
    if (not _hash(config['runtime_config_sha256']) or config['expected_model_source_sha256']!=worker.MODEL_SOURCES[c['version']]
            or config['policy_values_sha256']!=sha256_hex(canonical_json({'supply_allowed_readers':c['supply_allowed_readers']}))):
        raise ValueError('SGLANG_READER_INSTALL_SCOPE_OR_POLICY_UNVERIFIED')
    for name,(filename,pin) in ASSETS.items():
        raw=files(__package__).joinpath(filename).read_bytes()
        if sha256_hex(raw)!=pin:raise ValueError('SGLANG_READER_INSTALL_ASSET_CHANGED')
        assets[name]=raw;pins[name]=pin
    installer=files(__package__).joinpath('reader_worker_install_observation.py').read_bytes()
    assets['guard_reader_installer.py']=installer;pins['guard_reader_installer.py']=sha256_hex(installer)
    return {'schema':'guard-sglang-worker-reader-installation-recipe/1','input':deepcopy(config),
        'input_sha256':sha256_hex(worker.canonical(config)),'assets':assets,'asset_sha256':pins,
        'factory':'install_current_worker_header','slot':'supconsumption','inside_current_worker_required':True,
        'existing_base_and_sensor_required':['e537d1d1b19813f171aa30b9344c1dbb49139eed3dea60bfa6dc71744d0d4f39',
            'c1ba1192c943ebdf9aa6af20b7c9a3acfe1c3a36f3c950d3a2c9b918b5db7004'],
        'helper_installed':False,'source_or_policy_origin_authenticated':False,'whole_check_verified':False}


def worker_header_existing_sensor_recipe(config,*,sensor_source,sensor_source_sha256):
    """Keep the active sensor unchanged; mount its old pure receipt validator.

    The original header sink uses only load_body_receipt from that module.
    Its full-byte/code gate stays unchanged. The independently selected live
    sensor is still installed by Main with its original A/body/source gates;
    this legacy module is NEVER installed as an engine observer.
    """
    import ast
    legacy='c1ba1192c943ebdf9aa6af20b7c9a3acfe1c3a36f3c950d3a2c9b918b5db7004'
    reviewed=('30924db58a4e06c13911d4ee4fc5fc1099041d0bd881e2e698f704dbd81b9fe4',legacy)
    if (type(sensor_source) is not bytes or not 0<len(sensor_source)<=2097152
            or not _hash(sensor_source_sha256) or sensor_source_sha256 not in reviewed
            or sha256_hex(sensor_source)!=sensor_source_sha256):
        raise ValueError('SGLANG_READER_SENSOR_COMPATIBILITY_SOURCE_UNVERIFIED')
    validator=files(__package__).joinpath('assets','sglang_reader_body_validator_c1ba1192c943.py.txt').read_bytes()
    if sha256_hex(validator)!=legacy:raise ValueError('SGLANG_READER_SENSOR_VALIDATOR_CHANGED')
    def body(source):
        tree=ast.parse(source)
        selected=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='sglang_reuse_b_load_body_receipt']
        if len(selected)!=1:raise ValueError('SGLANG_READER_SENSOR_COMPATIBILITY_BODY_UNVERIFIED')
        return ast.dump(selected[0],include_attributes=False)
    if body(sensor_source)!=body(validator):
        raise ValueError('SGLANG_READER_SENSOR_COMPATIBILITY_BODY_UNVERIFIED')
    recipe=worker_header_installation_recipe(config)
    name='guard_reader_body_receipt_validator.py'
    return {**recipe,'schema':'guard-sglang-worker-reader-existing-sensor-recipe/1',
        'assets':{**recipe['assets'],name:validator},'asset_sha256':{**recipe['asset_sha256'],name:legacy},
        'declared_active_sensor_source_sha256':sensor_source_sha256,
        'receipt_validator_source_sha256':legacy,'receipt_validator_asset':name,
        'existing_base_and_sensor_required':[supply.BASE_SHA256,sensor_source_sha256],
        'factory_sensor_module_argument_is_validator_only':True,
        'active_sensor_replaced_or_reconfigured':False,'installed_live_sensor_authenticated':False,
        'call_contract':'Load the pinned validator as a separate private stdlib module; pass it only as '
            'sensor_module to install_current_worker_header. Pass returned sensor_kwargs to the existing '
            'ACTUAL active sensor install. Never call validator.configure/install or substitute it for that sensor.'}
