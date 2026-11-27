"""Connect only supported ordinary product executions to an existing owned deployment."""

from datetime import timedelta
from pathlib import Path

from guard.models import canonical_json, utcnow
import sequential63 as seq
import stock_capture as stock
from owned_termination_update import run_owned_update, sha


NORMAL = frozenset({'OBS-02', 'PLT-02', 'PLT-06', 'OBS-04', 'REQ-20', 'REQ-09', 'REQ-10', 'REQ-07'})


def bound_inputs(meta, namespace, engine, probe, context, *, version, gpu, driver):
    env = stock.inputs.environment(meta, inventory=stock.MODEL_INVENTORY, gpu_model=gpu, driver=driver,
                                   observed_engine_version=version, external_platform='Linux x86_64')
    env = env.model_copy(update={'runtime':env.runtime.model_copy(update={'tp_size':1,'pp_size':1,'dp_size':1})}).seal()
    target = stock.inputs.target(env, meta, namespace, engine, probe, context=context, observed_engine_version=version)
    if target['lab'] or target['kubernetes']['engine']['pod_uid'] != engine['metadata']['uid']:
        raise ValueError('owned group product target identity mismatch')
    chat_template = target['comparison_config']['launch']['chat_template'] if 'chat_template' in meta else None
    target['engine']['command'] = list(meta['launch']['command'])
    target['comparison_config']['launch'] = {'argv': list(meta['launch']['argv']),
          'max_model_len':meta['max_model_len'], 'offline_env': stock.OFFLINE_ENV.copy()}
    if chat_template is not None:
        target['comparison_config']['launch']['chat_template'] = chat_template
    return env, target


def run_normal(check, root, side, pack, env, target, *, policy=None):
    if check not in NORMAL:
        raise ValueError('only the reviewed bounded ordinary product scope is enabled')
    result = {'version':env.engine.version,'pod_uid':target['kubernetes']['engine']['pod_uid'],
              'probe_pod_uid':target['kubernetes']['probe']['pod_uid'],'image_id':target['kubernetes']['engine']['image_id'],
              'checked_utc':utcnow().isoformat(), 'original_composite_check_full_scope_verified':False}
    own = root / f'product-{check.lower()}'
    export = own / 'export'
    export.mkdir(mode=0o700, parents=True)
    try:
        if policy is None:
            policy = seq.policy(pack, utcnow()+timedelta(minutes=8), requested=[check])
        stock.save(export,'declared-policy.json',policy.model_dump(mode='json'))
        if check in ('REQ-20',):
            target = {**target, 'startup_log_prefix':stock.capture_startup_log_prefix(target,env)}
        env_path = stock.save(export,'environment.json',env.model_dump(mode='json'))
        target_path = stock.save(export,'target.json',target)
        option = 'req07_normal_only' if check == 'REQ-07' else stock.NORMAL_CHECKS[check]
        run_owned_update(own, export, side, pack, env_path, target_path, result,
            check_id=check, options={option:True}, counterpart_root=root.parent)
    except (ValueError,OSError,RuntimeError,TypeError,KeyError) as error:
        result['product_attempt_error'] = {'type':type(error).__name__,'message':stock.diagnostic(error)}
    result['export_scope'] = str(own.relative_to(root))
    stock.save(export,'live-result.json',result)
    return result


def declared_rank_prerequisites(check, pack, update, policy, *, env, target):
    files = {
        'OBS-02': ('kubernetes_observation_composite.py','kubernetes_normal_serving_readiness.py'),
        'PLT-12': ('kubernetes_credential_copy.py','credential_copy_contract.py'),
        'PLT-08': ('passive_api_hop.py',),
        'LIF-07': ('kubernetes_initialization.py',),
    }
    sources = {name:sha((update/'src/guard/executors'/name).read_bytes()) for name in files[check]}
    result = {'check':check,'revision':pack.checks[check].revision,'policy_status':policy.status.value,
              'policy_current_utc':policy.valid_from <= utcnow() <= policy.valid_until,
              'current_environment_ref':env.ref().model_dump(mode='json'),
              'ordinary_target_sha256':sha(canonical_json(target)), 'checked_executor_source_sha256':sources}
    if check=='OBS-02':
        result.update(required_ranks=[int(v) for v in policy.values[check]['profiler_required_ranks']],
            identity_target=None,identity_prepared=None,profiler_target=None,profiler_prepared=None,
            note='The original composite verifies two different target/Pod generations, separate eligible prepared sessions, their environment and current-policy pins, and both declared ranks. This live group has one engine generation and one GPU.')
    elif check=='PLT-12':
        from guard.executors import credential_copy_contract as contract
        result.update(record_schema=contract.RECORD_SCHEMA,required_record_fields=sorted(contract.RECORD_FIELDS),
            manual_files_supply=['owned file inventory','chosen action','time and observed filesystem treatment'],
            actual_product_record_accepted=False,
            missing=['current paired approved treatment policy tied to the selected copy inventory','bound runtime record producer and session',
                     'product issuer/reuse/actor evidence'],
            note='The file-only receipt is a manual observation. The original snapshot requires its own target, policy and runtime record bindings.')
    elif check=='PLT-08':
        from guard.executors import passive_api_hop
        try:
            passive_api_hop.validate_target(target,env)
        except ValueError as error:
            target_check = stock.diagnostic(error)
        else:
            target_check = 'OWNED_TARGET_CONTRACT_VALID'
        result.update(owned_transport_preflight=target_check,declared_plaintext_forbidden=policy.values[check]['plaintext_forbidden'],
            original_product_executed=False,
            missing=['two-sided prebound allowed-check scope','same attempt completed PLT-01 authenticated API-hop artifact and its exact target binding'])
    else:
        values = policy.values[check]
        result.update(declared_phase=values['init_phase'],required_ranks=[int(v) for v in values['init_expected_ranks']],
            observed_scope='ordinary one-GPU startup and Ready',original_product_executed=False,
            missing=['original rank 1','original partial-failure prepared initialization scenario and native session'])
    return result
