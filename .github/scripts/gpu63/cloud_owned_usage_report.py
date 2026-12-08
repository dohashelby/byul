"""Run one bounded check on an uninstrumented owned stock Pod."""

import hashlib
import json
import os
from datetime import timedelta
from pathlib import Path
import signal
import uuid

from guard.executors.kubernetes_usage_report import _USAGE_SOURCE_FILES
from guard.models import canonical_json, load_pack, utcnow
from guard.runtime.kubernetes_http import ENGINE_CALLBACK_PROFILE, KubernetesBindingError, KubernetesHTTP
from owned_rank_product_scope import bound_inputs, run_normal
import sequential63 as seq
import stock_capture as stock


def source_receipt(env, target):
    profile = stock.usage_report_profile(env)
    if not profile:
        return {'status': 'release_source_profile_unavailable'}
    expected = profile['file_sha256']
    if expected.keys() != set(_USAGE_SOURCE_FILES):
        raise ValueError('OBS04_STOCK_SOURCE_PROFILE_FILES_CHANGED')
    result = {'source_root': profile['source_root'],
              'source_profile_sha256': hashlib.sha256(canonical_json(profile)).hexdigest()}
    try:
        transport = KubernetesHTTP(target, env, profile=ENGINE_CALLBACK_PROFILE, duration=30)
        requests = [{'root': 0, 'relative': name} for name in _USAGE_SOURCE_FILES]
        rows = transport.engine_supply_hashes([profile['source_root']], requests)
        if [(row.get('root'), row.get('relative')) for row in rows] != [(0, n) for n in _USAGE_SOURCE_FILES]:
            raise ValueError('OBS04_STOCK_SOURCE_ROWS_UNVERIFIED')
    except (KubernetesBindingError, OSError, ValueError) as error:
        return {**result, 'status': 'source_read_unavailable', 'reason': stock.diagnostic(error),
                'expected_file_sha256': expected}
    result['files'] = [{
        'relative': row['relative'], 'state': row['state'], 'observed_sha256': row.get('sha256'),
        'expected_sha256': expected[row['relative']], 'size_bytes': row.get('size'),
        'match': (row.get('sha256') == expected[row['relative']]) if row['state'] == 'hashed' else None,
    } for row in rows]
    result['status'] = 'all_pins_match' if all(row['match'] for row in result['files']) else 'source_pins_unverified'
    return result


def _incomplete_reason(result):
    if result.get('incomplete_reason'):
        return result['incomplete_reason']
    if result.get('same_generation_before_after') is not True or result.get('launch_argv_matches_target') is not True:
        return 'STOCK_GENERATION_UNVERIFIED'
    if result.get('cleanup') != {result['run']: 'owned_namespace_removed'}:
        return 'STOCK_NAMESPACE_CLEANUP_UNVERIFIED'
    if result['check'] == 'PLT-07':
        supplemental = result.get('supplemental') or {}
        reads = supplemental.get('observations') or []
        if (supplemental.get('same_endpoint_generation') is not True or supplemental.get('agent_transport_cleanup_errors') != []
                or len(reads) != 2 or not all(row.get('owner_stable') is True and 'agent_policy_status' in row for row in reads)):
            return 'STOCK_ENDPOINT_OBSERVATION_INCOMPLETE'
    else:
        source = result.get('source') or {}
        verified = source.get('pin_matches') is True if result['check'] == 'REQ-07' else source.get('status') == 'all_pins_match'
        if not verified:
            return 'STOCK_SOURCE_UNVERIFIED'
        product = result.get('product') or {}
        if (product.get('product_verification') or {}).get('execution') != 'COMPLETED':
            return 'STOCK_PRODUCT_COLLECTION_INCOMPLETE'
    return None


def main(source_sha256, *, check='OBS-04'):
    ready_snapshot, read_source = stock.ready_snapshot, source_receipt
    if check == 'REQ-07':
        from owned_req07_template_scope import render_template_side, ready_snapshot, source_receipt as read_source
    elif check not in {'OBS-04', 'PLT-07'}:
        raise ValueError('STOCK_CHECK_UNSUPPORTED')
    run_prefix = check.replace('-', '').lower() + '-stock-'
    side = os.environ['BYUL_SIDE']
    if side not in ('baseline', 'candidate'):
        raise ValueError('OBS04_STOCK_SIDE_UNSUPPORTED')
    stage = Path(os.environ['BYUL_STAGE'])
    cli = stock.KUBECONFIG
    os.environ['KUBECONFIG'] = str(cli)
    model = Path(os.environ['BYUL_VERIFIED_RESIDENT_MODEL'])
    name = run_prefix + uuid.uuid4().hex[:12]
    root = stock.RUN_ROOT / name
    export = root / 'export'
    root.mkdir(mode=0o700)
    export.mkdir(mode=0o700)
    namespaces = {}
    result = {'schema': 'byul-owned-stock-release-observation/1', 'check': check, 'side': side,
              'run': name, 'started_utc': utcnow().isoformat(), 'executed_source_sha256': source_sha256}
    print('run root', root, flush=True)
    signal.signal(signal.SIGTERM, stock.interrupted)
    try:
        approved, releases = stock.preflight(stage / 'model-reference.json')
        release = releases[side]
        result.update(version=release['version'], image=release['image'], model_inventory_sha256=stock.MODEL_INVENTORY)
        stock.require_model(root, model, approved)
        context, host_devices = stock.verify_host(cli, releases)
        pack = load_pack(stock.UPDATE / 'packs/PACK-BASELINE')
        policy = None
        if check == 'REQ-07':
            policy = seq.policy(pack, utcnow()+timedelta(minutes=12), requested=[check])
            meta, deploy, probe, cache = render_template_side(root, name, release, model, policy)
            result['declared_policy_ref'] = policy.ref().model_dump(mode='json')
        else:
            meta, deploy, probe, cache = stock.render_side(root, name, release, model)
        template = deploy['spec']['template']['spec']
        optouts = {row['name']: row.get('value') for row in meta['stock_environment']}
        if (optouts.get('DO_NOT_TRACK') != '1' or optouts.get('VLLM_NO_USAGE_STATS') != '1'
                or 'VLLM_USAGE_STATS_SERVER' in optouts):
            raise ValueError('OBS04_STOCK_OPT_OUT_CONFIG_UNVERIFIED')
        cache.mkdir(mode=0o700, parents=True)
        os.chown(cache, 2000, 0)
        home = cache / 'home'
        home.mkdir(mode=0o700)
        os.chown(home, 2000, 0)
        template['runtimeClassName'] = 'nvidia'
        namespace = stock.create(cli, {'apiVersion': 'v1', 'kind': 'Namespace', 'metadata': {'name': name,
            'labels': {'byul.lab/owned': 'true', stock.LABEL: name, 'guard.run': name}}})
        uid = namespace['metadata']['uid']
        namespaces[name] = uid
        stock.default_service_account(cli, name, uid, wait=True)
        for key, spec in stock.fixed_network_policies(name, serving=True).items():
            stock.add_network_policy(cli, name, key, spec)
        result['network_before'] = stock.verify_network(cli, name, serving=True)
        deployment_uid = stock.create(cli, deploy)['metadata']['uid']
        probe_name = probe['metadata']['name']
        stock.create(cli, probe)
        print('start engine', flush=True)
        stock.kube(cli, '-n', name, 'rollout', 'status', 'deployment/serving-engine', '--timeout=420s', timeout=425)
        stock.kube(cli, '-n', name, 'wait', '--for=condition=Ready', f'pod/{probe_name}', '--timeout=50s', timeout=55)
        ns, engine, probe, bindings, identity = ready_snapshot(cli, name, uid, meta, probe_name)
        command = ('-n', name, 'exec', bindings['engine']['pod'], '-c', 'engine', '--')
        device, gpu, driver = stock.gpu_rows(stock.kube(cli, *command, *stock.GPU_QUERY, limit=2048))[0]
        version = stock.kube(cli, *command, 'python3', '-I', '-S', '-B', '-c', stock.VERSION_PROGRAM,
                             limit=128).decode('ascii').strip()
        container, = engine['spec']['containers']
        if (device not in host_devices or version != release['version']
                or engine['spec'].get('runtimeClassName') != 'nvidia'):
            raise ValueError('OBS04_STOCK_GENERATION_UNVERIFIED')
        env, target = bound_inputs(meta, ns, engine, probe, context, version=version, gpu=gpu, driver=driver)
        result.update(namespace_uid=uid, deployment_uid=deployment_uid, engine=identity['engine'],
                      probe=identity['probe'], runtime_class='nvidia', actual_argv=container['args'],
                      launch_argv_matches_target=target['comparison_config']['launch']['argv'] == container['args'],
                      stock_env_matches=True, report_opt_out_env={row['name']: row.get('value') for row in container['env']
                        if row['name'] in {'DO_NOT_TRACK', 'VLLM_NO_USAGE_STATS', 'XDG_CONFIG_HOME'}},
                      env_ref=env.ref().model_dump(mode='json'))
        if check == 'PLT-07':
            from owned_cilium_endpoint_status import collect_owned_endpoint_status

            print('verified stock launch; reading owned Cilium endpoint', flush=True)
            result['supplemental'] = collect_owned_endpoint_status(cli, env, target, export)
            result['product'] = None
        else:
            result['source'] = read_source(env, target)
            print('verified stock launch; starting', check, 'product', flush=True)
            result['product'] = run_normal(check, root, side, pack, env, target, policy=policy)
        result['network_after'] = stock.verify_network(cli, name, serving=True)
        _, _, _, final_bindings, final_identity = ready_snapshot(cli, name, uid, meta, probe_name)
        deployment = stock.read(cli, '-n', name, 'get', 'deployment', 'serving-engine')
        result['same_generation_before_after'] = ((bindings, identity) == (final_bindings, final_identity)
            and deployment['metadata']['uid'] == deployment_uid and deployment['spec']['replicas'] == 1)
        if not result['same_generation_before_after']:
            raise ValueError('OBS04_STOCK_GENERATION_CHANGED')
    except (AttributeError, KeyError, OSError, TypeError, ValueError, RuntimeError) as error:
        result['incomplete_reason'] = stock.diagnostic(error)
    finally:
        try:
            result['cleanup'] = stock.cleanup_namespaces(cli, namespaces)
        except (AttributeError, KeyError, OSError, TypeError, ValueError, RuntimeError) as error:
            result['cleanup'] = {owned: 'owned_namespace_cleanup_unverified' for owned in namespaces}
            result['cleanup_diagnostic'] = stock.diagnostic(error)
        issue = _incomplete_reason(result)
        if issue:
            result['incomplete_reason'] = issue
        result['finished_utc'] = utcnow().isoformat()
        stock.save(export, f'stock-{check.replace("-", "").lower()}-result.json', result)
        print(json.dumps(result, sort_keys=True), flush=True)
    return 4 if issue else 0


if __name__ == '__main__':
    raise SystemExit(main(OWNED_SOURCE_SHA256, check=globals().get('OWNED_STOCK_CHECK', 'OBS-04')))
