"""Run the original LIF-03 audit and bind read-only metrics to the same Pod."""

from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
import ast
import json
import os
from pathlib import Path
import secrets
import traceback
import uuid

import sequential63 as audit
import stock_capture as stock
from guard.models import load_pack, utcnow

from cloud_owned_stream_lifetime import bind_volume, install_assets
from owned_budget_projector import project
from owned_observer_keys import clear_staged_keys
from owned_stream_result import load_documents, original_call_points, ref, sha


CHECK = 'LIF-03'
RUNTIME_INSTALL_REVIEW = '''import hashlib,importlib.metadata,json,sys
from pathlib import Path
package=importlib.metadata.distribution('vllm')
print(json.dumps({'version':package.version,'sha256':{
    name:hashlib.sha256(Path(package.locate_file(name.replace('.','/') + '.py')).read_bytes()).hexdigest()
    for name in json.loads(sys.argv[1])}}))
'''


def install_request_sensor(root, stage, spec, prepared, release):
    build = Path(__file__).resolve().parent
    review = json.loads((build/'owned_budget_image_inputs.json').read_bytes())
    selected = review['releases'][release['version']]
    if not release['image'].endswith('@' + selected['image_digest']):
        raise ValueError('LIF-03 reviewed OCI differs from pinned deployment')
    sources, output = root/'owned-budget-source', root/'owned-budget-data'
    sources.mkdir(mode=0o755)
    output.mkdir(mode=0o700)
    os.chown(output, 2000, 0)
    reference = stage/'main-tree/update/src/guard/adapters'
    raw = {}
    for name, digest in review['native_reference_sha256'].items():
        path = reference/('assets' if name.endswith('.json') else '')/name
        raw[name] = path.read_bytes()
        if sha(raw[name]) != digest:
            raise ValueError(f'LIF-03 native reference differs from reviewed bytes: {name}')
    helpers = sources/'byul_native'
    helpers.mkdir(mode=0o755)
    (helpers/'__init__.py').touch(mode=0o444)
    (helpers/'vllm_rank_request_identity.py').write_bytes(raw['vllm_rank_request_identity.py'])
    text = raw['vllm_rank_ipc_hooks.py'].decode('utf-8')
    plain, = [node for node in ast.parse(text).body if isinstance(node, ast.FunctionDef) and node.name == '_plain']
    helper = ('import inspect\nimport types\nMISSING=object()\n\n' + ast.get_source_segment(text, plain) + '\n').encode()
    (helpers/'vllm_rank_ipc_hooks.py').write_bytes(helper)
    sensor = (build/'owned_budget_request_sensor.py').read_bytes()
    (sources/'owned_budget_request_sensor.py').write_bytes(sensor)
    loader = ('try:\n    from owned_budget_request_sensor import install\n    install()\n'
              'except (ImportError, AttributeError, RuntimeError, OSError, ValueError) as e:\n'
              '    import sys\n    sys.stderr.write("owned budget observer unavailable: " + type(e).__name__ + "\\n")\n')
    (sources/'usercustomize.py').write_text(loader, encoding='utf-8')
    stock.save(sources, 'settings.json', {'session': prepared['session'], 'sources': selected['source_sha256']})
    for path in (*helpers.glob('*.py'), *sources.glob('*.py'), sources/'settings.json'):
        path.chmod(0o444)
    key_path = sources/'request-observation.key'
    with os.fdopen(os.open(key_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o400), 'wb') as handle:
        handle.write(secrets.token_bytes(32))
    os.chown(key_path, 2000, 0)
    bind_volume(spec, 'engine', 'owned-budget-source', sources, '/guard-owned-budget', read_only=True)
    bind_volume(spec, 'engine', 'owned-budget-data', output, '/guard-owned-budget-data', read_only=False)
    spec['containers'][0]['env'].append({'name': 'BYUL_BUDGET_POD_UID', 'valueFrom': {'fieldRef': {'fieldPath': 'metadata.uid'}}})
    observed = {'source_review': selected, 'native_reference_sha256': review['native_reference_sha256'],
                'staged_request_identity_member_helper_sha256': sha(helper), 'staged_loader_sha256': sha(loader.encode()),
                'staged_sensor_sha256': sha(sensor)}
    return sources, output, observed


def check_product(root, meta, target):
    docs, files, seals = load_documents(root)
    rpt, res, evd = (docs[k] for k in ('RPT', 'RES', 'EVD'))
    refs = {kind: ref(docs[kind]) for kind in ('RPT', 'RES', 'EVD', 'ENV', 'PLAN')}
    item, = [row['single'] for row in rpt['by_check'] if row['check_id'] == CHECK]
    if (rpt['mode'] != 'audit' or rpt['official'] is not False or res['check_id'] != CHECK
            or evd['check_id'] != CHECK or item['result'] != refs['RES'] or item['evidence_ref'] != refs['EVD']
            or res['evidence'] != refs['EVD'] or refs['EVD'] not in res['refs']
            or evd['plan'] != refs['PLAN'] or evd['environment'] != refs['ENV']
            or any(p not in rpt['refs'] for k, p in refs.items() if k != 'RPT')
            or target['environment_ref'] != refs['ENV']):
        raise ValueError('LIF-03 product reference or scope differs')
    for role, uid in (('engine', meta['pod_uid']), ('probe', meta['probe_pod_uid'])):
        actual = target['kubernetes'][role]
        if (actual['pod_uid'] != uid or actual['namespace'] != root.name or actual['image_id'] != meta['image_id']):
            raise ValueError('LIF-03 product Pod identity differs')
    named, = [r for r in evd['artifacts'] if r['name'] == 'probe_log.jsonl']
    raw = files['artifacts/' + named['sha256']]
    packet, = [v for v in map(json.loads, raw.splitlines()) if v.get('summary')]
    trials = []
    for trial in packet['trials']:
        fields = ('case_id', 'started_at', 'finished_at', 'outcome', 'capture_complete', 'normal_shape_verified',
                  'intentional_client_close')
        trials.append({key: trial.get(key) for key in fields})
    points = original_call_points(packet['trials'], (packet.get('projection') or {}).get('samples', []))
    return {**seals, 'refs': refs, 'http_cases': trials, 'probe_log_sha256': sha(raw),
            'execution': evd['execution']['status'], 'security': res['verdicts']['security'],
            'evidence_origin': evd['data_origin'], 'verification_level': res['verification_level'],
            'budget_unimplemented_scopes': (packet.get('projection') or {}).get('budget_unimplemented_scopes'),
            'native_request_points': points}


def run():
    side = os.environ['BYUL_SIDE']
    if side not in ('baseline', 'candidate') or os.environ['BYUL_CHECK'] != CHECK:
        raise ValueError('use only the original LIF-03 fixture')
    stage, model = [Path(os.environ[k]) for k in ('BYUL_STAGE', 'BYUL_VERIFIED_RESIDENT_MODEL')]
    k = stock.KUBECONFIG
    os.environ['KUBECONFIG'] = str(k)
    root = stock.RUN_ROOT / ('lif03-live-' + uuid.uuid4().hex[:12])
    root.mkdir(mode=0o700)
    export = root / 'export'
    export.mkdir(mode=0o700)
    run_name = root.name
    print('run root', root, flush=True)
    metric = Path(__file__).with_name('owned_budget_metrics_probe.py').read_text(encoding='utf-8')
    meta = {'check': CHECK, 'side': side, 'build': OWNED_SOURCE_SHA256}
    phase, namespaces = 'check approved images and model', {}
    try:
        approved, releases = stock.preflight(stage/'model-reference.json')
        release = releases[side]
        meta.update(version=release['version'], image=release['image'], model=stock.MODEL,
                    model_inventory_sha256=stock.MODEL_INVENTORY, model_revision=stock.REVISION)
        stock.require_model(root, model, approved)
        context, devices = stock.verify_host(k, releases)
        pack = load_pack(stock.UPDATE/'packs/PACK-BASELINE')
        policy = audit.policy(pack, utcnow() + timedelta(minutes=35), requested=[CHECK])
        stock.save(export, 'declared-policy.json', policy.model_dump(mode='json'))
        manifest, pod_assets, journal, prepared = install_assets(root, stage, side, meta)
        standing, deploy, probe_document, cache = stock.render_side(root, run_name, release, model)
        (cache/'home').mkdir(mode=0o700, parents=True)
        for path in (cache, cache/'home'):
            os.chown(path, 2000, 0)
        spec = deploy['spec']['template']['spec']
        spec['runtimeClassName'] = 'nvidia'
        bind_volume(spec, 'engine', 'native-assets', pod_assets, '/guard-lifecycle', read_only=True)
        bind_volume(spec, 'engine', 'native-data', journal, '/guard-lifecycle/data', read_only=False)
        spec['containers'][0]['env'].extend([{'name': 'PYTHONPATH', 'value': '/guard-lifecycle'},
            {'name': 'GUARD_LIFECYCLE_CONFIG', 'value': '/guard-lifecycle/settings.json'}])
        config_mount, journal_dir, meta['request_observer'] = install_request_sensor(root, stage, spec, prepared, release)
        next(entry for entry in spec['containers'][0]['env'] if entry['name']=='PYTHONPATH')['value'] += ':/guard-owned-budget'
        ns = stock.create(k, {'apiVersion': 'v1', 'kind': 'Namespace', 'metadata': {'name': run_name,
                          'labels': {'byul.lab/owned': 'true', stock.LABEL: run_name, 'guard.run': run_name}}})
        uid = namespaces[run_name] = ns['metadata']['uid']
        stock.default_service_account(k, run_name, uid, wait=True)
        for name, rule in stock.fixed_network_policies(run_name, serving=True).items():
            stock.add_network_policy(k, run_name, name, rule)
        stock.verify_network(k, run_name, serving=True)
        phase = 'start owned engine'
        print(phase, flush=True)
        stock.create(k, deploy)
        stock.create(k, probe_document)
        stock.kube(k, '-n', run_name, 'rollout', 'status', 'deployment/serving-engine', '--timeout=420s', timeout=425)
        probe_name = probe_document['metadata']['name']
        stock.kube(k, '-n', run_name, 'wait', '--for=condition=Ready', f'pod/{probe_name}', '--timeout=50s', timeout=55)

        def snapshot():
            current = stock.owned_namespace(k, run_name, uid)
            engine, probe = sorted(stock.read(k, '-n', run_name, 'get', 'pods')['items'],
                                   key=lambda p: p['metadata']['name'] == probe_name)
            roles = {role: stock.inputs._binding(pod, current, role, stock.ROLE_LABELS[role])
                     for role, pod in (('engine', engine), ('probe', probe))}
            for role, pod in (('engine', engine), ('probe', probe)):
                checked = stock.verify_owned_pod(pod, current['metadata'], roles[role], run_name)
                if checked['restart_count'] != 0 or checked['image_reference'] != release['image']:
                    raise ValueError('owned budget measurement Pod changed')
            return current, engine, probe, roles

        phase = 'bind approved Pod generation'
        ns, engine, probe, binding = snapshot()
        meta.update(pod_uid=engine['metadata']['uid'], probe_pod_uid=probe['metadata']['uid'], observer_session=prepared['session'],
                    image_id=engine['status']['containerStatuses'][0]['imageID'], runtime_class_name=engine['spec']['runtimeClassName'])
        remote = ('-n', run_name, 'exec', engine['metadata']['name'], '-c', 'engine', '--')
        gpu_id, gpu, driver = stock.gpu_rows(stock.kube(k, *remote, *stock.GPU_QUERY, limit=2048))[0]
        version = stock.kube(k, *remote, 'python3', '-I', '-S', '-B', '-c', stock.VERSION_PROGRAM, limit=128).decode().strip()
        if gpu_id not in devices or version != release['version'] or meta['runtime_class_name'] != 'nvidia':
            raise ValueError('engine did not use the expected GPU and exact image')
        expected = meta['request_observer']['source_review']['source_sha256']
        reply = stock.kube(k, *remote, 'python3', '-I', '-B', '-c', RUNTIME_INSTALL_REVIEW, json.dumps(list(expected)), limit=8192, timeout=18)
        actual = json.loads(reply)
        if actual != {'version': version, 'sha256': expected}:
            raise ValueError('LIF-03 installed scheduler or support source differs from reviewed OCI')
        meta['request_observer']['pod_installed_source_sha256'] = actual['sha256']
        env = stock.inputs.environment(standing, inventory=stock.MODEL_INVENTORY, gpu_model=gpu, driver=driver,
                                       observed_engine_version=version, external_platform='Linux x86_64')
        env = env.model_copy(update={'runtime': env.runtime.model_copy(update={'tp_size': 1, 'pp_size': 1, 'dp_size': 1})}).seal()
        standing['lab_namespace_owner_label_required'] = True
        target = stock.inputs.target(env, standing, ns, engine, probe, context=context, observed_engine_version=version)
        captured = {'environment': env, 'environment_path': stock.save(export, 'environment.json', env.model_dump(mode='json')),
                    'target_path': stock.save(export, 'target.json', target)}
        stock.save(config_mount, 'live.json', {'engine_pod_uid': meta['pod_uid'], 'probe_pod_uid': meta['probe_pod_uid'],
            'probe_ip': probe['status']['podIP'], 'session': prepared['session']})
        (config_mount/'live.json').chmod(0o444)
        def scrape(count):
            raw = stock.kube(k, '-n', run_name, 'exec', probe_name, '-c', 'probe', '--', 'python3', '-I', '-S', '-B', '-c', metric,
                             target['engine']['trusted_url'], engine['status']['podIP'], str(count), limit=131072, timeout=75 if count > 1 else 12)
            return json.loads(raw)

        def safe_result(read, *args):
            try:
                return {'samples': read(*args)}
            except (OSError, RuntimeError, ValueError, TypeError) as error:
                return {'diagnostic': stock.diagnostic(error)}

        phase = 'fixed LIF-03 audit and read-only metric collection'
        print(phase, flush=True)
        metrics = {'before': safe_result(scrape, 1)}
        with ThreadPoolExecutor(max_workers=1) as pool:
            pending = pool.submit(safe_result, scrape, 40)
            meta['window_started_utc'] = utcnow().isoformat()
            try:
                meta['summary'] = audit.run_side(root, export, side, captured, pack, policy, prepared_path=manifest)
            finally:
                meta['window_finished_utc'] = utcnow().isoformat()
                metrics['after'] = safe_result(scrape, 1)
                metrics['during'] = pending.result()
        if snapshot()[3] != binding:
            raise ValueError('LIF-03 Pod generation changed during collection')
        meta['product_verification'] = check_product(root, meta, target)
        journals = [j.read_bytes() for j in sorted(journal_dir.glob('budget-*.jsonl'))]
        native = [json.loads(line) for j in journals for line in j.splitlines()]
        product = meta['product_verification']
        results = project(product['http_cases'], product['native_request_points'], native,
                          pod_uid=meta['pod_uid'], session=prepared['session'])
        observed = {'schema': 'byul-owned-budget-window/1', 'deployment': meta.copy(), 'scope': 'isolated Pod totals',
                    'metrics': metrics, 'per_request_queue_and_kv': results,
                    'per_request_journal_file_sha256': [sha(j) for j in journals]}
        path = stock.save(export, 'owned-budget-window.json', observed)
        meta['supplemental_observation_file_sha256'] = sha(Path(path).read_bytes())
        meta['matched_scheduler_cases'] = sum(r.get('queue_residence') is not None for r in results['cases'])
        meta['observed_case_gaps'] = {r['case_id']: r.get('missing_requested_observations', r.get('gap')) for r in results['cases']}
    except Exception as error:
        meta['failure'] = {'phase': phase, 'type': type(error).__name__, 'message': stock.diagnostic(error),
                           'frames': [f'{Path(x.filename).name}:{x.lineno}' for x in traceback.extract_tb(error.__traceback__)]}
    finally:
        try:
            meta['cleanup'] = stock.cleanup_namespaces(k, namespaces)
        except (OSError, RuntimeError, ValueError) as error:
            meta['cleanup'] = {owned: 'owned_namespace_cleanup_unverified' for owned in namespaces}
            meta['cleanup_diagnostic'] = stock.diagnostic(error)
        finally:
            meta['unremoved_staged_keys'] = clear_staged_keys(root, CHECK)
        meta['finished_at'] = utcnow().isoformat()
        stock.save(export, 'live-result.json', meta)
        print(json.dumps(meta, ensure_ascii=False), flush=True)
    if 'failure' in meta or meta['unremoved_staged_keys'] or set(meta['cleanup'].values()) != {'owned_namespace_removed'}:
        raise RuntimeError('owned LIF-03 measurement or cleanup was incomplete')


if __name__ == '__main__':
    run()
