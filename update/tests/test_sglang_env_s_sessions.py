"""Exercise the real Linux file and product config paths without a cluster."""
import contextlib
from io import StringIO
import json
import os
from pathlib import Path, PurePosixPath
from tempfile import TemporaryDirectory
import tomllib
import unittest
from unittest.mock import patch

import yaml

from guard.configuration import bounded_metadata_scopes, for_check, for_side
from guard.models import canonical_json, load_pack, sha256_hex
from tests.builders import environment, policy
from tools import sglang_campaign as campaign, sglang_env_s_sessions as sessions
from tools import sglang_env_s_workloads as workloads, sglang_stage1 as stage1


@unittest.skipUnless(os.name == 'posix', 'environment S session files require a Linux filesystem')
class EnvironmentSSessionsTest(unittest.TestCase):
    def setUp(self):
        scratch = self.enterContext(TemporaryDirectory())
        self.root = Path(scratch)
        self.round = self.root / 'round'

    def prepare(self, *, observe_source_consumption=False):
        command = ['environment-s-sessions', '--out', str(self.round), '--delay-stage',
                   'model-load', '--delay-max-hold-ms', '120000']
        if observe_source_consumption:
            command.append('--observe-source-consumption')
        with contextlib.redirect_stdout(StringIO()) as output:
            campaign.main(command)
        result = json.loads(output.getvalue())
        self.assertEqual(result['versions'], list(sessions.RELEASES.values()))
        self.assertEqual(result['obs11_records_prepared'], 0)
        with self.assertRaisesRegex(SystemExit, 'SGLANG_CAMPAIGN_OUTPUT_EXISTS'):
            campaign.main(command)

    def workload_inputs(self):
        return {'schema': 'guard-sglang-env-s-workload-inputs/1', 'round_id': 'example-round',
                'environment': 'aws-lab', 'gateway_image': 'serving-gateway:example',
                'resources': {'cpu_request': '2', 'cpu_limit': '4', 'memory_request': '8Gi', 'memory_limit': '12Gi'},
                'sides': {side: {'target_ref': 'example-' + side, 'policy_ref': 'example-policy'}
                          for side in sessions.RELEASES}}

    def test_product_config_accepts_distinct_sessions_and_keeps_full_scope(self):
        self.prepare(observe_source_consumption=True)
        pack = load_pack(stage1.ROOT / 'packs/PACK-BASELINE')
        spec = campaign.read_spec()
        model = json.loads((stage1.LOCKS / 'model-lock-env-s.json').read_bytes())
        images = json.loads((stage1.LOCKS / 'image-lock.json').read_bytes())['releases']
        args = ['configure', '--environment-s-sessions', str(self.round)]
        envs = []
        for side, version in sessions.RELEASES.items():
            env = environment()
            env.id = 'ENV-EXAMPLE-' + side.upper()
            env.engine.name, env.engine.version = 'sglang', version
            env.engine.image_digest = images[side]['pinned_image']
            env.model.id, env.model.revision = model['model_id'], model['revision']
            env.runtime.gpu_count = env.runtime.tp_size = env.runtime.pp_size = env.runtime.dp_size = 1
            env = env.seal()
            envs.append(env)
            env_path = self.root / f'{side}.json'
            env_path.write_bytes(canonical_json(env.model_dump(mode='json')))
            args.extend([f'--{side}', str(env_path), f'--{side}-target', str(self.root / f'{side}-target.json'),
                         f'--{side}-startup-target', str(self.root / f'{side}-startup-target.json')])
        pol = policy(pack.ref())
        pol.scope.include = campaign.checks(pack, spec)
        pol = pol.seal()
        pol_path = self.root / 'policy.json'
        pol_path.write_bytes(canonical_json(pol.model_dump(mode='json')))
        config_path = self.root / 'guard.toml'
        args.extend(['--policy', str(pol_path), '--out', str(config_path)])
        with self.assertRaisesRegex(ValueError, 'SGLANG_ENV_S_TARGET_PATH_REUSED'):
            campaign.main([*args, '--candidate-startup-target', str(self.root / 'candidate-target.json')])
        with self.assertRaisesRegex(ValueError, 'KUBERNETES_CANDIDATE_BINDING_MUST_BE_FRESH'):
            campaign.main([*args, '--candidate-startup-target', str(self.round / sessions.ROUND)])
        self.assertFalse(config_path.exists())
        with contextlib.redirect_stdout(StringIO()):
            campaign.main(args)
        config = tomllib.loads(config_path.read_text(encoding='utf-8'))
        selected = set(config['update']['allowed_checks'])
        raw_sides = [for_side(config, side) for side in sessions.RELEASES]
        self.assertEqual(len(selected), 44)
        self.assertEqual(len(bounded_metadata_scopes(raw_sides, pack, selected)) * len(selected), 88)
        self.assertEqual(config['update']['kubernetes_candidate_binding'], 'after_baseline')
        self.assertEqual(set(config['executors'].values()), {'kubernetes'})
        seen = set()
        for side, raw in zip(sessions.RELEASES, raw_sides, strict=True):
            for cid in sessions.PREPARED_CHECKS:
                executor = pack.checks[cid].executor
                settings = for_check(raw, executor, cid)[executor]
                receipt = self.round / side / sessions.RECEIPT
                if cid in sessions.CONTENT_ADDRESSED_CHECKS:
                    pinned = Path(settings['prepared'])
                    self.assertEqual(pinned.parent, receipt.parent)
                    self.assertEqual(pinned.name, sha256_hex(receipt.read_bytes()) + '.json')
                    self.assertEqual(pinned.read_bytes(), receipt.read_bytes())
                else:
                    self.assertEqual(settings['prepared'], str(receipt))
            log_mode = for_check(raw, 'log_integrity', 'OBS-09')['log_integrity']
            self.assertIs(log_mode['candidate_log_normal_only'], True)
            self.assertEqual(raw['run_binding']['LIF-07']['scenario'], str(self.round / side / sessions.SCENARIO))
            self.assertEqual(for_check(raw, 'initialization', 'LIF-07')['initialization']['target'],
                             str(self.root / f'{side}-startup-target.json'))
            seen.add(raw['run_binding']['OBS-11']['record_session'])
        self.assertEqual(len(seen), 2)
        preflight, rows = stage1.assess_inputs(pack, spec, envs, pol, config)
        self.assertEqual(len(rows), 88)
        self.assertNotIn('COLLECTION_STATUS_SNAPSHOT_SCOPE_INVALID', json.dumps(preflight))
        self.assertFalse(preflight['static_preparation_passed'])  # No live target in this test.

        raw, other = raw_sides
        delivery = raw['check_config']['PLT-09']
        receipt_path = str(self.round / 'baseline' / 'runtime-path.json')
        receipt_pin = 'a' * 64
        delivery['runtime_path_evidence'] = receipt_path
        with self.assertRaisesRegex(ValueError, 'KUBERNETES_RUNTIME_PATH_CONFIGURATION_INVALID'):
            bounded_metadata_scopes(raw_sides, pack, selected)

        delivery['runtime_path_evidence_sha256'] = receipt_pin
        with self.assertRaisesRegex(ValueError, 'KUBERNETES_RUNTIME_PATH_CONFIGURATION_INVALID'):
            bounded_metadata_scopes(raw_sides, pack, selected)
        other_delivery = other['check_config']['PLT-09']
        other_delivery['runtime_path_evidence'] = str(self.round / 'candidate' / 'runtime-path.json')
        other_delivery['runtime_path_evidence_sha256'] = 'b' * 64
        baseline, candidate = bounded_metadata_scopes(raw_sides, pack, selected)
        settings, run_binding = baseline['PLT-09']
        self.assertEqual(settings, {'runtime_path_evidence': receipt_path,
                                    'runtime_path_evidence_sha256': receipt_pin})
        self.assertEqual(run_binding, {'record_session': delivery['record_delivery_session']})
        self.assertEqual(candidate['PLT-09'][0]['runtime_path_evidence_sha256'], 'b' * 64)
        retained = for_check(raw, 'api_transport', 'PLT-09')['api_transport']
        self.assertEqual(retained['runtime_path_evidence_sha256'], receipt_pin)

        delivery['runtime_path_evidence_sha256'] = 'unverified'
        with self.assertRaisesRegex(ValueError, 'KUBERNETES_RUNTIME_PATH_CONFIGURATION_INVALID'):
            bounded_metadata_scopes(raw_sides, pack, selected)
        delivery['runtime_path_evidence_sha256'] = receipt_pin
        raw.setdefault('api_transport', {})['runtime_path_evidence'] = receipt_path
        with self.assertRaisesRegex(ValueError, 'KUBERNETES_RUNTIME_PATH_CONFIGURATION_INVALID'):
            bounded_metadata_scopes(raw_sides, pack, selected)
        del raw['api_transport']['runtime_path_evidence']

        opt_in_path = self.root / 'guard-source-consumption.toml'
        with contextlib.redirect_stdout(StringIO()):
            campaign.main([*args[:-1], str(opt_in_path), '--environment-s-observe-source-consumption'])
        opt_in = tomllib.loads(opt_in_path.read_text(encoding='utf-8'))
        self.assertEqual(set(opt_in['update']['allowed_checks']), selected)
        prepared_round = sessions.verified_round(self.round)
        raw_sides = [for_side(opt_in, side) for side in sessions.RELEASES]
        raw = raw_sides[0]
        for side in sessions.RELEASES:
            self.assertIn('supconsumption', prepared_round[side][1]['supply'])
        for scope in bounded_metadata_scopes(raw_sides, pack, selected):
            for cid in ('SUP-05', 'SUP-09', 'SUP-11', 'SUP-13'):
                self.assertIs(scope[cid][0]['observe_source_consumption'], True)
        opt_in['sides']['baseline']['check_config']['SUP-05']['prepared'] = str(
            self.round / 'candidate' / sessions.RECEIPT)
        with self.assertRaisesRegex(ValueError, 'SGLANG_ENV_S_SOURCE_CONSUMPTION_PREPARED_MISMATCH:baseline:SUP-05'):
            sessions.validate_supply_bindings(self.round, opt_in, pack)
        del raw['check_config']['SUP-13']['observe_source_consumption']
        with self.assertRaisesRegex(ValueError, 'SUPPLY_SOURCE_CONSUMPTION_SCOPE_INVALID'):
            bounded_metadata_scopes(raw_sides, pack, selected)

    def test_rejects_reused_obs11_scope_and_changed_sensor_asset(self):
        self.prepare()
        with self.assertRaisesRegex(ValueError, 'SGLANG_ENV_S_SOURCE_CONSUMPTION_SESSION_REQUIRED'):
            sessions.fragment(self.round, observe_source_consumption=True)
        merged = sessions.fragment(self.round)
        merged['update'] = {'allowed_checks': ['SUP-05']}
        merged['sides']['baseline']['check_config']['SUP-05']['observe_source_consumption'] = True
        pack = load_pack(stage1.ROOT / 'packs/PACK-BASELINE')
        with self.assertRaisesRegex(ValueError, 'SGLANG_ENV_S_SOURCE_CONSUMPTION_SESSION_REQUIRED:baseline:SUP-05'):
            sessions.validate_supply_bindings(self.round, merged, pack)
        index = self.round / sessions.ROUND
        original = index.read_bytes()
        document = json.loads(original)
        baseline, candidate = (document['sides'][side] for side in sessions.RELEASES)
        candidate['obs11_record_session'] = baseline['obs11_record_session']
        candidate['obs11_probe_path'] = baseline['obs11_probe_path']
        index.write_bytes(canonical_json(document))
        with self.assertRaisesRegex(ValueError, 'SGLANG_ENV_S_SESSION_BINDING_INVALID'):
            sessions.fragment(self.round)
        index.write_bytes(original)
        receipt = json.loads((self.round / 'candidate' / sessions.RECEIPT).read_bytes())
        addressed = self.round / 'candidate' / (candidate['prepared_sha256'] + '.json')
        addressed.write_bytes(b'{}')
        with self.assertRaisesRegex(ValueError, 'SGLANG_ENV_S_SESSION_BYTES_CHANGED'):
            sessions.fragment(self.round)
        addressed.write_bytes(canonical_json(receipt))
        asset = self.round / 'candidate' / next(iter(receipt['assets']))
        with asset.open('ab') as stream:
            stream.write(b'changed')
        with self.assertRaisesRegex(ValueError, 'SGLANG_ENV_S_SESSION_BYTES_CHANGED'):
            sessions.fragment(self.round)

    def test_workload_render_uses_the_runtime_template_and_keeps_inputs_separate(self):
        self.prepare()
        inputs_path = self.root / 'inputs.json'
        inputs = self.workload_inputs()
        out = self.root / 'workloads'
        command = ['environment-s-workloads', '--sessions', str(self.round), '--inputs', str(inputs_path),
                   '--out', str(out)]
        inputs_path.write_bytes(canonical_json({**inputs, 'resources': {**inputs['resources'], 'cpu_limit': '1'}}))
        with self.assertRaisesRegex(ValueError, 'SGLANG_ENV_S_WORKLOAD_RESOURCES_INVALID'):
            campaign.main(command)
        self.assertFalse(out.exists())
        inputs_path.write_bytes(canonical_json(inputs))
        with contextlib.redirect_stdout(StringIO()) as output:
            campaign.main(command)
        self.assertFalse(json.loads(output.getvalue())['live_target_bound'])
        with self.assertRaisesRegex(SystemExit, 'SGLANG_CAMPAIGN_OUTPUT_EXISTS'):
            campaign.main(command)
        audit = json.loads((out / 'workloads.json').read_bytes())
        images = json.loads((stage1.LOCKS / 'image-lock.json').read_bytes())['releases']
        self.assertEqual(audit['runtime_engine_sha256'], sha256_hex(workloads.RUNTIME_ENGINE.read_bytes()))
        self.assertEqual(audit['model_revision'], workloads.MODEL_REVISION)
        self.assertFalse(audit['gpu_execution'])
        paths, used_sessions = set(), set()
        for side, row in audit['sides'].items():
            raw = (out / row['deployment']).read_bytes()
            self.assertEqual(sha256_hex(raw), row['deployment_sha256'])
            spec = yaml.safe_load(raw)['spec']
            self.assertEqual(spec['replicas'], 1)
            self.assertEqual(spec['strategy'], {'type': 'Recreate'})
            self.assertEqual(spec['template']['metadata']['labels']['guard.run'], row['run_id'])
            pod = spec['template']['spec']
            self.assertEqual(pod['securityContext']['runAsUser'], 2000)
            engine, management = pod['containers']
            self.assertEqual(engine['image'], images[side]['pinned_image'])
            self.assertEqual(engine['command'], ['python3', '/guard-lifecycle/combined-launch.py'])
            self.assertTrue(all(engine['resources'][kind]['nvidia.com/gpu'] == '1' for kind in ('requests', 'limits')))
            self.assertEqual(engine['args'][-6:], workloads.PARALLEL_ARGS)
            self.assertEqual(engine['args'][:2], ['--config', '/run/sglang-admin/config.yaml'])
            self.assertEqual(management['args'][management['args'].index('--run-id') + 1], row['run_id'])
            self.assertEqual(management['args'][management['args'].index('--target-ref') + 1], 'example-' + side)
            volumes = {volume['name']: volume for volume in pod['volumes']}
            mounts = {mount['name']: mount for mount in engine['volumeMounts']}
            self.assertEqual(volumes['model']['hostPath']['path'], workloads.MODEL_HOST)
            self.assertEqual(volumes['admin-key']['secret']['secretName'], 'serving-sglang-admin')
            self.assertEqual(volumes['guard-sensor-assets']['hostPath']['path'], row['node_root'] + '/assets')
            self.assertEqual(volumes['guard-sensor-data']['hostPath']['path'], row['node_root'] + '/data')
            self.assertEqual(volumes['guard-profiler-traces']['hostPath'],
                             {'path': row['profiler_trace_root'], 'type': 'Directory'})
            self.assertEqual(mounts['guard-profiler-traces']['mountPath'], workloads.PROFILER_TRACE_MOUNT)
            self.assertFalse(mounts['guard-profiler-traces'].get('readOnly', False))
            self.assertIs(mounts['guard-sensor-assets']['readOnly'], True)
            self.assertEqual(mounts['guard-sensor-data']['mountPath'], '/guard-lifecycle/data')
            self.assertNotIn('guard-sensor-assets', {mount['name'] for mount in management['volumeMounts']})
            self.assertNotIn('guard-profiler-traces', {mount['name'] for mount in management['volumeMounts']})
            self.assertEqual(len(row['private_files']), 18)
            self.assertIn('combined-launch.py', row['assets'])
            self.assertGreater(len(row['data_sessions']), len(row['private_files']))
            probe_raw = (out / row['probe']).read_bytes()
            self.assertEqual(sha256_hex(probe_raw), row['probe_sha256'])
            probe = yaml.safe_load(probe_raw)
            self.assertEqual(probe['metadata']['name'], row['probe_name'])
            self.assertEqual(probe['metadata']['labels']['guard.run'], row['run_id'])
            reader, = probe['spec']['containers']
            self.assertEqual(reader['image'], row['image'])
            self.assertNotIn('nvidia.com/gpu', reader['resources']['requests'])
            self.assertEqual(reader['volumeMounts'], [{'name': 'guard-collection', 'mountPath': '/guard-collection', 'readOnly': True}])
            self.assertEqual(probe['spec']['volumes'][0]['hostPath']['path'], row['node_root'] + '/collection')
            affinity, = probe['spec']['affinity']['podAffinity']['requiredDuringSchedulingIgnoredDuringExecution']
            self.assertEqual(affinity['labelSelector']['matchLabels']['guard.run'], row['run_id'])
            self.assertFalse(used_sessions.intersection(row['data_sessions']))
            used_sessions.update(row['data_sessions'])
            paths.add(row['node_root'])
        self.assertEqual(len(paths), 2)
        patch = yaml.safe_load((out / audit['gateway_model_patch']).read_bytes())
        self.assertEqual(patch['spec']['template']['spec']['volumes'][0]['hostPath']['path'], workloads.MODEL_HOST)

        normal_out = self.root / 'workloads-normal-log'
        option = 'normal_engine_log_observation'
        inputs_path.write_bytes(canonical_json({**inputs, option: False}))
        with self.assertRaisesRegex(ValueError, 'SGLANG_ENV_S_LOG_OBSERVATION_INPUT_INVALID'):
            campaign.main([*command[:-1], str(normal_out)])
        self.assertFalse(normal_out.exists())
        inputs_path.write_bytes(canonical_json({**inputs, option: True}))
        with contextlib.redirect_stdout(StringIO()):
            campaign.main([*command[:-1], str(normal_out)])
        normal_audit = json.loads((normal_out / 'workloads.json').read_bytes())
        for side, row in normal_audit['sides'].items():
            raw = (normal_out / row['deployment']).read_bytes()
            self.assertEqual(sha256_hex(raw), row['deployment_sha256'])
            normal_engine = yaml.safe_load(raw)['spec']['template']['spec']['containers'][0]
            default = (out / audit['sides'][side]['deployment']).read_bytes()
            default_engine = yaml.safe_load(default)['spec']['template']['spec']['containers'][0]
            header = {'name': 'SGLANG_LOG_REQUEST_HEADERS', 'value': 'x-request-id'}
            self.assertIn(header, default_engine['env'])
            self.assertNotIn(header, normal_engine['env'])
            self.assertEqual(normal_engine['args'], default_engine['args'])
            self.assertIn('--log-requests', normal_engine['args'])

    @unittest.skipUnless(hasattr(os, 'geteuid') and os.geteuid() == 0, 'requires a local Linux root sandbox')
    def test_stage_node_preserves_file_permissions_and_rejects_reuse(self):
        self.prepare()
        inputs = self.workload_inputs()
        inputs_path = self.root / 'inputs.json'
        inputs_path.write_bytes(canonical_json(inputs))
        out = self.root / 'workloads'
        node_root = self.root / 'node'
        node_root.mkdir()
        parent = node_root / inputs['round_id']
        parent.mkdir()
        with patch.object(workloads, 'NODE_ROOT', PurePosixPath(node_root)):
            result = workloads.render(self.round, inputs_path, out, campaign.read_spec())
            row = result['sides']['baseline']
            node = Path(row['node_root'])
            index = out / 'workloads.json'
            original = index.read_bytes()
            result['sides']['baseline']['node_root'] = str(self.root / 'wrong')
            index.write_bytes(canonical_json(result))
            with self.assertRaisesRegex(ValueError, 'SGLANG_ENV_S_NODE_STAGE_BINDING_INVALID'):
                workloads.stage_node(self.round, index, 'baseline')
            self.assertFalse(node.exists())
            index.write_bytes(original)
            deployment = out / row['deployment']
            deployment_raw = deployment.read_bytes()
            deployment.write_bytes(deployment_raw + b'\n')
            with self.assertRaisesRegex(ValueError, 'SGLANG_ENV_S_NODE_STAGE_DEPLOYMENT_CHANGED'):
                workloads.stage_node(self.round, index, 'baseline')
            self.assertFalse(node.exists())
            deployment.write_bytes(deployment_raw)
            command = ['environment-s-stage-node', '--sessions', str(self.round), '--workloads', str(index),
                       '--side', 'baseline']
            with contextlib.redirect_stdout(StringIO()) as output:
                campaign.main(command)
            proof = json.loads((node / 'stage.json').read_bytes())
            self.assertEqual(json.loads(output.getvalue()), proof)
            self.assertEqual(proof['deployment_sha256'], row['deployment_sha256'])
            trace_root = Path(proof['profiler_trace_root'])
            self.assertEqual(trace_root, node / workloads.PROFILER_TRACE_DIR)
            self.assertEqual((trace_root.stat().st_uid, trace_root.stat().st_gid, trace_root.stat().st_mode & 0o777),
                             (workloads.ENGINE_UID, workloads.ENGINE_GID, 0o700))
            self.assertEqual(list(trace_root.iterdir()), [])
            self.assertFalse(proof['mounts_verified'])
            self.assertFalse((parent / 'candidate').exists())
            source = json.loads((self.round / 'baseline' / sessions.RECEIPT).read_bytes())
            for name, metadata in {**source['assets'], **source['private_files']}.items():
                path = node / 'assets' / name
                owner = path.stat()
                self.assertEqual((owner.st_uid, owner.st_gid, owner.st_mode & 0o777), (2000, 0, 0o600))
                self.assertEqual(sha256_hex(path.read_bytes()), metadata['sha256'])
            self.assertEqual(set(item.name for item in (node / 'data').iterdir()), set(row['data_sessions']))
            self.assertTrue((node / 'assets/data').is_dir())
            self.assertTrue((node / 'cache/tmp').is_dir())
            destination = node / 'collection' / 'data' / row['obs11_record_session']
            self.assertTrue(destination.is_dir())
            self.assertEqual((destination.stat().st_uid, destination.stat().st_mode & 0o777), (2000, 0o700))
            from tools.sglang_env_s_obs11 import _install_status

            fixture = b'{"example":true}'
            _install_status(destination, fixture)
            with self.assertRaises(FileExistsError):
                _install_status(destination, b'{"changed":true}')
            record, = list(destination.iterdir())
            self.assertEqual(record.name, 'collection-status.json')
            self.assertEqual(record.read_bytes(), fixture)
            self.assertEqual((record.stat().st_uid, record.stat().st_mode & 0o777), (2000, 0o600))
            self.assertEqual(((node / 'data').stat().st_uid, (node / 'data').stat().st_mode & 0o777), (2000, 0o700))
            with self.assertRaises(FileExistsError):
                campaign.main(command)
            self.assertEqual(json.loads((node / 'stage.json').read_bytes()), proof)
