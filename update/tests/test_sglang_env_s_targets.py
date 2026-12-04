"""Exercise both saved-target bindings with EXAMPLE inputs and real rendered workloads."""
from contextlib import redirect_stdout
from copy import deepcopy
from io import StringIO
import json
import os
from pathlib import Path
import runpy
from tempfile import TemporaryDirectory
import tomllib
import unittest
from unittest.mock import patch

import yaml

from guard import application
from guard.collectors.file import load_bounded_json, load_environment, load_policy
from guard.collectors.model_mapping import validate_model_mapping
from guard.configuration import COLLECTION_DEPENDENCIES_OPTION, SGLANG_GATEWAY_PRODUCER_SHA256, SGLANG_GATEWAY_RECORD_PATH
from guard.adapters.engine_provider import get_provider
from guard.executors.registry import build_executor
from guard.executors import sglang_copy_mount
from guard.models import DataOrigin, Environment, ExecStatus, canonical_json, load_pack, sha256_hex
from tools import campaign_config, sglang_campaign as campaign, sglang_env_s_sessions as sessions
from tools import sglang_env_s_workloads as workloads, sglang_stage1


@unittest.skipUnless(os.name == 'posix', 'target fixture uses Linux session material')
class EnvironmentSTargetsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        root = Path(temp.name)
        cls.round_path = root / 'round'
        sessions.prepare(cls.round_path, delay_stage='model-load', delay_max_hold_ms=120000)
        cls.workloads = root / 'workloads'
        cls.index = workloads.render(cls.round_path, campaign.ROOT / 'examples/sglang-aws/environment-s-workloads.example.json',
                                     cls.workloads, campaign.read_spec())
        cls.images, _ = workloads._locks(campaign.read_spec())
        lock = load_bounded_json(workloads.LOCKS / 'model-lock-env-s.json')
        files = sorted(({key: row[key] for key in ('path', 'bytes', 'sha256')} for row in lock['files']),
                       key=lambda row: row['path'])
        cls.model_fixture = {'scope': 'all', 'files': files, 'file_count': len(files),
                             'total_bytes': sum(row['bytes'] for row in files),
                             'inventory_sha256': sha256_hex(canonical_json(files))}

    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.environments = self.root / 'environments'
        inputs = self._inputs('baseline')
        args = ['environment-s-environments', '--example', '--out', str(self.environments)]
        for key in ('node', 'model-inventory'):
            path = self.root / (key + '.json')
            path.write_bytes(canonical_json(inputs[key]))
            args.extend(['--' + key, str(path)])
        gpu = self.root / 'gpu.csv'
        gpu.write_text('NVIDIA L4, 620.70.06\n', encoding='utf-8')
        with redirect_stdout(StringIO()):
            campaign.main([*args, '--gpu-query', str(gpu)])

    def _inputs(self, side):
        row = self.index['sides'][side]
        rendered = yaml.safe_load((self.workloads / row['deployment']).read_bytes())
        probe = yaml.safe_load((self.workloads / row['probe']).read_bytes())
        engine = {'kind': 'Pod', **deepcopy(rendered['spec']['template'])}
        engine['metadata'].update(name='example-engine', namespace='serving-lab')
        probe['kind'] = 'Pod'
        pods = {'engine-pod': engine, 'probe-pod': probe}
        image = self.images[side]
        for index, (role, pod) in enumerate(pods.items(), 1):
            pod['metadata']['uid'] = f'00000000-0000-0000-0000-{index:012d}'
            pod['spec']['nodeName'] = 'example-l4'
            ready = role == 'probe-pod'
            pod['status'] = {'phase': 'Running', 'podIP': f'10.0.0.{index}',
                'conditions': [{'type': 'Ready', 'status': 'True' if ready else 'False'}], 'containerStatuses': [
                    {'name': role.removesuffix('-pod'), 'containerID': 'containerd://' + str(index) * 64,
                     'imageID': image['config_digest'], 'restartCount': 0, 'ready': ready,
                     'state': {'running': {'startedAt': '2026-12-01T12:00:00Z'}}}]}
        return {'namespace': {'kind': 'Namespace', 'metadata': {'name': 'serving-lab',
                    'uid': '00000000-0000-0000-0000-000000000003'}, 'status': {'phase': 'Active'}},
                'node': {'kind': 'Node', 'metadata': {'name': 'example-l4'}, 'status': {
                    'nodeInfo': {'architecture': 'amd64'}, 'allocatable': {'nvidia.com/gpu': '1'},
                    'conditions': [{'type': 'Ready', 'status': 'True'}]}},
                **pods, 'model-inventory': deepcopy(self.model_fixture)}

    def _command(self, side, values, out):
        paths = self.root / side
        paths.mkdir(exist_ok=True)
        args = ['environment-s-targets', '--workloads', str(self.workloads / 'workloads.json'), '--side', side,
                '--environment', str(self.environments / f'{side}-environment.json'), '--context', 'example',
                '--out', str(out), '--example']
        for key, value in values.items():
            path = paths / (key + '.json')
            path.write_bytes(canonical_json(value))
            args.extend(['--' + key, str(path)])
        gpu = paths / 'gpu.csv'
        gpu.write_text('NVIDIA L4, 620.70.06\n', encoding='utf-8')
        return [*args, '--gpu-query', str(gpu)]

    def test_explicit_managed_template_mount_is_bound_to_both_targets(self):
        from guard.adapters.sglang_templates import TEXT_TEMPLATE

        inputs = load_bounded_json(campaign.ROOT / 'examples/sglang-aws/environment-s-workloads.example.json')
        path = self.root / 'template-inputs.json'
        self.workloads = self.root / 'template-workloads'
        path.write_bytes(canonical_json({**inputs, 'template_fixture_sha256': 'f' * 64}))
        with self.assertRaisesRegex(ValueError, 'SGLANG_ENV_S_TEMPLATE_FIXTURE_UNAPPROVED'):
            workloads.render(self.round_path, path, self.workloads, campaign.read_spec())
        path.write_bytes(canonical_json({**inputs, 'template_fixture_sha256': TEXT_TEMPLATE['sha256']}))
        self.index = workloads.render(self.round_path, path, self.workloads, campaign.read_spec())
        for side in ('baseline', 'candidate'):
            with self.subTest(side=side):
                source = self._inputs(side)
                destination = self.root / (side + '-template-target')
                with redirect_stdout(StringIO()):
                    campaign.main(self._command(side, source, destination))
                result = load_bounded_json(destination / 'target.json')
                self.assertEqual(result['observed_version'], sessions.RELEASES[side])
                self.assertEqual(result['comparison_config']['launch']['chat_template'], TEXT_TEMPLATE)
                volume, mount = workloads._template_mount(workloads.NODE_ROOT / inputs['round_id'] / side)
                planned = source['engine-pod']['spec']
                self.assertIn(volume, planned['volumes'])
                self.assertIn(mount, next(x for x in planned['containers'] if x['name'] == 'engine')['volumeMounts'])

    def test_campaign_configures_both_environments_before_creating_candidate_target(self):
        baseline, candidate = (self.root / f'{side}-targets' / 'target.json' for side in ('baseline', 'candidate'))
        policy_bundle = self.root / 'policy'
        with redirect_stdout(StringIO()):
            campaign.main(['environment-s-policy', '--declarations',
                str(campaign.ROOT / 'examples/sglang-aws/environment-s-policy.example.json'),
                '--out', str(policy_bundle)])
            campaign.main(self._command('baseline', self._inputs('baseline'), baseline.parent))
        config = self.root / 'update.toml'
        policy = policy_bundle / 'policy.json'
        args = ['configure', '--policy', str(policy), '--environment-s-sessions',
                str(self.round_path), '--fragment', str(policy_bundle / 'policy-fragment.json'), '--out', str(config)]
        producer = self.root / 'request_records.py'
        dependencies = self.root / 'obs11-dependencies.json'
        declaration = {'access': {'check_id': 'OBS-01', 'observation': 'required_event_records'}}
        dependencies.write_bytes(canonical_json(declaration))
        producer.write_bytes(b'# EXAMPLE pinned Runtime Gateway producer\n')
        digest = sha256_hex(producer.read_bytes())
        args.extend(['--environment-s-obs01-producer', str(producer), '--environment-s-obs01-producer-sha256', digest,
                     '--environment-s-plt12-mounted-file', '--environment-s-obs11-dependencies', str(dependencies)])
        for side, target in (('baseline', baseline), ('candidate', candidate)):
            args.extend(['--' + side, str(self.environments / f'{side}-environment.json'),
                         f'--{side}-target', str(target), f'--{side}-startup-target',
                         str(target.with_name('startup-target.json'))])
        self.assertFalse(candidate.exists())
        with redirect_stdout(StringIO()):
            campaign.main(args)
        configured = tomllib.loads(config.read_text(encoding='utf-8'))
        update_options = configured['update']
        self.assertEqual(len(update_options['allowed_checks']), 44)
        self.assertIs(update_options['baseline_evidence_checkpoint'], True)
        for side, row in configured['sides'].items():
            sources = row['check_config']['OBS-01']
            expected = self.round_path / side / 'obs01-gateway-record' / 'obs01-original-record.json'
            self.assertEqual(Path(sources[SGLANG_GATEWAY_RECORD_PATH]), expected)
            self.assertEqual(sources[SGLANG_GATEWAY_PRODUCER_SHA256], digest)
            self.assertFalse(expected.exists())
            self.assertEqual(row['run_binding']['PLT-12']['record_producer'], str(sglang_copy_mount.SOURCE))
            self.assertNotEqual(row['run_binding']['PLT-12']['record_session'], row['run_binding']['OBS-01']['record_session'])
            self.assertEqual(row['check_config']['PLT-09']['record_delivery_session'],
                             row['run_binding']['OBS-11']['record_session'])
            for cid in ('REQ-01', 'REQ-03', 'REQ-13'):
                control = row['check_config'][cid]['gateway_route_control']
                self.assertEqual(control['session'], row['run_binding']['OBS-01']['record_session'])
                self.assertEqual(control['producer_sha256'], digest)
                self.assertEqual(Path(control['path']), expected.with_name('gateway-route-control.json'))
            material = load_bounded_json(self.round_path / side / sessions.RECEIPT)
            self.assertEqual(row['run_binding']['REQ-06'], {'record_session': material['stored_responses']['session']})
            self.assertNotIn('PLT-07', row['run_binding'])
            self.assertEqual(row['check_config']['OBS-11'][COLLECTION_DEPENDENCIES_OPTION], declaration)
        self.assertNotEqual(configured['sides']['baseline']['run_binding']['OBS-01']['record_session'],
                            configured['sides']['candidate']['run_binding']['OBS-01']['record_session'])
        audit_file = self.root / 'example-audit.json'
        with redirect_stdout(StringIO()):
            sglang_stage1.main(['--baseline', str(self.environments / 'baseline-environment.json'),
                '--candidate', str(self.environments / 'candidate-environment.json'), '--policy', str(policy),
                '--config', str(config), '--out', str(audit_file)])
        audit = json.loads(audit_file.read_bytes())
        self.assertEqual(audit['constructed_execution_rows'], 88)
        self.assertTrue(audit['input_assessment']['product_selected_all_checks'])
        self.assertFalse(audit['input_assessment']['execution_ready_from_product_preflight'])
        freshness, = [row for row in audit['input_assessment']['declared_inputs']
                      if row['check'] == 'candidate-target-freshness']
        self.assertTrue(freshness['ok'])
        errors = {row['check']: row['detail'] for row in audit['input_assessment']['declared_inputs'] if not row['ok']}
        self.assertNotIn('inputs:baseline/LIF-14', errors)
        self.assertEqual(errors['inputs:candidate/LIF-14'], 'PROFILER_CANDIDATE_TARGET_DEFERRED')
        self.assertNotIn('inputs:baseline/SUP-13', errors)
        self.assertEqual(errors['inputs:candidate/SUP-13'], 'MODEL_TEMPLATE_CANDIDATE_TARGET_DEFERRED')
        self.assertNotIn('inputs:baseline/REQ-20', errors)
        self.assertEqual(errors['inputs:candidate/REQ-20'], 'GRAPH_BOOT_LOG_CANDIDATE_TARGET_DEFERRED')
        for cid in sorted(sessions.CONTENT_ADDRESSED_CHECKS):
            self.assertNotIn('inputs:baseline/' + cid, errors)
            self.assertEqual(errors['inputs:candidate/' + cid], 'SGLANG_SUPPLY_CANDIDATE_TARGET_DEFERRED')
        for cid in ('LIF-03', 'LIF-04', 'OBS-02', 'PLT-02', 'PLT-06', 'REQ-09', 'REQ-10', 'REQ-11'):
            self.assertEqual(errors['inputs:candidate/' + cid], 'SGLANG_NORMAL_CANDIDATE_TARGET_DEFERRED')
        self.assertEqual(errors['inputs:baseline/SUP-10'], 'KUBERNETES_SCOPED_TARGET_INVALID')
        self.assertEqual(errors['inputs:candidate/SUP-10'], 'PLUGIN_INVENTORY_CANDIDATE_TARGET_DEFERRED')
        self.assertNotIn('inputs:baseline/OBS-01', errors)
        self.assertEqual(errors['inputs:candidate/OBS-01'], 'REVIEWED_RECORD_CANDIDATE_TARGET_DEFERRED')
        self.assertNotIn('inputs:baseline/PLT-12', errors)
        self.assertEqual(errors['inputs:candidate/PLT-12'], 'REVIEWED_RECORD_CANDIDATE_TARGET_DEFERRED')
        self.assertNotIn('inputs:baseline/PLT-09', errors)
        self.assertNotIn('inputs:candidate/PLT-09', errors)
        self.assertNotIn('inputs:baseline/REQ-06', errors)
        self.assertEqual(errors['inputs:candidate/REQ-06'], 'STORED_RESPONSE_CANDIDATE_TARGET_DEFERRED')
        self.assertEqual(errors['inputs:baseline/PLT-07'], 'KUBERNETES_SCOPED_TARGET_INVALID')
        self.assertEqual(errors['inputs:candidate/PLT-07'], 'CILIUM_CANDIDATE_TARGET_DEFERRED')
        staged_controls = {
            'LIF-07': 'STARTUP_ADMISSION_CANDIDATE_TARGET_DEFERRED',
            'LIF-12': 'REQUEST_CONTROL_CANDIDATE_TARGET_DEFERRED',
            'REQ-05': 'MODEL_SELECTION_CANDIDATE_TARGET_DEFERRED',
            'REQ-12': 'REQUEST_CONTROL_CANDIDATE_TARGET_DEFERRED',
        }
        for cid, reason in staged_controls.items():
            self.assertNotIn(f'inputs:baseline/{cid}', errors)
            self.assertEqual(errors[f'inputs:candidate/{cid}'], reason)
        for cid in ('SUP-05', 'SUP-09', 'SUP-11'):
            self.assertNotIn(f'inputs:baseline/{cid}', errors)
            self.assertEqual(errors[f'inputs:candidate/{cid}'], 'SUPPLY_INPUT_CANDIDATE_TARGET_DEFERRED')
        for side in ('baseline', 'candidate'):
            for cid in ('REQ-01', 'REQ-03', 'REQ-13'):
                self.assertNotIn(f'inputs:{side}/{cid}', errors)
        delivery = next(row for row in audit['checks'] if row['check_id'] == 'PLT-09')
        self.assertEqual({row['executor_class'] for row in delivery['sides'].values()},
                         {'KubernetesRecordDeliveryExecutor'})
        rows_by_id = {row['check_id']: row for row in audit['checks']}
        self.assertEqual({row['executor_class'] for row in rows_by_id['REQ-13']['sides'].values()},
                         {'KubernetesGatewayRouteControlExecutor'})
        for cid in ('REQ-11', 'REQ-13'):
            self.assertEqual(rows_by_id[cid]['implementation_status'], 'PARTIAL_SCOPED_PATH')
        self.assertFalse(candidate.exists())
        premature = candidate.with_name('startup-target.json')
        premature.parent.mkdir()
        premature.write_bytes(b'{}')
        pack = load_pack(campaign.ROOT / 'packs/PACK-BASELINE')
        envs = [load_environment(self.environments / f'{side}-environment.json') for side in sessions.RELEASES]
        declared_policy = load_policy(policy, pack)
        damaged = deepcopy(configured)
        candidate_config = damaged['sides']['candidate']
        wrong = self.root / 'wrong-scenario.json'
        scenario = load_bounded_json(candidate_config['run_binding']['LIF-07']['scenario'])
        scenario['stage'] = 'worker-ready'
        wrong.write_bytes(canonical_json(scenario))
        candidate_config['run_binding']['LIF-07']['scenario'] = str(wrong)
        for cid in ('REQ-05', 'REQ-12', 'LIF-12'):
            candidate_config['check_config'][cid]['prepared'] = str(self.round_path / 'baseline' / sessions.RECEIPT)
        wrong_stream = deepcopy(declared_policy.values)
        wrong_stream['LIF-04']['buffer_close_max_reads'] = wrong_stream['LIF-04']['buffer_read_max_reads']
        invalid_policy = declared_policy.model_copy(update={'values': wrong_stream}).seal()
        blocked = application.update_readiness(pack, envs, invalid_policy, damaged)
        failures = {row['check']: row['detail'] for row in blocked['checks'] if not row['ok']}
        self.assertEqual(failures['candidate-target-freshness'], 'KUBERNETES_CANDIDATE_BINDING_MUST_BE_FRESH')
        self.assertEqual(failures['inputs:candidate/REQ-05'], 'SGLANG_MODEL_CONTROL_SCOPE_INVALID')
        self.assertEqual(failures['inputs:candidate/REQ-12'], 'SGLANG_REQUEST_CONTROL_SCOPE_INVALID')
        self.assertEqual(failures['inputs:candidate/LIF-12'], 'SGLANG_REQUEST_CONTROL_SCOPE_INVALID')
        self.assertEqual(failures['inputs:candidate/LIF-07'], 'SGLANG_INITIALIZATION_SCENARIO_POLICY_MISMATCH')
        self.assertEqual(failures['inputs:candidate/LIF-04'], 'STREAM_BUFFER_POLICY_INVALID')
        premature.unlink()
        premature.parent.rmdir()
        with redirect_stdout(StringIO()):
            campaign.main(self._command('candidate', self._inputs('candidate'), candidate.parent))
        expected = load_environment(self.environments / 'candidate-environment.json')
        self.assertEqual(load_bounded_json(candidate)['environment_ref'], expected.ref().model_dump(mode='json'))
        from guard.configuration import for_check, for_side
        from guard.executors import registry, run_binding
        from guard.models import utcnow

        effective = for_side(configured, 'candidate')
        for cid in staged_controls:
            with self.subTest(bound_candidate=cid):
                check = pack.checks[cid]
                per_check = for_check(effective, check.executor, cid)
                settings = per_check[check.executor]
                target = load_bounded_json(settings['target'])
                binding, values = run_binding.effective_values(check, settings, expected,
                    declared_policy.values.get(cid, {}), side='candidate', attempt_id=None, issued_at=utcnow(),
                    valid_from=declared_policy.valid_from, valid_until=declared_policy.valid_until,
                    run_cfg=run_binding.run_config(effective, cid), policy_ref=declared_policy.ref())
                target_digests = [digest for key, digest in binding['files'].items() if key.endswith('_target_sha256')]
                self.assertEqual(target_digests, [sha256_hex(canonical_json(target))])
                executor = registry.build_executor(check.executor, 'kubernetes', per_check,
                    engine=expected.engine.name, version=expected.engine.version)
                executor.validate_policy(check, values)

    def test_cilium_agent_is_bound_to_the_same_node_in_both_saved_targets(self):
        from tests.test_kubernetes_passive_egress_policy import AGENT_POD, Cluster, _inputs as cilium_fixture

        for side, version in sessions.RELEASES.items():
            _, agent_view, _ = cilium_fixture(self.root, version)
            documents = self._inputs(side)
            agent_view['cilium_agent']['node'] = documents['node']['metadata']['name']
            runner = Cluster(agent_view).runner
            for name, command in {
                'cilium-namespace': ['get', 'namespace', 'kube-system', '-o', 'json'],
                'cilium-daemonset': ['--namespace=kube-system', 'get', 'daemonset', 'cilium', '-o', 'json'],
                'cilium-pod': ['--namespace=kube-system', 'get', 'pod', AGENT_POD, '-o', 'json'],
            }.items():
                result = runner(['kubectl', '--context=fixture-context', '--request-timeout=5s', *command])
                documents[name] = json.loads(result['stdout_bytes'])
            with self.subTest(side=side), redirect_stdout(StringIO()):
                out = self.root / (side + '-cilium-target')
                campaign.main(self._command(side, documents, out))
                target = load_bounded_json(out / 'target.json')
                self.assertEqual(target['cilium_agent'], agent_view['cilium_agent'])
                example_env = load_environment(out / 'environment.json')
                shape = dict(target)
                self.assertIs(shape.pop('synthetic'), True)
                self.assertIs(example_env.data_origin, DataOrigin.EXAMPLE)
                shaped_bytes = canonical_json(shape)
                # Exercise the same field validation on a disposable fixture. The saved
                # target remains EXAMPLE and no ownership or GPU evidence is produced.
                for cid in ('SUP-10', 'REQ-09', 'PLT-07', 'LIF-03', 'OBS-02'):
                    with self.subTest(target_shape=cid):
                        self.assertEqual(application._scoped_target_sha256(shaped_bytes, example_env, scoped_check=cid),
                                         sha256_hex(shaped_bytes))
                sampling_fixture = self.root / (side + '-sampling-fixture.json')
                sampling_fixture.write_bytes(shaped_bytes)
                sampling = build_executor('sampling_validation', 'kubernetes', {'sampling_validation': {
                    'target': str(sampling_fixture), 'normal_sampling_only': True}}, engine='sglang', version=version)
                check = load_pack(campaign.ROOT / 'packs/PACK-BASELINE').checks['REQ-10']
                sampling.prepared_normal_sampling(check, example_env,
                    {'allowed_sampling_options': ['temperature', 'top_p', 'max_tokens', 'min_tokens'],
                     'rejection_codes': ['400', '422']}, expected_target_sha256=sha256_hex(shaped_bytes))
                preparation = load_bounded_json(out / 'target-preparation.json')
                self.assertEqual(preparation['inputs_sha256']['cilium-pod'],
                                 sha256_hex(canonical_json(documents['cilium-pod'])))
                documents['cilium-pod']['spec']['nodeName'] = 'different-node'
                rejected = self.root / (side + '-invalid-cilium-target')
                with self.assertRaisesRegex(ValueError, 'SGLANG_ENV_S_CILIUM_AGENT_UNVERIFIED'):
                    campaign.main(self._command(side, documents, rejected))
                self.assertFalse(rejected.exists())

    def test_supply_input_snapshot_binds_material_and_process_in_both_releases(self):
        from guard.core.run import _normalize
        from guard.judges.rule_table import RuleTableJudge
        from guard.models import Verdict
        from tests.builders import evidence

        pack = load_pack(campaign.ROOT / 'packs/PACK-BASELINE')
        for side, version in sessions.RELEASES.items():
            data = self._inputs(side)
            output = self.root / f'{side}-supply-targets'
            with redirect_stdout(StringIO()):
                campaign.main(self._command(side, data, output))
            path = output / 'target.json'
            env = load_environment(output / 'environment.json')
            target = load_bounded_json(path)
            engine = data['engine-pod']
            engine['status']['conditions'][0]['status'] = 'True'
            engine['status']['containerStatuses'][0]['ready'] = True
            for cid in ('SUP-05', 'SUP-09', 'SUP-11'):
                with self.subTest(side=side, check_id=cid):
                    check = pack.checks[cid]
                    strategy = get_provider('sglang').evidence_contract('normal_supply_input_snapshot', env, cid)
                    compile(strategy['reader'], '<supply-input-reader>', 'exec')
                    value = {**strategy['config'], 'expected_architecture': True, 'auto_map_present': False}
                    if cid == 'SUP-11':
                        invocation = [*strategy['command'][1:], *target['comparison_config']['launch']['argv']]
                        value = {'first_argument_is_python3': True, 'start_ticks': 8, 'pid_namespace': 12,
                            'executable_sha256': 'a' * 64,
                            'argument_list_sha256': sha256_hex(b'\0'.join(arg.encode() for arg in invocation))}
                    packets = {strategy['reader']: {'schema': 'guard-sglang-supply-input-snapshot/1', 'value': value}}
                    if cid == 'SUP-09':
                        profile = strategy['source_profile']
                        packets[profile['inventory_script']] = {'schema': 'guard-sglang-installed-image-inventory/1',
                            'packages': {'sglang': [version]}, 'runtime_qualified': False, 'engine_started': False,
                            'gpu_execution': False, 'diagnostics': [],
                            'sources': [{'path': name, 'status': 'READ', **row}
                                        for name, row in profile['sources'].items()]}

                    def runner(argv, **kwargs):
                        self.assertNotIn('input_bytes', kwargs)
                        if 'namespaces' in argv:
                            document = data['namespace']
                        elif 'get' in argv:
                            document = engine if engine['metadata']['name'] in argv else data['probe-pod']
                        else:
                            self.assertIn('exec', argv)
                            document = packets[argv[-1]]
                        return {'returncode': 0, 'stdout_bytes': canonical_json(document),
                                'capture': {'complete': True}}

                    options = {'normal_supply_input_snapshot_only': True, 'target': str(path)}
                    executor = build_executor('supply_boot', 'kubernetes', {'supply_boot': options,
                        '_kubernetes_target_sha256': sha256_hex(canonical_json(target))}, engine='sglang', version=version)
                    executor.runner = runner
                    draft = executor.run(check, env, {}, None, self.root / f'supply-{side}-{cid}')
                    captured = load_bounded_json(draft.artifacts[0].path)
                    self.assertIsNotNone(captured['observation'], captured)
                    self.assertEqual(draft.data_origin, DataOrigin.EXAMPLE)
                    obs = _normalize(check, draft)['observations']
                    evd = evidence(check_id=cid, observations=obs, normal=draft.normal_control.model_dump())
                    self.assertIs(RuleTableJudge().judge(check, evd, check.judge.params, {}).verdicts['security'],
                                  Verdict.UNKNOWN)
                    if cid == 'SUP-11':
                        value['argument_list_sha256'] = 'f' * 64
                    elif cid == 'SUP-09':
                        packets[profile['inventory_script']]['sources'][0]['sha256'] = 'f' * 64
                    else:
                        value['sha256'] = 'f' * 64
                    draft = executor.run(check, env, {}, None, self.root / f'supply-invalid-{side}-{cid}')
                    self.assertFalse(draft.observations['supply_boot_sessions'].collected)

    def test_model_template_snapshot_rechecks_current_mount_sources_and_file_digests(self):
        pack = load_pack(campaign.ROOT / 'packs/PACK-BASELINE')
        policy, _ = campaign_config.enterprise_policy_values(pack, ['SUP-13'])
        for side, version in sessions.RELEASES.items():
            with self.subTest(side=side), redirect_stdout(StringIO()):
                data = self._inputs(side)
                output = self.root / f'{side}-template-targets'
                campaign.main(self._command(side, data, output))
                target_path = output / 'target.json'
                prepared_path = self.round_path / side / sessions.RECEIPT
                prepared = load_bounded_json(prepared_path)
                env = load_environment(output / 'environment.json')
                expected = load_bounded_json(target_path)['comparison_config']['launch']['model_template_supply']['files']
                strategy = get_provider('sglang').evidence_contract('model_template_supply', env, prepared)
                source = strategy['source_profile']
                reader = data['probe-pod']
                engine = data['engine-pod']
                engine['status']['conditions'][0]['status'] = 'True'
                engine['status']['containerStatuses'][0]['ready'] = True
                packets = {
                    source['inventory_script']: {'schema': 'guard-sglang-installed-image-inventory/1',
                        'packages': {'sglang': [version]}, 'runtime_qualified': False, 'engine_started': False,
                        'gpu_execution': False, 'diagnostics': [],
                        'sources': [{'path': path, 'status': 'READ', **row} for path, row in source['sources'].items()]},
                    strategy['bootstrap_assets']['reader']['inventory_script']: {
                        'schema': 'guard-sglang-combined-asset-inventory/1', 'mountinfo_sha256': 'b' * 64,
                        'producer_authenticated': False, 'assets': {key: {**row, 'mount_readonly': True}
                            for key, row in {**prepared['assets'], **prepared['private_files']}.items()}},
                    strategy['model_reader']['inventory_script']: {'schema': 'guard-model-template-inventory/1',
                        'files': {key: {**row, 'template_text_sha256': 'a' * 64} for key, row in expected.items()}},
                }
                observed_scripts = []

                def runner(argv, **kwargs):
                    self.assertNotIn('input_bytes', kwargs)
                    if 'namespaces' in argv:
                        document = data['namespace']
                    elif 'get' in argv:
                        document = engine if engine['metadata']['name'] in argv else reader
                    else:
                        self.assertIn('exec', argv)
                        document = packets[argv[-1]]
                        observed_scripts.append(document['schema'])
                    return {'returncode': 0, 'stdout_bytes': canonical_json(document), 'capture': {'complete': True}}

                options = {'model_template_snapshot_only': True, 'target': str(target_path), 'prepared': str(prepared_path)}
                executor = build_executor('template_validation', 'kubernetes', {'template_validation': options},
                                          engine='sglang', version=version)
                executor.runner = runner
                workdir = self.root / f'work-{side}'
                workdir.mkdir()
                draft = executor.run(pack.checks['SUP-13'], env, policy['SUP-13'], None, workdir)
                self.assertIs(draft.status, ExecStatus.COMPLETED)
                self.assertIs(draft.data_origin, DataOrigin.EXAMPLE)
                self.assertFalse(draft.observations['template_identity_verified'].collected)
                self.assertFalse(draft.observations['template_sandbox_scope_complete'].value)
                summary = load_bounded_json(draft.artifacts[0].path)
                self.assertTrue(summary['model_files_verified'])
                self.assertFalse(summary['observed_template_selection'])
                self.assertEqual(observed_scripts[-1], 'guard-model-template-inventory/1')

                packets[strategy['model_reader']['inventory_script']]['files']['chat_template.json']['sha256'] = 'f' * 64
                drift = self.root / f'drift-{side}'
                drift.mkdir()
                result = executor.run(pack.checks['SUP-13'], env, policy['SUP-13'], None, drift)
                self.assertIs(result.status, ExecStatus.ABORTED)
                self.assertFalse(load_bounded_json(result.artifacts[0].path)['model_files_verified'])

    def test_model_template_reader_returns_only_hashes_and_rejects_a_symlink(self):
        source = campaign.ROOT / 'src/guard/adapters/assets/sglang_model_template_inventory_v1.py.txt'
        inventory = runpy.run_path(str(source))['inventory']
        marker = 'example-metadata-template'
        names = ('chat_template.json', 'tokenizer_config.json')
        for name in names:
            (self.root / name).write_bytes(canonical_json({'chat_template': marker}))
        snapshot = inventory(self.root)
        self.assertNotIn(marker.encode(), canonical_json(snapshot))
        self.assertTrue(all(row['template_text_sha256'] == sha256_hex(marker.encode())
                            for row in snapshot['files'].values()))
        (self.root / names[0]).unlink()
        (self.root / names[0]).symlink_to(names[1])
        with self.assertRaises(OSError):
            inventory(self.root)

    def test_cli_binds_running_engine_and_ready_probe_for_both_versions(self):
        for side, version in sessions.RELEASES.items():
            output = self.root / f'output-{side}'
            command = self._command(side, self._inputs(side), output)
            with redirect_stdout(StringIO()) as printed:
                campaign.main(command)
            line = json.loads(printed.getvalue())
            self.assertEqual((line['side'], line['version'], line['data_origin']), (side, version, 'EXAMPLE'))
            self.assertFalse(line['live_cluster_contacted'])
            environment = load_environment(output / 'environment.json')
            prepared = self.environments / f'{side}-environment.json'
            self.assertEqual((output / 'environment.json').read_bytes(), prepared.read_bytes())
            self.assertIs(environment.data_origin, DataOrigin.EXAMPLE)
            self.assertEqual(environment.model.inventory_sha256, self.model_fixture['inventory_sha256'])
            self.assertEqual(environment.runtime.driver, '620.70.06')
            target = load_bounded_json(output / 'target.json')
            self.assertEqual(validate_model_mapping(environment, target['model_mapping'])['served_model_name'], 'test-model')
            self.assertTrue(target['synthetic'])
            self.assertEqual({**target, 'lab': True}, load_bounded_json(output / 'startup-target.json'))
            proof = load_bounded_json(output / 'target-preparation.json')
            self.assertFalse(proof['installed_engine_version_verified'])
            self.assertFalse(proof['gateway_verified'])
            for name, digest in proof['files'].items():
                self.assertEqual(sha256_hex((output / name).read_bytes()), digest)
            with self.assertRaisesRegex(SystemExit, 'SGLANG_CAMPAIGN_OUTPUT_EXISTS'):
                campaign.main(command)

    def test_cli_rejects_stale_or_inconsistent_inputs_before_writing_a_target(self):
        mutations = {
            'role': (lambda x: x['probe-pod']['metadata']['labels'].update({'guard.run': 'other'})),
            'restart': (lambda x: x['engine-pod']['status']['containerStatuses'][0].update(restartCount=1)),
            'unready-probe': (lambda x: x['probe-pod']['status']['containerStatuses'][0].update(ready=False)),
            'node': (lambda x: x['probe-pod']['spec'].update(nodeName='remote-l4')),
            'gpu': (lambda x: x['node']['status']['allocatable'].update({'nvidia.com/gpu': '2'})),
            'profiler-mount': (lambda x: x['engine-pod']['spec']['containers'][0]['volumeMounts'].pop()),
            'image-id': (lambda x: x['engine-pod']['status']['containerStatuses'][0].update(imageID='sha256:' + '0' * 64)),
            'snapshot': (lambda x: x['model-inventory']['files'][0].update(sha256='0' * 64)),
        }
        for case, mutate in mutations.items():
            with self.subTest(case=case):
                output = self.root / f'bad-{case}'
                values = self._inputs('baseline')
                mutate(values)
                with self.assertRaises(ValueError):
                    campaign.main(self._command('baseline', values, output))
                self.assertFalse(output.exists())
        output = self.root / 'wrong-environment'
        command = self._command('baseline', self._inputs('baseline'), output)
        command[command.index('--environment') + 1] = str(self.environments / 'candidate-environment.json')
        with self.assertRaisesRegex(ValueError, 'SGLANG_ENV_S_TARGET_ENVIRONMENT_MISMATCH'):
            campaign.main(command)
        self.assertFalse(output.exists())

    def _gateway_inputs(self, side):
        pod_inputs = self._inputs(side)
        prepared = self.root / f'{side}-targets'
        with redirect_stdout(StringIO()):
            campaign.main(self._command(side, pod_inputs, prepared))
        target = load_bounded_json(prepared / 'target.json')
        engine = target['kubernetes']['engine']
        pod = deepcopy(pod_inputs['probe-pod'])
        image = 'serving-gateway@sha256:' + 'd' * 64
        image_id = 'sha256:' + 'e' * 64
        pod['metadata'].update(name='example-gateway', uid='00000000-0000-0000-0000-000000000004',
                               labels={'app': 'serving-gateway'})
        pod['spec']['serviceAccountName'] = 'gateway'
        pod['spec']['containers'][0].update(name='gateway', image=image)
        pod['status'].update(podIP='10.0.0.4')
        pod['status']['containerStatuses'][0].update(name='gateway', imageID=image_id, containerID='containerd://' + '4' * 64)
        service_uid = '00000000-0000-0000-0000-000000000005'
        service = {'kind': 'Service', 'metadata': {'name': 'serving-engine', 'namespace': 'serving-lab', 'uid': service_uid},
                   'spec': {'selector': {'app': 'serving-engine'}, 'ports': [{'port': 8000, 'name': 'http'}]}}
        slice_row = {'kind': 'EndpointSlice', 'metadata': {'namespace': 'serving-lab',
                    'labels': {'kubernetes.io/service-name': 'serving-engine'},
                    'ownerReferences': [{'kind': 'Service', 'name': 'serving-engine', 'uid': service_uid}]},
                    'addressType': 'IPv4', 'ports': [{'name': 'http', 'port': 8000}],
                    'endpoints': [{'addresses': [engine['pod_ip']], 'conditions': {'ready': True, 'terminating': False},
                                   'targetRef': {'kind': 'Pod', 'namespace': 'serving-lab',
                                                 'name': engine['pod'], 'uid': engine['pod_uid']}}]}
        expected = {'schema': 'guard-sglang-env-s-gateway-expectations/1', 'environment': 'example-lab',
                    'gateway_image': image, 'gateway_config_digest': image_id, 'bundle_id': 'example-bundle',
                    'bundle_sha256': 'c' * 64, 'target_id': 'example-' + side,
                    'role_key_env': {'viewer': 'SGLANG_EXAMPLE_VIEWER', 'inference': 'SGLANG_EXAMPLE_INFERENCE'}}
        status = {'status': 'ok', 'environment': expected['environment'], 'backend_kind': 'sglang',
                  'gateway': {'host': '127.0.0.1', 'port': 8080},
                  'policy': {'profile': 'default', 'test_only': False, 'passthrough_count': 0, 'valid': True,
                             'gateway_active': True, 'target_id': expected['target_id'], 'approval': {'state': 'verified'}},
                  'backend': {'healthy': True, 'base_url': 'http://serving-engine.serving-lab.svc.cluster.local:8000',
                              'health_path': '/ready'},
                  'auth': {'state': 'ok', 'method': 'bearer_sha256',
                           'route_roles': {'GET /api/*': ['viewer'], 'POST /v1/chat/completions': ['inference']}},
                  'policy_bundle': {'bundle_id': expected['bundle_id'], 'sha256': expected['bundle_sha256']},
                  'target': {'registration': 'ok', 'target_id': expected['target_id'], 'gateway_hold': None,
                             'verification': {'state': 'ok'}, 'instance': {'state': 'ok', 'current': deepcopy(engine)}}}
        return {'gateway-before': pod, 'gateway-after': deepcopy(pod), 'namespace': pod_inputs['namespace'],
                'service': service, 'endpoint-slices': {'kind': 'EndpointSliceList', 'items': [slice_row]},
                'expectations': expected, 'status': status, 'target': target,
                'environment': json.loads((prepared / 'environment.json').read_bytes())}

    def _gateway_command(self, documents, output):
        inputs = output.with_name(output.name + '-inputs')
        inputs.mkdir()
        args = ['environment-s-gateway', '--out', str(output)]
        for name, value in documents.items():
            path = inputs / f'{name}.json'
            path.write_bytes(canonical_json(value))
            args.extend(['--' + name, str(path)])
        return args

    def test_gateway_preparation_matches_strict_status_and_engine_generation_for_both_versions(self):
        for side in sessions.RELEASES:
            with self.subTest(side=side), redirect_stdout(StringIO()):
                output = self.root / f'{side}-gateway'
                values = self._gateway_inputs(side)
                campaign.main(self._gateway_command(values, output))
                record = load_bounded_json(output / 'gateway-preparation.json')
                self.assertEqual(record['data_origin'], 'EXAMPLE')
                self.assertEqual(record['environment_ref'], values['target']['environment_ref'])
                self.assertEqual(record['target_sha256'], sha256_hex(canonical_json(values['target'])))
                self.assertEqual(record['gateway_access']['bind_host'], '127.0.0.1')
                self.assertFalse(record['credentials_verified'])
                self.assertFalse(record['inference_observed'])
                self.assertFalse(record['gpu_execution'])

    def test_gateway_preparation_accepts_the_locked_engine_config_digest(self):
        for side, image in workloads._locks(campaign.read_spec())[0].items():
            with self.subTest(side=side), redirect_stdout(StringIO()):
                values = self._gateway_inputs(side)
                values['status']['target']['instance']['current']['image'] = image['config_digest']
                output = self.root / f'{side}-gateway-config-digest'
                campaign.main(self._gateway_command(values, output))
                self.assertTrue((output / 'gateway-preparation.json').is_file())

    def test_gateway_preparation_rejects_mismatched_evidence_before_publication(self):
        original = self._gateway_inputs('baseline')
        cases = (
            ('gateway-restart', lambda x: x['gateway-after']['status']['containerStatuses'][0].update(restartCount=1)),
            ('engine-pod', lambda x: x['status']['target']['instance']['current'].update(pod_uid='other')),
            ('engine-image', lambda x: x['status']['target']['instance']['current'].update(image='sha256:' + '0' * 64)),
            ('stale-endpoint', lambda x: x['endpoint-slices']['items'][0]['endpoints'][0].update(addresses=['10.0.0.7'])),
            ('ambiguous-endpoint', lambda x: x['endpoint-slices'].update(items=x['endpoint-slices']['items'] * 2)),
            ('policy', lambda x: x['status']['policy'].update(profile='zeroday-lab')),
            ('unapproved-bundle', lambda x: x['status']['policy_bundle'].update(sha256='1' * 64)),
            ('missing-viewer', lambda x: x['status']['auth']['route_roles'].pop('GET /api/*')),
            ('malformed-viewer', lambda x: x['status']['auth']['route_roles'].update({'GET /api/*': 'viewer-audit'})),
        )
        for name, mutate in cases:
            with self.subTest(name=name):
                values = deepcopy(original)
                mutate(values)
                output = self.root / name
                with self.assertRaisesRegex(ValueError, 'SGLANG_ENV_S_GATEWAY_'):
                    campaign.main(self._gateway_command(values, output))
                self.assertFalse(output.exists())

    def test_gateway_status_reads_only_loopback_and_keeps_viewer_token_out_of_files(self):
        values = self._gateway_inputs('baseline')
        expected = self.root / 'expectations.json'
        expected.write_bytes(canonical_json(values['expectations']))
        token = 'mock-token-for-status-only'
        with patch.dict(os.environ, {'SGLANG_EXAMPLE_VIEWER': token}), \
                patch('tools.sglang_env_s_gateway.HTTPConnection') as connection, redirect_stdout(StringIO()):
            response = connection.return_value.getresponse.return_value
            response.status = 200
            response.read.return_value = canonical_json(values['status'])
            output = self.root / 'captured'
            args = ['environment-s-gateway-status', '--expectations', str(expected), '--port', '18080', '--out', str(output)]
            campaign.main(args)
            connection.assert_called_once_with('127.0.0.1', 18080, timeout=5)
            connection.return_value.request.assert_called_once_with('GET', '/api/status', headers={
                'Authorization': 'Bearer ' + token, 'Accept': 'application/json'})
            self.assertEqual(load_bounded_json(output / 'gateway-status.json'), values['status'])
            collector_status = {'collectors': [], 'generated_at': '2026-12-02T00:00:00Z'}
            response.read.return_value = canonical_json(collector_status)
            collectors = self.root / 'collectors'
            campaign.main([*args[:-1], str(collectors), '--kind', 'collectors'])
            connection.return_value.request.assert_called_with('GET', '/api/collectors', headers={
                'Authorization': 'Bearer ' + token, 'Accept': 'application/json'})
            self.assertEqual(load_bounded_json(collectors / 'collector-status.json'), collector_status)
            escaped_token = ''.join(f'\\u{ord(char):04x}' for char in token)
            response.read.return_value = ('{"reflected":"' + escaped_token + '"}').encode('ascii')
            rejected = self.root / 'reflected'
            with self.assertRaisesRegex(ValueError, 'SGLANG_ENV_S_GATEWAY_STATUS_DOCUMENT_INVALID'):
                campaign.main([*args[:-1], str(rejected)])
            self.assertFalse(rejected.exists())

    def test_gateway_normal_body_capture_preserves_bytes_without_the_inference_key(self):
        from tools import sglang_env_s_gateway

        documents = self._gateway_inputs('candidate')
        # A mocked HTTP connection exercises the declared-input branch without a live Gateway.
        env = Environment.model_validate(documents['environment']).model_copy(
            update={'data_origin': DataOrigin.DECLARED}).seal()
        documents['environment'] = env.to_dict()
        target = documents['target']
        target.pop('synthetic')
        target['environment_ref'] = target['model_mapping']['environment_ref'] = env.ref().model_dump(mode='json')
        model = target['model_mapping']['served_model_name']
        preparation = self.root / 'gateway-ready'
        with redirect_stdout(StringIO()):
            campaign.main(self._gateway_command(documents, preparation))
        target_path, env_path = self.root / 'capture-target.json', self.root / 'capture-environment.json'
        target_path.write_bytes(canonical_json(target))
        env_path.write_bytes(canonical_json(env.to_dict()))
        token = 'example-inference-test-token'
        raw = b' ' + canonical_json({'model': model, 'choices': [{'finish_reason': 'stop',
            'message': {'role': 'assistant', 'content': 'hello'}}],
            'usage': {'prompt_tokens': 1, 'completion_tokens': 1, 'total_tokens': 2}})
        request_id = 'mock-gateway-request-id'
        output = self.root / 'response-capture'
        args = ['environment-s-gateway-response', '--gateway', str(preparation / 'gateway-preparation.json'),
                '--target', str(target_path), '--environment', str(env_path), '--port', '18080', '--out', str(output)]
        with patch.dict(os.environ, {'SGLANG_EXAMPLE_INFERENCE': token}), \
                patch('tools.sglang_env_s_gateway.HTTPConnection') as connection, redirect_stdout(StringIO()) as displayed:
            response = connection.return_value.getresponse.return_value
            response.status = 200
            response.getheaders.return_value = [('X-Request-ID', request_id)]
            response.read.return_value = raw
            campaign.main(args)
            connection.assert_called_once_with('127.0.0.1', 18080, timeout=10)
            connection.return_value.request.assert_called_once_with('POST', '/v1/chat/completions',
                body=canonical_json({'model': model, 'messages': [{'role': 'user', 'content': 'hello'}],
                                     'max_tokens': 1, 'stream': False}),
                headers={'Authorization': 'Bearer ' + token, 'Content-Type': 'application/json'})
            receipt = load_bounded_json(output / sglang_env_s_gateway.RESPONSE_CAPTURE_FILE)
            self.assertEqual(receipt['request_sha256'], sha256_hex(request_id.encode()))
            self.assertEqual(receipt['response_body_sha256'], sha256_hex(raw))
            self.assertEqual((output / sglang_env_s_gateway.RESPONSE_BODY_FILE).read_bytes(), raw)
            self.assertNotIn(token, displayed.getvalue())
            self.assertNotIn(token.encode(), (output / sglang_env_s_gateway.RESPONSE_CAPTURE_FILE).read_bytes())
            refused = self.root / 'ambiguous-response'
            response.getheaders.return_value.append(('x-request-id', request_id))
            with self.assertRaisesRegex(ValueError, 'SGLANG_ENV_S_GATEWAY_RESPONSE_HTTP_UNVERIFIED'):
                campaign.main([*args[:-1], str(refused)])
            self.assertFalse(refused.exists())
