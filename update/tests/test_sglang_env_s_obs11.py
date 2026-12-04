"""Actual Linux file path and Runtime management record normalization, with EXAMPLE data."""
from contextlib import redirect_stdout
from datetime import datetime, timezone
from io import StringIO
import json
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from guard.executors import log_collection_gap
from guard.models import canonical_json, load_pack, sha256_hex
from tests.builders import environment, policy
from tools import sglang_campaign as campaign, sglang_env_s_obs11 as obs11, sglang_env_s_sessions as sessions
from tools import sglang_env_s_obs11_notice as notice


@unittest.skipUnless(os.name == 'posix', 'OBS-11 snapshots use Linux file identity and clocks')
class EnvironmentSObs11Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        directory = TemporaryDirectory()
        cls.addClassCleanup(directory.cleanup)
        cls.round = Path(directory.name) / 'round'
        receipt = sessions.prepare(cls.round, delay_stage='model-load', delay_max_hold_ms=120000)
        cls.session = receipt['sides']['baseline']['obs11_record_session']

    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.event_id = '1' * 32
        image = 'lmsysorg/sglang@sha256:' + 'a' * 64
        self.env = environment(engine={'name': 'sglang', 'version': '0.5.22', 'image_digest': image})
        self.run_id = 'example-round-baseline'
        self.target = {'lab': False, 'topology': 'kubernetes-owned-direct',
                       'environment_ref': self.env.ref().model_dump(mode='json'),
                       'engine': {'trusted_url': 'http://10.0.0.1:8000', 'image_digest': image},
                       'origins': {'trusted': {'network': 'kubernetes-probe'}},
                       'kubernetes': {'context': 'example', 'run_id': self.run_id}}
        for index, role in enumerate(('engine', 'probe'), 1):
            self.target['kubernetes'][role] = {'namespace': 'serving-lab', 'namespace_uid': '0' * 8 + '-0000-0000-0000-' + '0' * 12,
                'pod': 'example-' + role, 'pod_uid': '10000000-0000-0000-0000-' + f'{index:012d}', 'container': role,
                'container_id': 'containerd://' + str(index) * 64, 'image': image, 'image_id': image, 'restart_count': 0,
                'node': 'example-node', 'pod_ip': f'10.0.0.{index}', 'started_at': '2026-12-01T12:00:00+00:00'}
        self.values = {'required_records': ['management'], 'collection_deadline_ms': {'management': 60000},
            'max_clock_uncertainty_ms': {'management': 1000}, 'detection_deadline_ms': {'management': 60000},
            'alert_deadline_ms': {'management': 60000}}
        self.pack = load_pack(campaign.ROOT / 'packs/PACK-BASELINE')
        self.policy = policy(self.pack.ref(), values={'OBS-11': self.values}, scope={'include': ['OBS-11']})

    def capture_outage(self, *, scope_mismatch=False, early_arrival=False, source_at=400):
        wall_ms = time.time_ns() // 1000000

        def stamp(offset):
            return datetime.fromtimestamp((wall_ms + offset) / 1000, timezone.utc).isoformat()

        def take(path, name, kind, offset):
            snapshot = self.root / name
            clocks = SimpleNamespace(monotonic_ns=lambda: (10000 + offset) * 1000000,
                                     time_ns=lambda: (wall_ms + offset) * 1000000)
            with patch.object(obs11, 'time', clocks):
                obs11.snapshot(path, snapshot, kind=kind)
            return snapshot

        def event(identifier, offset):
            return {'schema': 'runtime-management-access/1.0', 'event_id': identifier, 'recorded_at': stamp(offset),
                    'method': 'GET', 'path': '/ready', 'status_code': 200, 'allowed': True,
                    'scope': {'environment': 'aws-lab', 'run_id': self.run_id,
                              'target_ref': 'example-target', 'policy_ref': 'example-policy'}}

        def arrival(row):
            return canonical_json({**row['scope'], 'schema': 'runtime-observation/1.0',
                'source': 'management_listener', 'kind': 'management_access', 'data_origin': 'synthetic',
                'event_key': sha256_hex(b'\0'.join((b'management_listener', b'synthetic', b'aws-lab',
                                                  self.run_id.encode(), canonical_json(row)))),
                'event_id': row['event_id'], 'observed_at': row['recorded_at'], 'method': row['method'],
                'path': row['path'], 'allowed': row['allowed'], 'status_code': row['status_code']}) + b'\n'

        def collector(name, capture_at, generated, success, errors, *, failed=False, run_id=None):
            path = self.root / (name + '.json')
            value = {'data_origin': 'synthetic', 'environment': 'aws-lab', 'kind': 'management_listener',
                     'run_id': run_id or self.run_id, 'storage_errors_total': errors,
                     'mode': 'save_failed' if failed else 'tail'}
            if failed:
                value.update(last_storage_error_at=stamp(110), last_storage_operation='event_record')
            row = {'source': 'observation_feed_management_listener', 'state': 'error' if failed else 'ok',
                   'last_error_kind': 'ObservationFeedFailure' if failed else None, 'last_success_at': stamp(success),
                   'data_origin': 'synthetic', 'last_value': value}
            path.write_bytes(canonical_json({'generated_at': stamp(generated), 'collectors': [row]}))
            return take(path, name, 'collector-status', capture_at)

        self.outage_id = '2' * 32
        normal, delayed = event(self.event_id, 10), event(self.outage_id, 100)
        observation = self.root / 'outage-observations.jsonl'
        observation.touch()
        before = take(observation, 'outage-before', 'observations', 0)
        observation.write_bytes(arrival(normal))
        after = take(observation, 'normal-after', 'observations', 30)
        healthy = collector('collector-before', 43, 40, 35, 3)
        failed = collector('collector-failed', 124, 120, 35, 4, failed=True)
        if early_arrival:
            observation.write_bytes(arrival(normal) + arrival(delayed))
        during = take(observation, 'during', 'observations', 300)
        observation.write_bytes(arrival(normal) + arrival(delayed))
        recovered_journal = take(observation, 'recovered-journal', 'observations', 340)
        recovered = collector('collector-recovered', 360, 354, 330, 4,
                              run_id='other-round' if scope_mismatch else self.run_id)
        access = self.root / 'outage-access.jsonl'
        access.write_bytes(canonical_json(normal) + b'\n' + canonical_json(delayed) + b'\n')
        source = take(access, 'outage-source', 'management-source', source_at)
        return (source, before, after), {'collector-before': healthy, 'collector-failed': failed, 'during': during,
                                        'recovered-journal': recovered_journal, 'collector-recovered': recovered}

    def capture(self, *, missing=False, wrong_key=False, rotate=False):
        runtime = campaign.ROOT.parent / 'runtime/src'
        sys.path.insert(0, str(runtime))
        try:
            from serving_runtime.enforcement.events import parse_management_access
        finally:
            sys.path.remove(str(runtime))
        raw_path, observations = self.root / 'access.jsonl', self.root / 'observations.jsonl'
        observations.touch()
        before, source, after = (self.root / name for name in ('before', 'source', 'after'))
        with redirect_stdout(StringIO()):
            campaign.main(['environment-s-obs11-snapshot', '--kind', 'observations', '--journal', str(observations),
                           '--out', str(before)])
        time.sleep(0.008)
        event = {'schema': 'runtime-management-access/1.0', 'event_id': self.event_id,
                 'recorded_at': datetime.now(timezone.utc).isoformat(), 'method': 'GET', 'path': '/ready',
                 'status_code': 200, 'allowed': True, 'allowed_count': 1, 'denied_count': 0,
                 'recording': {'write_failure_count': 0}, 'scope': {'environment': 'aws-lab',
                     'run_id': self.run_id, 'target_ref': 'example-target', 'policy_ref': 'example-policy'}}
        raw = canonical_json(event)
        raw_path.write_bytes(raw + b'\n')
        obs11.snapshot(raw_path, source, kind='management-source')
        arrived = parse_management_access(event, data_origin='synthetic', environment='aws-lab', run_id=self.run_id)
        arrived['event_key'] = '0' * 64 if wrong_key else sha256_hex(
            b'\0'.join((b'management_listener', b'synthetic', b'aws-lab', self.run_id.encode(), raw)))
        if rotate:
            replacement = self.root / 'rotated.jsonl'
            replacement.touch()
            replacement.replace(observations)
        if not missing:
            observations.write_bytes(canonical_json(arrived) + b'\n')
        obs11.snapshot(observations, after, kind='observations')
        return source, before, after

    def package(self, inputs, out, **extra):
        source, before, after = inputs
        return obs11.package(rounds=self.round, side='baseline', env=self.env, target=self.target, policy=self.policy,
            runtime_environment='aws-lab', selection={'management': self.event_id}, max_source_clock_error_ms=0,
            source=source, before=before, after=after, out=out, **extra)

    def test_captures_recovered_storage_outage_alongside_normal_control(self):
        self.values['collection_deadline_ms']['management'] = 100
        self.policy = policy(self.pack.ref(), values={'OBS-11': self.values}, scope={'include': ['OBS-11']})
        inputs, outage = self.capture_outage()
        source, before, after = inputs
        documents = {'environment': self.env.to_dict(), 'target': self.target, 'policy': self.policy.to_dict(),
                     'selection': {'management': self.event_id}, 'outage-selection': {'management': self.outage_id}}
        args = ['environment-s-obs11-package', '--sessions', str(self.round), '--side', 'baseline',
                '--runtime-environment', 'aws-lab', '--max-source-clock-error-ms', '0', '--source', str(source),
                '--before', str(before), '--after', str(after)]
        for label, value in documents.items():
            path = self.root / (label + '.json')
            path.write_bytes(canonical_json(value))
            args.extend(['--' + label, str(path)])
        for label, path in outage.items():
            args.extend(['--' + label, str(path)])
        out = self.root / 'bundle'
        with redirect_stdout(StringIO()) as printed:
            campaign.main([*args, '--out', str(out)])
        self.assertEqual(json.loads(printed.getvalue())['recovered_outage_count'], 1)
        packet = json.loads((out / 'collection-status.json').read_bytes())
        self.assertEqual(packet['schema'], log_collection_gap.OUTAGE_SCHEMA)
        normal, failed = packet['events']
        self.assertIsNone(normal['absence_confirmed_through_ms'])
        self.assertEqual(failed['absence_confirmed_through_ms'] - failed['event_at_ms'], 200)
        self.assertIsNone(failed['alert_at_ms'])
        self.assertEqual(log_collection_gap.evaluate(packet, self.values),
                         {'violations': [], 'unverified': ['management'], 'missing': [], 'normal': ['management']})
        receipt = json.loads((out / 'preparation.json').read_bytes())
        self.assertEqual(receipt['data_origin'], 'EXAMPLE')
        self.assertEqual(set(receipt['input_snapshot_sha256']), {'source', 'before', 'after', *outage})
        self.assertFalse(receipt['outage_and_alert_assessed'])

    def test_local_alert_receipt_matches_the_actual_gap_and_preserves_unverified_dependent_verdict(self):
        self.values['collection_deadline_ms']['management'] = 100
        self.values['alert_deadline_ms']['management'] = 218
        self.policy = policy(self.pack.ref(), values={'OBS-11': self.values}, scope={'include': ['OBS-11']})
        inputs, outage = self.capture_outage(source_at=302)
        during = json.loads((outage['during'] / 'snapshot.json').read_bytes())

        def clock(after_ms):
            return {key: during[key][1] + after_ms * 1000000 for key in ('monotonic_ns', 'epoch_ns')} | {
                'boot_id_sha256': during['boot_id_sha256']}

        root = self.root
        marker_args = ['environment-s-obs11-mark-gap', '--source', str(inputs[0]), '--normal-after', str(inputs[2]),
                       '--during', str(outage['during']), '--failed', str(outage['collector-failed']),
                       '--runtime-environment', 'aws-lab', '--record', 'management', '--event-id', self.outage_id,
                       '--max-source-clock-error-ms', '0', '--out', str(root / 'notice')]
        for name, document in (('environment', self.env.to_dict()), ('target', self.target), ('policy', self.policy.to_dict())):
            path = root / (name + '.json')
            path.write_bytes(canonical_json(document))
            marker_args.extend(['--' + name, str(path)])
        marker = root / 'notice' / notice.MARKER_FILE
        ack = root / 'receiver' / notice.ACK_FILE
        with patch.object(notice, '_now', return_value=clock(10)), redirect_stdout(StringIO()):
            campaign.main(marker_args)
        with patch.object(notice, '_now', return_value=clock(30)), redirect_stdout(StringIO()):
            campaign.main(['environment-s-obs11-acknowledge', '--marker', str(marker), '--out', str(ack.parent)])
        paths = {'marker': marker, 'acknowledgement': ack}
        bundle = root / 'notice-status'
        preparation = self.package(inputs, bundle, outage=outage,
                                    outage_selection={'management': self.outage_id}, notice=paths)
        packet = json.loads((bundle / 'collection-status.json').read_bytes())
        self.assertEqual(packet['schema'], log_collection_gap.NOTICE_SCHEMA)
        normal, failed = packet['events']
        self.assertIsNone(normal['notice_ack_sha256'])
        self.assertEqual(failed['gap_marked_at_ms'] - failed['event_at_ms'], 210)
        self.assertEqual(failed['alert_at_ms'] - failed['event_at_ms'], 230)
        self.assertEqual(preparation['notice_timing'][0]['gap'], 'within_deadline')
        self.assertEqual(preparation['notice_timing'][0]['alert'], 'within_deadline')
        self.assertIsNone(failed['dependent_result'])
        self.assertEqual(log_collection_gap.evaluate(packet, self.values)['unverified'], ['management'])
        invalid = json.loads(ack.read_bytes())
        invalid['marker_sha256'] = '0' * 64
        ack.write_bytes(canonical_json(invalid))
        with self.assertRaisesRegex(ValueError, 'SGLANG_OBS11_NOTICE_BINDING_UNVERIFIED'):
            self.package(inputs, root / 'wrong-notice', outage=outage,
                         outage_selection={'management': self.outage_id}, notice=paths)

    def test_recovery_status_from_another_run_is_rejected(self):
        out = self.root / 'bundle'
        inputs, outage = self.capture_outage(scope_mismatch=True)
        with self.assertRaisesRegex(ValueError, 'SGLANG_OBS11_COLLECTOR_SCOPE_UNVERIFIED'):
            self.package(inputs, out, outage=outage, outage_selection={'management': self.outage_id})
        self.assertFalse(out.exists())

    def test_already_observed_event_cannot_be_reported_as_missing(self):
        out = self.root / 'bundle'
        inputs, outage = self.capture_outage(early_arrival=True)
        receipt = self.package(inputs, out, outage=outage, outage_selection={'management': self.outage_id})
        self.assertEqual(receipt['recovered_outage_count'], 0)
        self.assertEqual(receipt['rows'][-1]['diagnostic'], 'OUTAGE_EVENT_OR_RECOVERY_UNAVAILABLE')

    def test_cli_projects_runtime_observation_as_a_normal_record(self):
        source, before, after = self.capture()
        documents = {'environment': self.env.to_dict(), 'target': self.target, 'policy': self.policy.to_dict(),
                     'selection': {'management': self.event_id}}
        args = ['environment-s-obs11-package', '--sessions', str(self.round), '--side', 'baseline',
                '--runtime-environment', 'aws-lab', '--max-source-clock-error-ms', '0', '--source', str(source),
                '--before', str(before), '--after', str(after)]
        for label, value in documents.items():
            path = self.root / (label + '.json')
            path.write_bytes(canonical_json(value))
            args.extend(['--' + label, str(path)])
        out = self.root / 'bundle'
        with redirect_stdout(StringIO()) as output:
            campaign.main([*args, '--out', str(out)])
        self.assertEqual(json.loads(output.getvalue())['data_origin'], 'EXAMPLE')
        packet = json.loads((out / 'collection-status.json').read_bytes())
        self.assertEqual(packet['session'], self.session)
        self.assertEqual(log_collection_gap.evaluate(packet, self.values),
                         {'violations': [], 'unverified': [], 'missing': [], 'normal': ['management']})
        self.assertFalse(json.loads((out / 'preparation.json').read_bytes())['outage_and_alert_assessed'])
        if os.geteuid() == 0:
            with self.assertRaisesRegex(ValueError, 'SGLANG_OBS11_PUBLISH_SCOPE_UNVERIFIED'):
                obs11.publish(bundle=out, workloads_path=self.root / 'none.json', env=self.env,
                              target=self.target, side='baseline')

    def test_missing_arrival_does_not_create_a_status_file(self):
        out = self.root / 'bundle'
        receipt = self.package(self.capture(missing=True), out)
        self.assertEqual(receipt['normal_arrival_count'], 0)
        self.assertEqual(receipt['rows'][0]['diagnostic'], 'SOURCE_OR_ARRIVAL_UNAVAILABLE')
        self.assertFalse((out / 'collection-status.json').exists())

    def test_arrival_outside_the_confirmable_deadline_stays_unverified(self):
        self.values['collection_deadline_ms']['management'] = 0
        self.policy = policy(self.pack.ref(), values={'OBS-11': self.values}, scope={'include': ['OBS-11']})
        out = self.root / 'bundle'
        receipt = self.package(self.capture(), out)
        self.assertEqual(receipt['rows'][0]['diagnostic'], 'TIMELY_ARRIVAL_UNVERIFIED')
        self.assertFalse((out / 'collection-status.json').exists())

    def test_snapshot_binding_rejects_rotation(self):
        out = self.root / 'bundle'
        with self.assertRaisesRegex(ValueError, 'SGLANG_OBS11_CAPTURE_SEQUENCE_UNVERIFIED'):
            self.package(self.capture(rotate=True), out)
        self.assertFalse(out.exists())

    def test_event_id_without_exact_runtime_key_cannot_match(self):
        out = self.root / 'bundle'
        with self.assertRaisesRegex(ValueError, 'SGLANG_OBS11_ARRIVAL_BINDING_UNVERIFIED'):
            self.package(self.capture(wrong_key=True), out)
        self.assertFalse(out.exists())
