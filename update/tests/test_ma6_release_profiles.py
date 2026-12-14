"""두 판본 기동/HTTP 후보 데이터는 자격 증명이나 실측을 대신하지 않는다."""
import json
from pathlib import Path
import re
from types import SimpleNamespace

import yaml
import pytest

from guard.adapters import engine_profiles
from guard.adapters.base import Route
from guard.adapters.engine_provider import get_provider
from guard.adapters.git_diff import RULES_PATH, classify_path
from guard.adapters.vllm import PINNED_SAFE_PROBES, SAFE_PROBES, VllmAdapter
from guard.adapters.vllm_release_profiles import release_profile, http_profile
from guard.executors.registry import resolve_executor
from tools import gpu_a_aws_lab as lab
from tools.mvp_versions import versions

ROOT = Path(__file__).resolve().parents[1]


def pair():
    return [(row['role'], row['version'], row['image']) for row in versions().values()]


def historical_versions():
    result = {}
    for side, version in [('baseline', '0.7.0'), ('candidate', '0.30.0')]:
        row = release_profile(version)
        result[side] = {'role': row['role'], 'engine': 'vllm', 'version': version, 'image': row['images'][0]}
    return result


def test_both_launch_profiles_follow_the_work_order_without_runtime_qualification():
    provider = get_provider('vllm')
    for _, version, image in pair():
        row = provider.release_profile(version)
        assert image in row['images']
        assert row['pin_status'] == 'candidate_pin' and row['launch']['command']
        assert row['launch']['model_argument'] == 'positional'
        assert row['launch']['default_engine'] == row['launch']['engine'] == 'V1'
        support = engine_profiles.resolve('vllm', version, 'native_input')
        assert support.available and not support.runtime_qualified
        for name in ('engine_sensor', 'request_termination', 'observation_state'):
            assert resolve_executor(name, 'kubernetes', engine='vllm', version=version) is not None
        row['launch']['command'].clear()
        assert provider.release_profile(version)['launch']['command']
    assert provider.release_profile('EXAMPLE-future') is None


def test_candidate_http_rows_cannot_enable_safe_mutating_probes_or_rejection_proof():
    adapter = VllmAdapter()
    for side, release in historical_versions().items():
        version, image = release['version'], release['image']
        row = adapter.http_profile(version, image)
        assert row['pin_status'] == 'candidate_pin' and row['length_error_format']
        assert http_profile(version, image + '0') is None
        # The candidate_pin HTTP row (and its safe_probe_candidates) never opens a mutating route. Only a
        # reviewed entry of the exact version and image digest with its source citation may (the 0.30.0 GPU
        # image's /scale_elastic_ep: handler-reached 400 validation refusal before any engine call).
        for candidate in [{'method': 'POST', 'path': '/scale_elastic_ep'}, *row['safe_probe_candidates']]:
            route = Route(candidate['method'], candidate['path'], kind='admin', mutating=True)
            reviewed = PINNED_SAFE_PROBES.get((version, image, route.method, route.path))
            assert adapter.probe_request(route, 'EXAMPLE', version, image) is reviewed
            if reviewed is not None:
                assert reviewed.basis == 'safe_probe' and reviewed.expected_handler_reached
                assert image in reviewed.source and f'v{version}' in reviewed.source
            assert (version, route.method, route.path) not in SAFE_PROBES
            assert adapter.probe_request(route, 'EXAMPLE', version, image[:-1] + ('1' if image[-1] != '1' else '2')) is None
        proof = adapter.input_rejection_proof(engine_version=version, engine_image_digest=image,
            case='length', method='POST', path='/v1/completions',
            request_body={'model': 'EXAMPLE', 'prompt': [0] * 5, 'max_tokens': 1},
            response_status=400, response_body={'error': {'message': 'EXAMPLE'}})
        # .30 has an independently reviewed installed-GPU-source rejection
        # row now. A malformed response remains unverified and has no proof.
        reason='REJECTION_CAUSE_UNVERIFIED' if version=='0.30.0' else 'INPUT_REJECTION_CANDIDATE_PIN_NOT_IMAGE_VERIFIED'
        assert proof == {'state': 'unverified', 'reason': reason, 'sources': []}
        if side == 'baseline':
            assert row['safe_probe_candidates'] == []
            assert not engine_profiles.supports('vllm', version, 'native_lifecycle')
            assert resolve_executor('engine_sensor', 'kubernetes', engine='vllm', version=version) is None
            for name in ('request_termination', 'observation_state'):
                assert resolve_executor(name, 'kubernetes', engine='vllm', version=version) is not None
        else:
            assert len(row['safe_probe_candidates']) == 2
            support = engine_profiles.resolve('vllm', version, 'native_lifecycle')
            assert support.available and not support.runtime_qualified


def test_candidate_gpu_launch_row_does_not_add_a_reviewed_http_profile():
    _, version, image = pair()[1]
    assert http_profile(version, image) is None
    assert all(http_profile(version, gpu_image) is None for gpu_image in release_profile(version)['images'])


def test_usage_report_catalog_is_bound_to_exact_reviewed_release_images():
    provider = get_provider('vllm')
    expected_env_files = {
        '0.30.0': 'fbd370b2f56ff798d373e85705c9e044ccae893ef974f2800eec4ef6f2b4fb7f',
        '0.31.0': '1d7101800f67b803a700fbf7489292cf1f0022b570085166ad407e6b1513dc15',
    }
    for _, version, image in pair():
        engine = SimpleNamespace(name='vllm', version=version, image_digest=image, source_commit=None)
        env = SimpleNamespace(engine=engine)
        assert provider.evidence_contract('usage_report_source', env) == {
            'source_root': '/usr/local/lib/python3.12/dist-packages/vllm',
            'filename': 'usage_stats.json',
            'file_sha256': {
                'envs.py': expected_env_files[version],
                'usage/usage_lib.py': '26150a9e2a0fad4e51bacb6435e4e739be765db3645dc23b132d628bedc7f8f3',
            },
        }
        engine.source_commit = '0' * 40
        assert provider.evidence_contract('usage_report_source', env) is None
        engine.source_commit = None
        engine.image_digest = image[:-64] + 'e' * 64
        assert provider.evidence_contract('usage_report_source', env) is None


def test_usage_report_catalog_covers_032_033_release_images():
    # envs.py는 두 판본 설치 bytes(이미지 추출)와 태그 소스가 같고, usage_lib.py는 0.31.0과
    # timezone.utc → UTC 한 줄만 다르다. 보고 경로(VLLM_CONFIG_ROOT/usage_stats.json)·opt-out 의미는 같다.
    provider = get_provider('vllm')
    expected = {
        '0.32.0': ('5df63a7203cdb9328d824a27b682e77c7b9928be',
                   'e963af06cf6c775fe285147e0d811ea5b4d679e5cbd6958980ec2a0d1da70694'),
        '0.33.0': ('4ba787ec9959e566d3b587a796dff07673324da5',
                   'a9f665c49da1d8852c19a192f5d5848f0e38f4f56c76b5fafe0c17398945b357'),
    }
    for version, (commit, env_file) in expected.items():
        row = release_profile(version)
        assert row['usage_report_source']['source_commit'] == commit
        for image in row['images']:
            engine = SimpleNamespace(name='vllm', version=version, image_digest=image, source_commit=None)
            env = SimpleNamespace(engine=engine)
            assert provider.evidence_contract('usage_report_source', env) == {
                'source_root': '/usr/local/lib/python3.12/dist-packages/vllm',
                'filename': 'usage_stats.json',
                'file_sha256': {
                    'envs.py': env_file,
                    'usage/usage_lib.py': '11ffb73b967f28589c19f39eef715d576334308fc473a27ecfdff4f7c1a85208',
                },
            }
            engine.source_commit = commit
            assert provider.evidence_contract('usage_report_source', env) is not None
            engine.source_commit = '0' * 40
            assert provider.evidence_contract('usage_report_source', env) is None


def test_moved_path_review_maps_exact_files_and_retains_unmapped_paths():
    report = json.loads((ROOT / 'docs/dev-1/ma6-change-path-review.json').read_bytes())
    rules = yaml.safe_load(RULES_PATH.read_bytes())
    entries = [row for row in rules['rules'] if row.get('basis') == 'mvp-reviewed-exact-files']
    assert len(entries) == len(report['reviewed_paths']) == 17
    assert report['counts']['changed_paths'] == 8002
    assert report['counts']['unmapped_after'] > 0
    assert len(report['unmapped_after']) == report['counts']['unmapped_after']
    for row in report['reviewed_paths']:
        assert classify_path(row['path'], rules) == (row['categories'], False)
        assert re.fullmatch('[0-9a-f]{64}', row['source_sha256'])
        assert row['source_bytes'] > 0 and row['pin_status'] == 'candidate_pin'
    for path in ['vllm/worker/unknown_future.py', 'vllm/core/new_block_allocator.py',
                 'vllm/v1/engine/core.py', 'vllm/config/vllm.py']:
        assert classify_path(path, rules) == ([], False)


@pytest.mark.parametrize('check_id', ['REQ-16', 'REQ-17'])
def test_approved_cache_comparison_enables_both_sides_explicitly(check_id):
    handoff = ROOT / 'tests/fixtures/aws-handoff-20261026'
    for role, version, image in pair():
        raw, _, record = lab.render(handoff, generation='v2-default', profile='dev', run_id='cache-compare',
            engine_image=image, engine_version=version, model_revision='a' * 40,
            host_root='/srv/byul-a', check_id=check_id)
        deployment, _ = yaml.safe_load_all(raw)
        args = deployment['spec']['template']['spec']['containers'][0]['args']
        assert args.count('--enable-prefix-caching') == 1
        assert record['launch']['prefix_cache'] is True
        with pytest.raises(ValueError, match='AWS_CHECK_LAUNCH_PROFILE_UNAVAILABLE'):
            lab.render(handoff, generation='v2-default', profile='dev', run_id='cache-compare',
                engine_image=image[:-64] + 'e' * 64, engine_version=version, model_revision='a' * 40,
                host_root='/srv/byul-a', check_id=check_id)
