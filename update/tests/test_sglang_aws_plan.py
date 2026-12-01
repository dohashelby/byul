"""Draft cost/source boundaries and compatibility with the real guarded runner."""
from datetime import timedelta
from decimal import Decimal

import pytest

from tools.sglang_aws_plan import build
from tools import aws_credit_guard_runner as runner
from tests.test_aws_credit_guard import NOW
from tests.test_aws_credit_guard_runner import Cloud


def inventory():
    return {'account_id': '123456789012', 'region': 'ap-northeast-2', 'instance_type': 'g5.2xlarge',
        'image_id': 'ami-' + '1' * 17, 'root_device': '/dev/sda1', 'subnet_id': 'subnet-' + '2' * 17,
        'vpc_id': 'vpc-' + '3' * 17, 'instance_profile_name': 'EXAMPLE-existing-SSM-profile',
        'instance_role_name': 'EXAMPLE-existing-SSM-role', 'ec2_usd_per_hour': '1.4903',
        'gp3_usd_per_gb_month': '0.0912', 'ipv4_usd_per_hour': '0.005', 'price_observed_at': NOW.isoformat()}


def test_draft_is_unapproved_and_real_runner_preserves_single_self_terminating_owned_scope():
    result = build(inventory(), 'b' * 64, now=NOW, nonce='a' * 32)
    assert result['authorization'] == 'NOT_GRANTED'
    assert result['cost_estimate']['approved_session_limit'] is None
    assert Decimal('3.04') < Decimal(result['cost_estimate']['compute_storage_ipv4_subtotal']) < Decimal('3.05')
    assert result['resources_created'] is result['engine_started'] is result['gpu_execution'] is False
    cloud = Cloud()
    cfg = result['guard']
    cloud.identity = 'arn:aws:sts::123456789012:assumed-role/' + cfg['execution_role'] + '/EXAMPLE'
    cloud.state['guard_id'] = cfg['guard_id']
    response = runner.launch(result['launch_request'], cfg, result['infrastructure'], factory=cloud.factory, now=NOW)
    args = next(value for key, value in cloud.calls if key == 'launch')
    assert args['MinCount'] == args['MaxCount'] == 1 and args['InstanceType'] == 'g5.2xlarge'
    assert args['UserData'].startswith('#!/bin/bash\nset -euo pipefail\n/sbin/shutdown -h +120\n')
    assert args['InstanceInitiatedShutdownBehavior'] == 'terminate'
    assert args['BlockDeviceMappings'] == [{'DeviceName': '/dev/sda1', 'Ebs': {
        'VolumeSize': 200, 'VolumeType': 'gp3', 'Encrypted': True, 'DeleteOnTermination': True}}]
    assert args['MetadataOptions']['HttpTokens'] == 'required'
    assert response['budget_usd'] == '6'
    assert not any(key in {'authorize-ingress', 'change-existing-role', 'command'} for key, _ in cloud.calls)


@pytest.mark.parametrize('damage', ['region', 'type', 'account', 'stale', 'future', 'price', 'source', 'extra'])
def test_changed_scope_or_stale_price_cannot_render_the_session(damage):
    row = inventory()
    source = 'b' * 64
    if damage == 'region':
        row['region'] = 'us-east-1'
    elif damage == 'type':
        row['instance_type'] = 'g5.12xlarge'
    elif damage == 'account':
        row['account_id'] = 'EXAMPLE'
    elif damage == 'stale':
        row['price_observed_at'] = (NOW - timedelta(hours=25)).isoformat()
    elif damage == 'future':
        row['price_observed_at'] = (NOW + timedelta(minutes=1)).isoformat()
    elif damage == 'price':
        row['ec2_usd_per_hour'] = '3'
    elif damage == 'source':
        source = 'EXAMPLE-unverified'
    else:
        row['approved'] = True
    with pytest.raises(ValueError, match='SGLANG_AWS_PLAN_'):
        build(row, source, now=NOW, nonce='a' * 32)
