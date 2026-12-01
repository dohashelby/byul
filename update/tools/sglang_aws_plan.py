"""Render a new, unapproved owned AWS session; never call AWS or start a server."""
from datetime import datetime, timedelta, timezone
from decimal import Decimal
import base64
import hashlib
import json
from pathlib import Path
import re
import uuid

from tools.aws_credit_guard import validate_config


def build(inventory, source_sha256, *, now=None, nonce=None):
    required = {'account_id', 'region', 'instance_type', 'image_id', 'root_device', 'subnet_id', 'vpc_id',
                'instance_profile_name', 'instance_role_name', 'ec2_usd_per_hour', 'gp3_usd_per_gb_month',
                'ipv4_usd_per_hour', 'price_observed_at'}
    if (type(inventory) is not dict or set(inventory) != required or inventory['region'] != 'ap-northeast-2'
            or inventory['instance_type'] != 'g5.2xlarge' or inventory['root_device'] != '/dev/sda1'
            or type(source_sha256) is not str or re.fullmatch('[0-9a-f]{64}', source_sha256) is None):
        raise ValueError('SGLANG_AWS_PLAN_INVENTORY_INVALID')
    for key, pattern in {'account_id': '[0-9]{12}', 'image_id': 'ami-[0-9a-f]{17}',
            'subnet_id': 'subnet-[0-9a-f]{17}', 'vpc_id': 'vpc-[0-9a-f]{17}',
            'instance_profile_name': '[A-Za-z0-9+=,.@_-]{1,64}',
            'instance_role_name': '[A-Za-z0-9+=,.@_-]{1,64}'}.items():
        if type(inventory[key]) is not str or re.fullmatch(pattern, inventory[key]) is None:
            raise ValueError('SGLANG_AWS_PLAN_INVENTORY_INVALID')
    now = datetime.now(timezone.utc) if now is None else now
    if not isinstance(now, datetime) or now.tzinfo is None:
        raise ValueError('SGLANG_AWS_PLAN_TIME_INVALID')
    observed = datetime.fromisoformat(inventory['price_observed_at'].replace('Z', '+00:00'))
    if observed.tzinfo is None or not now - timedelta(hours=24) <= observed <= now:
        raise ValueError('SGLANG_AWS_PLAN_PRICES_STALE')
    job = uuid.uuid4().hex if nonce is None else nonce
    if type(job) is not str or re.fullmatch('[0-9a-f]{32}', job) is None:
        raise ValueError('SGLANG_AWS_PLAN_JOB_INVALID')
    rates = [Decimal(inventory[key]) for key in ('ec2_usd_per_hour', 'gp3_usd_per_gb_month', 'ipv4_usd_per_hour')]
    if any(not rate.is_finite() or rate <= 0 for rate in rates):
        raise ValueError('SGLANG_AWS_PLAN_PRICE_INVALID')
    hourly = rates[0] + rates[1] * 200 / 720 + rates[2]
    if hourly > Decimal('2.00'):
        raise ValueError('SGLANG_AWS_PLAN_COST_ENVELOPE_EXCEEDED')
    guard_id = 'byul-sglang44-' + now.strftime('%Y%m%d') + '-' + job[:8]
    cfg = {'account_id': inventory['account_id'], 'region': inventory['region'], 'guard_id': guard_id,
           'execution_role': guard_id + '-exec', 'state_parameter': '/byul/credit-guard/' + guard_id + '/state',
           'reserve_usd': '5', 'maximum_session_usd': '6', 'maximum_session_minutes': 120,
           'lease_seconds': 150, 'hourly_upper_usd': {inventory['instance_type']: '2.00'},
           'fixed_session_reserve_usd': '1', 'monitor_deadline_at': (now + timedelta(hours=3)).isoformat()}
    validate_config(cfg)
    prefix = 'arn:aws:iam::' + inventory['account_id'] + ':'
    infra = {'vpc_id': inventory['vpc_id'], 'subnet_id': inventory['subnet_id'],
             'image_ids': [inventory['image_id']], 'root_device': inventory['root_device'],
             'instance_profile_arn': prefix + 'instance-profile/' + inventory['instance_profile_name'],
             'instance_role_arn': prefix + 'role/' + inventory['instance_role_name']}
    # The existing guarded runner prepends the node's independent shutdown
    # before this script and sets shutdown behavior=terminate, count=1,
    # encrypted gp3/DeleteOnTermination, IMDSv2 and a new zero-ingress SG.
    script = '''set -euo pipefail
test "$(uname -s)" = Linux
test "$(id -u)" = 0
nvidia-smi --query-gpu=name,driver_version,memory.total --format=csv,noheader
command -v docker || true
df -BG /
'''
    launch = {'action': 'launch', 'job': job, 'image_id': inventory['image_id'],
              'instance_type': inventory['instance_type'], 'root_gib': 200, 'minutes': 120,
              'budget_usd': '6', 'source_sha256': source_sha256,
              'script_b64': base64.b64encode(script.encode()).decode(),
              'script_sha256': hashlib.sha256(script.encode()).hexdigest()}
    return {'schema': 'guard-sglang-aws-session-draft/1', 'authorization': 'NOT_GRANTED',
            'purpose': 'new GPU testbed, installed-image/source investigation, scoped development round',
            'created_at': now.isoformat(), 'region': inventory['region'], 'guard': cfg, 'infrastructure': infra,
            'launch_request': launch, 'startup_script': script,
            'cost_estimate': {'currency': 'USD', 'duration_hours': 2, 'instances': 1, 'root_gib': 200,
                'ec2': str(rates[0] * 2), 'gp3': str(rates[1] * 200 * 2 / 720), 'ipv4': str(rates[2] * 2),
                'compute_storage_ipv4_subtotal': str(hourly * 2), 'gp3_month_hours_assumed': 720,
                'excludes': ['tax', 'data transfer', 'monitor/control API charges'],
                'proposed_session_limit': '6', 'approved_session_limit': None},
            'requires_before_paid_action': ['explicit new-session cost and access approval',
                'fresh current AMI/price/quota/subnet/profile checks', 'guarded IAM execution and healthy launch lease',
                'verify watcher/runner source hashes and credit reserve',
                'prepared engine/model/policy/input bundle for the checks to execute'],
            'resources_created': False, 'engine_started': False, 'gpu_execution': False}


def main():
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--inventory', type=Path, required=True)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    from tools.verify_req10_consumption import verify
    verified = verify(Path(__file__).resolve().parents[2])
    result = build(json.loads(args.inventory.read_bytes()), verified['reviewed_common_commit'])
    with args.out.open('x', encoding='utf-8', newline='\n') as stream:
        json.dump(result, stream, ensure_ascii=False, indent=2)
        stream.write('\n')
    print(json.dumps({'out': str(args.out), 'authorization': result['authorization'], 'resources_created': False}))


if __name__ == '__main__':
    main()
