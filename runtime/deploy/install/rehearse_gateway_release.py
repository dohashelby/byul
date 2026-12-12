"""Check retained and candidate policy activation and restore journals into private staging."""

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path

from gateway_journals import restore
from serving_runtime.policy.approval import HashListApprovalVerifier
from serving_runtime.policy.policy import load_policy
from serving_runtime.policy.policy_bundle import verify_policy_bundle
from serving_runtime.policy.policy_state import evaluate_policy, load_revocations


def policy_result(bundle, revocations, now):
    with bundle.materialized_files() as paths:
        if "policy_approvals" not in paths:
            return "POLICY_APPROVAL_UNCONFIGURED"
        state = load_policy(paths["gateway_policy"])
        policy = state.policy
        if not state.ok or policy is None or state.raw_bytes is None:
            return "POLICY_UNAVAILABLE"
        approval = HashListApprovalVerifier(paths["policy_approvals"]).verify(
            state.raw_bytes, policy.policy_id, policy.policy_version, policy.approval_ref, now=now
        )
        result = evaluate_policy(state, revocations, approval=approval, now=now)
        return result["reason_code"] or "OK"


def evidence_paths(args):
    sources = [args.rollback_bundle, args.candidate_bundle, args.journal_backup]
    if any(path.is_symlink() for path in [*sources, args.staging]):
        raise ValueError("입력과 스테이징은 실제 디렉터리를 지정하세요.")
    retained, candidate, backup = (path.resolve(strict=True) for path in sources)
    parent = args.staging.parent.resolve(strict=True)
    if any(parent.is_relative_to(path) for path in (retained, candidate, backup)):
        raise ValueError("스테이징은 입력 디렉터리 밖에 두세요.")
    return retained, candidate, backup, parent / args.staging.name


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rollback-bundle", type=Path, required=True)
    parser.add_argument("--candidate-bundle", type=Path, required=True)
    parser.add_argument("--revocations", type=Path, required=True)
    parser.add_argument("--journal-backup", type=Path, required=True)
    parser.add_argument("--staging", type=Path, required=True)
    args = parser.parse_args(argv)
    step = "paths"
    try:
        rollback_path, candidate_path, backup, staging = evidence_paths(args)
        now = datetime.now(timezone.utc)
        step = "rollback_bundle"
        rollback = verify_policy_bundle(rollback_path, now=now)
        step = "candidate_bundle"
        candidate = verify_policy_bundle(candidate_path, now=now)
        step = "bundle_pair"
        if rollback.target_ref != candidate.target_ref:
            raise ValueError("같은 대상의 묶음을 지정하세요.")
        if rollback.bundle_id == candidate.bundle_id and rollback.sha256 != candidate.sha256:
            raise ValueError("동일 묶음 ID의 내용이 다릅니다.")
        step = "revocations"
        revocations = load_revocations(args.revocations)
        if revocations.state != "ok":
            raise ValueError("현재 폐기 목록을 확인하세요.")
        step = "policy_activation"
        result = {
            "rollback_policy": policy_result(rollback, revocations, now),
            "candidate_policy": policy_result(candidate, revocations, now),
        }
        if any(code != "OK" for code in result.values()):
            print(json.dumps({"state": "blocked", **result}, ensure_ascii=False))
            return 1
        step = "journal_restore"
        count = restore(backup, staging)
    except (OSError, RuntimeError, ValueError, RecursionError):
        print(json.dumps({"state": "blocked", "check": step}, ensure_ascii=False))
        return 1
    print(json.dumps(
        {
            "state": "staged",
            "rollback_bundle_sha256": rollback.sha256,
            "candidate_bundle_sha256": candidate.sha256,
            "revocations_sha256": revocations.sha256,
            "journal_count": count,
        },
        ensure_ascii=False,
    ))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
