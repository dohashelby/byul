"""contracts/examples가 스키마와 서로의 해시 참조에 맞는지 확인한다.

실행: uv run --with jsonschema python contracts/tools/check_contracts.py
"""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
import sys

from jsonschema import Draft202012Validator, FormatChecker
from referencing import Registry, Resource

ROOT = Path(__file__).resolve().parents[1]
SCHEMAS = ROOT / "schemas"
EXAMPLES = ROOT / "examples"

# 예시 파일 → 스키마
CASES = {
    "environment.json": "environment",
    "policy.json": "policy",
    "bundle/bundle.json": "policy-bundle",
    "run-context.json": "run-context",
    "verification-result.json": "verification-result",
    "runtime-events.jsonl": "runtime-event",
    "runtime-status.json": "runtime-status",
    "revalidation-request.json": "revalidation-request",
    "evidence-index.json": "evidence-index",
    "runtime-lab-report.json": "runtime-lab-report",
    "runtime-request-detail.json": "runtime-request-detail",
}


def canonical_sha256(document: object) -> str:
    """정렬된 키·UTF-8·공백 없는 JSON의 SHA-256 (serving-guard SPEC §2.3)."""
    data = json.dumps(document, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load_documents(path: Path) -> list[object]:
    if path.suffix == ".jsonl":
        return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    return [json.loads(path.read_text(encoding="utf-8"))]


def verdict_version_problems(document: dict) -> list[str]:
    """binary-v3 판본 조건(스키마 if/then 대신 검사기가 본다, README 2026-12-09)."""
    problems: list[str] = []
    version = document.get("verdict_version")
    for check in document.get("checks") or []:
        for side_name, side in (check.get("sides") or {}).items():
            where = f"{check.get('check_id')}/{side_name}"
            tags = side.get("security_reason_tags")
            if tags is not None and version != "binary-v3":
                problems.append(f"{where}: security_reason_tags without verdict_version binary-v3")
            if version == "binary-v3" and side.get("security") == "FAIL":
                if tags != side.get("security_failure_tags"):
                    problems.append(f"{where}: binary-v3 FAIL security_reason_tags != security_failure_tags")
                if "CONFIRMED_VIOLATION" not in (tags or []):
                    problems.append(f"{where}: binary-v3 FAIL without CONFIRMED_VIOLATION")
                if check.get("impact") != "HIGH":
                    problems.append(f"{where}: binary-v3 FAIL on a non-HIGH check")
    return problems


def main() -> int:
    schemas = {p.name.removesuffix(".schema.json"): json.loads(p.read_text(encoding="utf-8")) for p in SCHEMAS.glob("*.schema.json")}
    registry = Registry().with_resources((s["$id"], Resource.from_contents(s)) for s in schemas.values())
    errors: list[str] = []

    for name, schema in schemas.items():
        Draft202012Validator.check_schema(schema)

    for example, schema_name in CASES.items():
        validator = Draft202012Validator(schemas[schema_name], registry=registry, format_checker=FormatChecker())
        for index, document in enumerate(load_documents(EXAMPLES / example)):
            for error in validator.iter_errors(document):
                location = "/".join(str(p) for p in error.absolute_path)
                errors.append(f"{example}[{index}] {location}: {error.message}")

    # 문서끼리의 해시 참조
    environment = json.loads((EXAMPLES / "environment.json").read_text(encoding="utf-8"))
    validator = Draft202012Validator(schemas["environment"], registry=registry)
    legacy = copy.deepcopy(environment)
    legacy["schema_version"] = "byul-environment/0.1"
    legacy["deployment"].pop("launch_settings", None)
    if not validator.is_valid(legacy):
        errors.append("environment 0.1 compatibility failed")
    for settings in (None, {}, {"revision": None}, {"trust_remote_code": False}, {"revision": "a" * 128}):
        candidate = copy.deepcopy(environment)
        candidate["deployment"]["launch_settings"] = settings
        if not validator.is_valid(candidate):
            errors.append("environment 0.2 launch_settings compatibility failed")
    for settings in ({"other": False}, {"revision": "a" * 129}, {"trust_remote_code": "false"}):
        candidate = copy.deepcopy(environment)
        candidate["deployment"]["launch_settings"] = settings
        if validator.is_valid(candidate):
            errors.append("environment invalid launch_settings accepted")
    policy = json.loads((EXAMPLES / "policy.json").read_text(encoding="utf-8"))
    bundle = json.loads((EXAMPLES / "bundle/bundle.json").read_text(encoding="utf-8"))
    if policy["environment_ref"]["sha256"] != canonical_sha256(environment):
        errors.append("policy.environment_ref.sha256 != environment.json 정규 해시")
    if bundle["policy_ref"]["sha256"] != canonical_sha256(policy):
        errors.append("bundle.policy_ref.sha256 != policy.json 정규 해시")
    for item in bundle["files"]:
        path = EXAMPLES / "bundle" / item["path"]
        if not path.is_file():
            errors.append(f"bundle 파일 없음: {item['path']}")
        elif file_sha256(path) != item["sha256"] or path.stat().st_size != item["bytes"]:
            errors.append(f"bundle 파일 해시·크기 불일치: {item['path']}")
    index = json.loads((EXAMPLES / "evidence-index.json").read_text(encoding="utf-8"))
    for item in index["items"]:
        path = EXAMPLES / "files" / item["path"]
        if not path.is_file() or file_sha256(path) != item["sha256"] or path.stat().st_size != item["bytes"]:
            errors.append(f"증거 파일 해시·크기 불일치: {item['path']}")

    # verification-result 판정 판본(2026-12-09): 새 필드는 선택이고 이전 문서는 그대로 유효하다.
    result = json.loads((EXAMPLES / "verification-result.json").read_text(encoding="utf-8"))
    validator = Draft202012Validator(schemas["verification-result"], registry=registry, format_checker=FormatChecker())
    errors += [f"verification-result.json: {problem}" for problem in verdict_version_problems(result)]

    def v3_case(security: str, impact: str, reason_tags: list[str] | None, failure_tags: list[str] | None) -> dict:
        document = copy.deepcopy(result)
        document["verdict_version"] = "binary-v3"
        check = document["checks"][0]
        check["impact"] = impact
        side = next(iter(check["sides"].values()))
        side.update(security=security, functional=None, performance=None)
        for key, value in (("security_reason_tags", reason_tags), ("security_failure_tags", failure_tags)):
            side.pop(key, None)
            if value is not None:
                side[key] = value
        check["functional_comparison"] = None
        return document

    accepted = [
        v3_case("PASS", "HIGH", None, None),
        v3_case("PASS", "MEDIUM", ["CONFIRMED_VIOLATION"], None),
        v3_case("PASS", "HIGH", ["INSUFFICIENT_EVIDENCE", "NOT_RUN"], None),
        v3_case("FAIL", "HIGH", ["CONFIRMED_VIOLATION"], ["CONFIRMED_VIOLATION"]),
    ]
    v2 = copy.deepcopy(result)
    v2["verdict_version"] = "binary-v2"
    accepted.append(v2)
    for index, document in enumerate(accepted):
        if not validator.is_valid(document) or verdict_version_problems(document):
            errors.append(f"verification-result verdict_version case {index} rejected")
    schema_rejected = []
    bad_version = copy.deepcopy(result)
    bad_version["verdict_version"] = "binary-v9"
    schema_rejected.append(bad_version)
    schema_rejected.append(v3_case("PASS", "HIGH", ["UNKNOWN_TAG"], None))
    schema_rejected.append(v3_case("PASS", "HIGH", ["NOT_RUN", "NOT_RUN"], None))
    for index, document in enumerate(schema_rejected):
        if validator.is_valid(document):
            errors.append(f"verification-result invalid verdict_version/security_reason_tags case {index} accepted")
    untagged_version = v3_case("PASS", "HIGH", ["NOT_RUN"], None)
    untagged_version.pop("verdict_version")
    rule_rejected = [
        untagged_version,
        v3_case("FAIL", "HIGH", ["CONFIRMED_VIOLATION"], None),
        v3_case("FAIL", "HIGH", ["INSUFFICIENT_EVIDENCE"], ["INSUFFICIENT_EVIDENCE"]),
        v3_case("FAIL", "MEDIUM", ["CONFIRMED_VIOLATION"], ["CONFIRMED_VIOLATION"]),
    ]
    for index, document in enumerate(rule_rejected):
        if not verdict_version_problems(document):
            errors.append(f"verification-result binary-v3 rule case {index} accepted")

    for line in errors:
        print(f"FAIL {line}")
    print(f"schemas={len(schemas)} examples={len(CASES)} errors={len(errors)}")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
