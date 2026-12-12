"""Fail on fixable or unreviewed HIGH/CRITICAL findings in the Gateway image."""

import argparse
import json
from pathlib import Path
import re


LEDGER_HEADER = "| CVE | 베이스 OS 바이너리 | 기존 판본 | trixie 수정 판본 | Gateway 사용 경로 |"
CVE_LINK = re.compile(r"\[(CVE-\d{4}-\d{4,})\]\(https://security-tracker\.debian\.org/tracker/\1\)")
PACKAGE = re.compile(r"[a-z0-9][a-z0-9.+-]+")
SEVERITIES = ("HIGH", "CRITICAL")


def known_unfixed(markdown):
    lines = markdown.splitlines()
    if lines.count(LEDGER_HEADER) != 1:
        raise ValueError("expected one Gateway vulnerability table")
    known = set()
    for line in lines[lines.index(LEDGER_HEADER) + 2:]:
        if not line.startswith("|"):
            break
        cells = [cell.strip() for cell in line.strip("|").split("|")]
        if len(cells) != 5:
            raise ValueError(f"invalid ledger row: {line}")
        cve = CVE_LINK.fullmatch(cells[0])
        packages = cells[1].split(", ")
        if not cve or not all(PACKAGE.fullmatch(package) for package in packages):
            raise ValueError(f"invalid Debian CVE or package in ledger: {line}")
        if cells[3] == "없음" or cells[3].startswith("없음 · "):
            known.update((cve[1], package) for package in packages)
    return known


def check(scan, known):
    if not isinstance(scan, dict) or scan.get("SchemaVersion") != 2:
        raise ValueError("expected Trivy JSON schema version 2")
    metadata = scan.get("Metadata")
    os = metadata.get("OS") if isinstance(metadata, dict) else None
    results = scan.get("Results")
    if not isinstance(os, dict) or not isinstance(results, list):
        raise ValueError("missing Trivy OS metadata or results")
    family = os.get("Family")
    version = os.get("Name")
    if not isinstance(family, str) or not isinstance(version, str) or not all(isinstance(row, dict) for row in results):
        raise ValueError("invalid Trivy OS metadata or result")
    if not any(row.get("Class") == "os-pkgs" and row.get("Type") == family for row in results):
        raise ValueError("missing OS package scan result")

    reviewed = 0
    blocked = []
    for row in results:
        findings = row.get("Vulnerabilities", [])
        if not isinstance(findings, list):
            raise ValueError("invalid Trivy vulnerability list")
        for finding in findings:
            if not isinstance(finding, dict) or finding.get("Severity") not in SEVERITIES:
                raise ValueError("expected HIGH/CRITICAL Trivy vulnerability")
            cve, package, severity = (finding.get(field) for field in ("VulnerabilityID", "PkgName", "Severity"))
            fixed = finding.get("FixedVersion", "")
            status = finding.get("Status", "")
            if not all(isinstance(value, str) and value for value in (cve, package)) or not all(
                isinstance(value, str) for value in (fixed, status)
            ):
                raise ValueError("invalid Trivy finding fields")
            detail = f"{severity} {cve} {package} ({row.get('Type')})"
            if fixed.strip() or status == "fixed":
                blocked.append(f"{detail}: fix available ({fixed or status})")
            elif (
                row.get("Class") == "os-pkgs" and row.get("Type") == family == "debian"
                and version.partition(".")[0] == "13" and severity == "HIGH" and (cve, package) in known
            ):
                reviewed += 1
            else:
                blocked.append(f"{detail}: no matching unfixed HIGH entry in the Debian 13 ledger")
    return reviewed, sorted(blocked)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scan", type=Path)
    parser.add_argument("ledger", type=Path)
    args = parser.parse_args()
    try:
        scan = json.loads(args.scan.read_text(encoding="utf-8"))
        reviewed, blocked = check(scan, known_unfixed(args.ledger.read_text(encoding="utf-8")))
    except (OSError, ValueError) as error:
        print(f"Gateway vulnerability policy error: {error}")
        return 1
    print(f"Reviewed unfixed findings: {reviewed}; blocking findings: {len(blocked)}")
    for finding in blocked:
        print(finding)
    return int(bool(blocked))


if __name__ == "__main__":
    raise SystemExit(main())
