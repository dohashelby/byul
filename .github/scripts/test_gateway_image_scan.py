import unittest

from check_gateway_image_scan import check, known_unfixed


LEDGER = """
| CVE | 베이스 OS 바이너리 | 기존 판본 | trixie 수정 판본 | Gateway 사용 경로 |
| --- | --- | --- | --- | --- |
| [CVE-2026-1111](https://security-tracker.debian.org/tracker/CVE-2026-1111) | tool-a, lib-a | 1 | 없음 · 예정 | 미사용 |
| [CVE-2026-2222](https://security-tracker.debian.org/tracker/CVE-2026-2222) | tool-b | 1 | 2 | 사용 |
"""


def finding(**fields):
    return {"VulnerabilityID": "CVE-2026-1111", "PkgName": "tool-a",
            "Severity": "HIGH", "FixedVersion": "", "Status": "affected", **fields}


def report(result=None, version="13.8"):
    os_result = {"Class": "os-pkgs", "Type": "debian"}
    return {"SchemaVersion": 2, "Metadata": {"OS": {"Family": "debian", "Name": version}},
            "Results": [os_result | (result or {})]}


class ImageScanGateTest(unittest.TestCase):
    def setUp(self):
        self.known = known_unfixed(LEDGER)

    def test_only_registered_unfixed_high_passes(self):
        self.assertEqual(check(report({"Vulnerabilities": [finding(), finding(PkgName="lib-a")]}),
                               self.known), (2, []))
        self.assertEqual(check(report(), self.known), (0, []))

    def test_fix_or_fixed_status_overrides_the_ledger(self):
        for fields in ({"FixedVersion": "2"}, {"Status": "fixed"}, {"Severity": "CRITICAL", "FixedVersion": "2"}):
            with self.subTest(fields=fields):
                self.assertEqual(len(check(report({"Vulnerabilities": [finding(**fields)]}), self.known)[1]), 1)

    def test_unknown_package_id_escalation_and_fixed_ledger_row_fail(self):
        for fields in ({"PkgName": "different"}, {"VulnerabilityID": "CVE-2026-3333"},
                       {"Severity": "CRITICAL"}, {"VulnerabilityID": "CVE-2026-2222", "PkgName": "tool-b"}):
            with self.subTest(fields=fields):
                self.assertEqual(len(check(report({"Vulnerabilities": [finding(**fields)]}), self.known)[1]), 1)

    def test_python_finding_and_other_debian_release_are_not_waived(self):
        value = report()
        value["Results"].append({"Class": "lang-pkgs", "Type": "python-pkg", "Vulnerabilities": [finding()]})
        self.assertEqual(len(check(value, self.known)[1]), 1)
        self.assertEqual(len(check(report({"Vulnerabilities": [finding()]}, "14.0"), self.known)[1]), 1)

    def test_malformed_scan_or_ledger_cannot_pass(self):
        for scan in ({}, report({"Class": "lang-pkgs"}), report({"Vulnerabilities": [finding(FixedVersion=1)]})):
            with self.subTest(scan=scan), self.assertRaises(ValueError):
                check(scan, self.known)
        with self.assertRaises(ValueError):
            known_unfixed("unrelated documentation")
