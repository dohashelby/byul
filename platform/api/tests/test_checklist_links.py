import hashlib
import re
from pathlib import Path
import yaml

from byul_platform.config import REPO_ROOT
from byul_platform.sources.checklist_data import CHECKS
from byul_platform.sources.checklist_links import checks_for_record, coverage, evidence_refs


def test_all_selected_links_match_pack_and_do_not_add_exclusions():
    pack = REPO_ROOT / "update/packs/PACK-BASELINE"
    index = yaml.safe_load((pack / "id_map.yaml").read_text())
    mapping = {r["framework_id"]: r for area in index.values() for r in area}
    assert len(CHECKS) == len({r["framework_id"] for r in CHECKS}) == 37
    assert len(mapping.keys() - {r["framework_id"] for r in CHECKS}) == 40
    for row in CHECKS:
        link = row["update"]
        assert mapping[row["framework_id"]]["id"] == link["id"]
        raw = (pack / "checks" / (link["id"] + ".yaml")).read_bytes()
        check = yaml.safe_load(raw)
        assert check["framework_id"] == row["framework_id"]
        assert hashlib.sha256(raw).hexdigest() == link["sha256"]
        assert (check["revision"], check["executor"], check["retired"]) == (link["revision"], link["executor"], link["retired"])
    assert {r["update"]["id"] for r in CHECKS if r["update"]["retired"]} == {"OBS-12", "SUP-14", "LIF-15"}


def test_mapping_is_source_specific_and_does_not_make_verdicts():
    assert checks_for_record({"decision": {"rule_id": "authentication"}}, "gateway") == ["REQ-04"]
    assert checks_for_record({"rule_id": "TG-SECRET-01"}, "tetragon") == ["PLT-04"]
    assert checks_for_record({"rule_id": "TG-SECRET-01"}, "gateway") == []
    assert checks_for_record({"related_checks": ["CHK-SUP-001", "SUP-01", "garbage"]}, "unknown") == []
    assert checks_for_record({"related_checks": ["CHK-REQ-004", "REQ-04"]}, "unknown") == ["REQ-04"]
    report = coverage([{"related_checks": ["REQ-04"], "outcome": "denied", "data_origin": "MEASURED"}])
    row = next(r for r in report["items"] if r["framework_id"] == "CHK-REQ-004")
    assert row["observed_events"] == 0 and row["declared_events"] == 1 and row["observation_state"] == "declared"
    assert not any(k in row for k in ("verdict", "pass", "approved"))
    assert sum(r["observed_events"] for r in report["items"]) == 0


def test_refs_keep_exact_hash_and_drop_malformed_values():
    ref = {"evidence_id": "EVD-1@3", "sha256": "a" * 64}
    assert evidence_refs({"evidence_refs": [ref, ref, {"evidence_id": "x", "sha256": "oops"}, {"evidence_id": ""}, "x"]}) == [ref]
    assert evidence_refs({"evidence_refs": "secret"}) == []


def test_code_selection_gateway_rule_counts_as_sup_008_only_for_gateway():
    record = {"decision": {"rule_id": "request_code_selection", "result": "INVALID"}}
    related = checks_for_record(record, "gateway")
    assert related == ["SUP-08"]
    for source in ("tetragon", "hubble", "management_listener", "unknown"):
        assert "SUP-08" not in checks_for_record(record, source)
        assert "SUP-08" not in checks_for_record({"rule_id": "request_code_selection"}, source)
    # Legacy gateway records without a decision object use the top-level rule.
    assert checks_for_record({"rule_id": "request_code_selection"}, "gateway") == related
    assert checks_for_record({"decision": {"rule_id": None},
                              "rule_id": "request_code_selection"}, "gateway") == []
    report = coverage([{"related_checks": related}])
    row = next(r for r in report["items"] if r["framework_id"] == "CHK-SUP-008")
    assert row["rules"] == ["request_code_selection", "TG-CODE-01", "launch_settings_drift"]
    assert row["observed_events"] == 0 and row["declared_events"] == 1 and row["observation_state"] == "declared"
    assert not any(k in row for k in ("verdict", "pass", "approved"))


def test_endpoint_reports_every_row_even_without_events(example_client):
    response = example_client.get("/api/runtime/checks")
    assert response.status_code == 200
    result = response.json()
    assert result["selected_count"] == len(result["items"]) == 37
    assert result["excluded_count"] == 40 and result["pack_revision"] == 38
    assert all("condition" in r and "limitation" in r and "observation_state" in r for r in result["items"])


def test_coverage_counts_and_windows_come_from_one_snapshot(example_client):
    import json
    from byul_platform.config import DEFAULT_CONTRACTS_DIR
    from byul_platform.sources.runtime import EventBatch
    event = json.loads((DEFAULT_CONTRACTS_DIR / "examples/runtime-events.jsonl").read_text().splitlines()[0])
    event["related_checks"] = ["REQ-04"]
    window = {"gateway": {"returned": 1, "total": 9, "limit": 1, "truncated": True}}
    calls = []
    def events():
        calls.append(1)
        return EventBatch([event], truncated=True, source_windows=window)
    example_client.app.state.byul.runtime.events = events
    result = example_client.get("/api/runtime/checks").json()
    assert len(calls) == 1 and result["source_windows"] == window
    assert next(r for r in result["items"] if r["update"]["id"] == "REQ-04")["declared_events"] == 1


def test_selected_security_guide_links_reach_implementation_and_test():
    guide = REPO_ROOT / "docs/security/README.md"
    expected = {row["update"]["id"] for row in CHECKS}
    seen = set()
    for line in guide.read_text(encoding="utf-8").splitlines():
        cells = [cell.strip() for cell in line.split("|")]
        if len(cells) < 3 or cells[1] not in expected:
            continue
        check = cells[1]
        assert check not in seen, check
        seen.add(check)
        links = re.findall(r"\[([^\]]+)\]\(([^)]+\.py)#L(\d+)\)", cells[-2])
        assert len(links) == 2, check
        for index, (label, filename, number) in enumerate(links):
            path = (guide.parent / filename).resolve()
            assert path.is_relative_to(REPO_ROOT / "runtime"), check
            lines = path.read_text(encoding="utf-8").splitlines()
            assert 1 <= int(number) <= len(lines), (check, filename, number)
            definition = re.match(r"\s*(?:async )?def (\w+)\(", lines[int(number) - 1])
            assert definition, (check, filename, number)
            if index == 0:
                assert definition[1] == label.strip("`").split(".")[-1], check
            else:
                assert path.is_relative_to(REPO_ROOT / "runtime/tests"), check
                assert definition[1].startswith("test_"), check
    assert seen == expected
