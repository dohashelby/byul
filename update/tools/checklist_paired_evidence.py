"""Verify a retained paired GPU report and project public checklist evidence."""
from __future__ import annotations

import argparse
from collections import Counter
import json
from pathlib import Path
import re
from tempfile import TemporaryDirectory
from zipfile import ZipFile

from guard.models import DataOrigin, Evidence, PolicyStatus, Ref, Report, Result, Side, sha256_hex, weakest_origin
from guard.store import Store
from guard.store.bundle import restore_bundle
from guard.store.integrity import file_sha256
from guard.store.packs import get_pack


SCHEMA = "byul-paired-gpu-check-summary/1"
SIDES = (Side.baseline, Side.candidate)


def _require(condition, message):
    if not condition:
        raise ValueError(message)


def _ref(ref):
    return ref.model_dump(mode="json")


def _unique(rows):
    keyed = {row.check_id: row for row in rows}
    _require(len(keyed) == len(rows), "duplicate_check_ids")
    return keyed


def _project_side(store, report, plan, row, side, env_ref, expected):
    label = f"{row.check_id}/{side.value}"
    published = getattr(row, side.value)
    _require(published is not None and published.result is not None and published.evidence_ref is not None,
             f"missing_report_side:{label}")
    res = store.resolve(published.result)
    _require(isinstance(res, Result) and res.evidence == published.evidence_ref, f"result_evidence_ref:{label}")
    evd = store.resolve(res.evidence)
    refs = (res.ref(), evd.ref())
    _require(all(ref in report.refs and ref in report.inputs_manifest for ref in refs), f"report_refs:{label}")
    _require(isinstance(evd, Evidence) and evd.check_id == res.check_id == row.check_id
             and evd.side == res.side == side and evd.environment == env_ref and evd.plan == plan.ref()
             and evd.execution.attempt_id == report.execution_attempt_id
             and evd.ref() in res.refs and plan.inputs.policy in res.refs and res.evaluation_mode is None,
             f"side_binding:{label}")
    _require(published.execution_status == evd.execution.status and published.data_origin == evd.data_origin
             and published.verification_level == res.verification_level
             and published.security_failure_tags == res.security_failure_tags
             and published.security_reason_tags == res.security_reason_tags
             and all(getattr(published, axis) == getattr(res.verdicts, axis)
                     for axis in ("security", "functional", "performance")), f"report_side_values:{label}")
    _require(expected["selected"] is True and expected["EVD"] == _ref(evd.ref())
             and expected["RES"] == _ref(res.ref()) and expected["status"] == evd.execution.status.value
             and expected["origin"] == evd.data_origin.value and expected["security"] == res.verdicts.security.value
             and expected["product_reason"] == evd.execution.abort_reason, f"comparison_side_values:{label}")
    _require(evd.execution.abort_reason is None or
             re.fullmatch(r"[A-Z][A-Z0-9_]{0,127}", evd.execution.abort_reason), f"non_public_abort_reason:{label}")
    return {
        "execution_status": evd.execution.status.value,
        "abort_reason": evd.execution.abort_reason,
        "verification_level": res.verification_level,
        "evidence_origin": evd.data_origin.value,
        "result_origin": res.data_origin.value,
        "verdicts": res.verdicts.model_dump(mode="json"),
        "security_failure_tags": res.security_failure_tags,
        "security_reason_tags": res.security_reason_tags,
        "result_ref": _ref(res.ref()),
        "evidence_ref": _ref(evd.ref()),
    }


def _project(store, report, index):
    _require(store.resolve(report.ref()) == report, "standalone_and_stored_report_differ")
    plan = store.resolve(Ref.model_validate(index["PLAN"]))
    policy = store.resolve(plan.inputs.policy)
    pack = get_pack(store, plan.inputs.pack)
    envs = [store.resolve(ref) for ref in plan.inputs.environments]
    inputs = [plan.ref(), policy.ref(), pack.ref(), *plan.inputs.environments]
    _require(all(ref in report.refs and ref in report.inputs_manifest for ref in inputs)
             and plan.mode == report.mode and policy.pack == pack.ref() and _ref(policy.ref()) == index["POL"]
             and policy.status == report.policy_status == PolicyStatus.CONFIRMED and pack.reviewed
             and _ref(pack.ref()) == index["all_selected_request"]["pack"],
             "plan_report_inputs")
    _require(len(envs) == 2 and envs[0].engine.name == envs[1].engine.name
             and all(env.runtime.tp_size == 1 and env.runtime.gpu_count == 1 for env in envs)
             and len({env.engine.version for env in envs}) == 2, "paired_gpu_scope")
    _require({env.engine.version for env in envs} == set(index["releases"]), "comparison_release_scope")

    active = {check.id for check in pack.active_checks()}
    reported = _unique(report.by_check)
    items = _unique(plan.items)
    excluded = _unique(report.not_selected)
    selected = {check_id for check_id, row in reported.items() if row.selected}
    scope = index["all_selected_request"]
    _require(set(reported) == active and set(items) == set(pack.checks)
             and {cid for cid, item in items.items() if item.selected} == selected
             and sorted(selected) == sorted(scope["selected"])
             and set(excluded) == active - selected and sorted(excluded) == sorted(scope["excluded"])
             and index["verified_RPT_RES_EVD_rows"] == len(selected) * len(SIDES), "selection_scope")
    definitions = {entry.path: entry.sha256 for entry in pack.manifest.files_sha256}
    checks = {}
    for check_id, row in sorted(reported.items()):
        item = items[check_id]
        check = pack.checks[check_id]
        _require(item.check_revision == check.revision and item.applicability == row.applicability
                 and item.carried_over is None and row.carried_over is None and row.single is None,
                 f"check_definition:{check_id}")
        record = {"check_revision": check.revision, "check_sha256": definitions[f"checks/{check_id}.yaml"]}
        if row.selected:
            record.update(comparison=row.comparison, functional_comparison=row.functional_comparison)
        else:
            _require(row.baseline is None and row.candidate is None and row.comparison is None
                     and row.functional_comparison is None and item.not_selected_reason == excluded[check_id].reason,
                     f"unselected_report_row:{check_id}")
            record["not_selected_reason"] = excluded[check_id].reason
        checks[check_id] = record

    seen_refs = {"RES": set(), "EVD": set()}
    releases = {}
    for side, env in zip(SIDES, envs, strict=True):
        evidence_index = index["releases"][env.engine.version]
        _require(evidence_index["environment"] == _ref(env.ref()) and evidence_index["image"] == env.engine.image_digest
                 and set(evidence_index["rows"]) == active, f"comparison_environment:{side.value}")
        releases[side.value] = {"engine": env.engine.name, "version": env.engine.version}
        counts = Counter()
        for check_id, row in reported.items():
            expected = evidence_index["rows"][check_id]
            if not row.selected:
                _require(expected["selected"] is False and expected["status"] == "TP2_NOT_SELECTED"
                         and not ({"RES", "EVD"} & expected.keys()), f"unselected_comparison_row:{check_id}/{side.value}")
                counts["TP2_NOT_SELECTED"] += 1
                continue
            result = _project_side(store, report, plan, row, side, env.ref(), expected)
            _require(result["result_origin"] == weakest_origin(
                [DataOrigin(result["evidence_origin"]), policy.data_origin, plan.data_origin]),
                f"result_origin:{check_id}/{side.value}")
            for kind, field in (("RES", "result_ref"), ("EVD", "evidence_ref")):
                ref = Ref.model_validate(result[field])
                identity = (ref.id, ref.revision)
                _require(identity not in seen_refs[kind], f"reused_{kind}_ref:{check_id}/{side.value}")
                seen_refs[kind].add(identity)
            checks[check_id][side.value] = result
            counts[result["execution_status"]] += 1
        _require(dict(counts) == evidence_index["counts"], f"comparison_counts:{side.value}")
    for kind, identities in seen_refs.items():
        for refs in (report.refs, report.inputs_manifest):
            refs_of_kind = [(r.id, r.revision) for r in refs if r.kind == kind]
            _require(len(refs_of_kind) == len(identities) and set(refs_of_kind) == identities, f"report_{kind}_coverage")
    return {"pack_ref": _ref(pack.ref()), "releases": releases, "checks": checks}


def project(report_path: Path, evidence_zip: Path, comparison_path: Path, *, run: str) -> dict:
    """Restore and verify the original closure before emitting the selected public fields."""
    report_bytes = report_path.read_bytes()
    comparison_bytes = comparison_path.read_bytes()
    index = json.loads(comparison_bytes)
    report = Report.model_validate_json(report_bytes)
    _require(index["schema"] == "byul-verified-native-normal-attempt/1"
             and report.official is True and index["official"] is True
             and report.mode == "update" and report.execution_attempt_id
             and report.execution_attempt_id == index["execution_attempt_id"]
             and report.hash_ok() and _ref(report.ref()) == index["RPT"], "official_report_identity")
    digests = {"report": sha256_hex(report_bytes), "evidence_zip": file_sha256(evidence_zip),
               "comparison_table": sha256_hex(comparison_bytes)}
    indexed_archive = index["archive"]
    _require(digests["report"] == index["report_sha256"] and digests["evidence_zip"] == indexed_archive["zip_sha256"],
             "comparison_source_sha256")
    with TemporaryDirectory(prefix="checklist-paired-evidence-") as temp:
        restored = Path(temp) / "store"
        manifest = restore_bundle(evidence_zip, restored)
        with ZipFile(evidence_zip) as archive:
            manifest_sha = sha256_hex(archive.read("manifest.json"))
        _require(manifest_sha == indexed_archive["manifest_sha256"]
                 and len(manifest["files"]) == indexed_archive["files"]
                 and manifest["files"]["store.sqlite"] == indexed_archive["store_sqlite"], "comparison_bundle_manifest")
        public = _project(Store.read_only(restored, immutable=True), report, index)
    return {"schema": SCHEMA, "run": run, "report_ref": _ref(report.ref()), "source_sha256": digests, **public}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", required=True, type=Path)
    parser.add_argument("--evidence-zip", required=True, type=Path)
    parser.add_argument("--comparison", required=True, type=Path)
    parser.add_argument("--run", required=True)
    output = parser.add_mutually_exclusive_group(required=True)
    output.add_argument("--check", type=Path, metavar="SUMMARY")
    output.add_argument("--output", type=Path, metavar="SUMMARY")
    args = parser.parse_args(argv)
    data = project(args.report, args.evidence_zip, args.comparison, run=args.run)
    expected = (json.dumps(data, sort_keys=True, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    if args.check is not None:
        if not args.check.is_file() or args.check.read_bytes() != expected:
            print(f"OUT_OF_DATE {args.check}")
            return 1
    else:
        with args.output.open("xb") as stream:
            stream.write(expected)
    print(f"verified {data['report_ref']['id']} checks={len(data['checks'])} "
          f"side_chains={sum('not_selected_reason' not in row for row in data['checks'].values()) * len(SIDES)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
