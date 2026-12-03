"""OBS-09 고정 로그 계약(request-info-v1)의 새 판본 후보 행을 실제 이미지 소스로 검토한다.

일괄 앞단이 판본별로 내보낸 `image-sources.json`(`byul-image-sources/1`) 두 개를 읽는다.
기준(reference)은 이미 검토된 판본(현재 0.31.0), 대상(side)은 행을 더할 판본(예: 0.30.0)이다.

검사 순서:
1. 두 문서의 각 계약 소스 파일을 base64에서 되돌려 sha256·크기가 기록값과 같은지 본다.
2. 기준 export의 파일 SHA가 검토된 계약 `sources[].sha256`과 같은지 본다(기준 앵커).
3. 계약 `lines` 구간과 겹치는 대상 함수·클래스·모듈 상수를 기준 파일에서 ast로 찾는다(이름을 추측하지 않는다).
4. 대상 판본 같은 파일에서 같은 이름을 찾아 정규화한 ast(`include_attributes=False`)를 비교한다.
   docstring만 다른 것도 거부한다(관측 의미 재검토 대상).
5. request_logger의 "Received request" INFO 호출 줄을 양쪽에서 구한다(실측 분석의 source_line).
6. 대상 판본에 이미 검토된 재생 고정값이 있으면 파일 SHA·INFO 줄이 같은지 대조한다.

모든 대상이 IDENTICAL이고 거부 사유가 없을 때만 후보 행(`candidate: true`, `pin_status: candidate_pin`)을
보고서에 싣는다. 이 도구는 adapters·assets에 아무것도 쓰지 않는다. 행 추가는 사람이 검토한 뒤 따로 한다.
엔진을 import하거나 실행하지 않는다. 로컬 Mac에서는 실행하지 않고 CI·원격에서 실행한다.

예:
  uv run python -m tools.obs09_release_row \
      --reference-sources run/candidate/image-sources.json --reference-version 0.31.0 \
      --side-sources run/baseline/image-sources.json --side-version 0.30.0 --out obs09-review.json
"""
from __future__ import annotations

import argparse
import ast
import base64
import binascii
import copy
import difflib
import hashlib
import json
import re
import sys
from pathlib import Path

SCHEMA = "guard-obs09-release-row-review/1"
SOURCES_SCHEMA = "byul-image-sources/1"
CONTRACT_PROFILE = "request-info-v1"
REQUEST_LOGGER_PATH = "vllm/entrypoints/serve/utils/request_logger.py"
LOGGER_PATH = "vllm/logger.py"
FORMATTER_PATH = "vllm/logging_utils/formatter.py"
INFO_TEXT = "Received request"
# Exported next to the contract files but outside the reviewed contract: reported, never judged.
INFORMATIONAL_PATHS = ("vllm/entrypoints/logger.py",)
DEFAULT_REFERENCE_LINE = 65
_HEX = re.compile(r"[0-9a-f]{64}")
_PINNED = re.compile(r"[a-z0-9][a-z0-9._:/-]*@sha256:[0-9a-f]{64}")
_RANGE = re.compile(r"([1-9][0-9]*)(?:-([1-9][0-9]*))?")


def parse_lines(text):
    """'27-33,64-103' -> [(27, 33), (64, 103)]."""
    if type(text) is not str or not text:
        raise ValueError("contract lines must be a non-empty string")
    out = []
    for part in text.split(","):
        match = _RANGE.fullmatch(part.strip())
        if match is None:
            raise ValueError(f"invalid contract lines: {text!r}")
        start = int(match.group(1))
        end = int(match.group(2) or start)
        if end < start:
            raise ValueError(f"invalid contract lines: {text!r}")
        out.append((start, end))
    return out


def format_lines(ranges):
    merged = []
    for start, end in sorted(ranges):
        if merged and start <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    return ",".join(f"{a}-{b}" for a, b in merged)


def bare_image(image):
    return image.removeprefix("docker.io/") if type(image) is str else image


def _refuse(refusals, code, **detail):
    refusals.append({"code": code, **detail})


def decode_files(doc, paths, refusals, side):
    """Decode and verify each wanted file of one export. Returns path -> entry."""
    files = doc.get("files") if isinstance(doc, dict) else None
    out = {}
    for path in paths:
        record = files.get(path, None) if isinstance(files, dict) else None
        if isinstance(files, dict) and path in files and record is None:
            out[path] = {"status": "MISSING"}
        elif not isinstance(files, dict) or path not in files:
            out[path] = {"status": "NOT_EXPORTED"}
        elif isinstance(record, dict) and "error" in record:
            out[path] = {"status": "LIMIT" if record.get("error") == "limit" else "EXPORT_ERROR",
                         "error": str(record.get("error"))}
        elif (not isinstance(record, dict) or type(record.get("sha256")) is not str
              or not _HEX.fullmatch(record["sha256"]) or type(record.get("bytes")) is not int
              or type(record.get("base64")) is not str):
            out[path] = {"status": "INVALID"}
        else:
            try:
                raw = base64.b64decode(record["base64"], validate=True)
            except (binascii.Error, ValueError):
                out[path] = {"status": "INVALID"}
                continue
            digest = hashlib.sha256(raw).hexdigest()
            entry = {"sha256": record["sha256"], "bytes": record["bytes"]}
            if digest != record["sha256"] or len(raw) != record["bytes"]:
                entry.update(status="HASH_MISMATCH", decoded_sha256=digest, decoded_bytes=len(raw))
            else:
                entry.update(status="OK", raw=raw)
            out[path] = entry
        if out[path]["status"] != "OK" and path not in INFORMATIONAL_PATHS:
            _refuse(refusals, out[path]["status"] if out[path]["status"] in ("MISSING", "HASH_MISMATCH", "LIMIT")
                    else "SOURCE_UNUSABLE", side=side, path=path)
    return out


def _span(node):
    start = min([node.lineno] + [d.lineno for d in getattr(node, "decorator_list", ())])
    return start, node.end_lineno


def _shape(node, *, strip=False):
    node = copy.deepcopy(node)
    if strip:
        for child in ast.walk(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and child.body:
                first = child.body[0]
                if (isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant)
                        and isinstance(first.value.value, str)):
                    child.body = child.body[1:] or [ast.Pass()]
    return ast.dump(node, annotate_fields=True, include_attributes=False)


def _key(node, prefix):
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        return prefix + node.name
    if isinstance(node, ast.Assign) and all(isinstance(t, ast.Name) for t in node.targets):
        return prefix + ",".join(t.id for t in node.targets)
    if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
        return prefix + node.target.id
    # Other statements (imports, guarded blocks) are keyed by their own normalized content.
    return f"{prefix}<{type(node).__name__}:{hashlib.sha256(_shape(node).encode()).hexdigest()[:16]}>"


HEADER = "<header>"


def _header(node):
    """Class header only (decorators, name, bases, keywords): same node with an empty body.

    Its span ends just before the first member, so members are compared separately.
    """
    head = copy.copy(node)
    head.body = []
    head.end_lineno = max(_span(node)[0], _span(node.body[0])[0] - 1) if node.body else node.end_lineno
    return head


def targets(tree, ranges):
    """Top-level (and class member) nodes overlapping the contract lines, as (key, node).

    A class whose header lines overlap the contract also yields `<Class>.<header>`, so a changed base,
    keyword or class decorator is not hidden behind identical members.
    """
    out = []

    def walk(body, prefix):
        for node in body:
            start, end = _span(node)
            if not any(start <= b and a <= end for a, b in ranges):
                continue
            if isinstance(node, ast.ClassDef):
                before = len(out)
                walk(node.body, prefix + node.name + ".")
                if len(out) == before:
                    out.append((prefix + node.name, node))
                    continue
                head = _header(node)
                h_start, h_end = _span(head)
                if any(h_start <= b and a <= h_end for a, b in ranges):
                    out.insert(before, (prefix + node.name + "." + HEADER, head))
            else:
                out.append((_key(node, prefix), node))
    walk(tree.body, "")
    return out


def index(tree):
    """Every module-level and class-level node by key; duplicate keys keep all nodes."""
    out = {}

    def walk(body, prefix):
        for node in body:
            out.setdefault(_key(node, prefix), []).append(node)
            if isinstance(node, ast.ClassDef):
                out.setdefault(prefix + node.name + "." + HEADER, []).append(_header(node))
                walk(node.body, prefix + node.name + ".")
    walk(tree.body, "")
    return out


def _segment(text, node):
    start, end = _span(node)
    return "".join(text.splitlines(True)[start - 1:end])


def info_lines(tree):
    """Line numbers of logger `.info(...)` calls whose message names INFO_TEXT."""
    found = []
    for node in ast.walk(tree):
        if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "info"
                and node.args):
            continue
        first = node.args[0]
        parts = [first] if isinstance(first, ast.Constant) else list(getattr(first, "values", ()))
        if any(isinstance(p, ast.Constant) and isinstance(p.value, str) and INFO_TEXT in p.value for p in parts):
            found.append(node.lineno)
    return sorted(found)


def _parse(entry):
    if entry is None or entry.get("status") != "OK":
        return None, None
    try:
        text = entry["raw"].decode("utf-8")
        return text, ast.parse(text)
    except (UnicodeDecodeError, SyntaxError, ValueError):
        return None, None


def _map_lines(ranges, pairs):
    """Carry contract lines onto the side file. Exact text shifts; AST-only matches widen to the node."""
    out, widened, unmapped = [], [], []
    for a, b in ranges:
        hits = [p for p in pairs if _span(p["ref"])[0] <= b and a <= _span(p["ref"])[1]]
        if not hits:
            unmapped.append(f"{a}-{b}")
            continue
        deltas = {_span(p["side"])[0] - _span(p["ref"])[0] for p in hits}
        if all(p["text_identical"] for p in hits) and len(deltas) == 1:
            delta = deltas.pop()
            out.append((a + delta, b + delta))
            continue
        for p in hits:
            rs, re_ = _span(p["ref"])
            ss, se = _span(p["side"])
            if p["text_identical"]:
                out.append((max(a, rs) + ss - rs, min(b, re_) + ss - rs))
            else:
                out.append((ss, se))
                widened.append(p["key"])
    return out, widened, unmapped


def review(reference_doc, side_doc, *, reference_contract, reference_version, side_version,
           reference_line=DEFAULT_REFERENCE_LINE, known_side_pins=None):
    """Pure review. Returns the report; `candidate_row` is set only when nothing was refused."""
    refusals = []
    report = {"schema": SCHEMA, "contract_profile": CONTRACT_PROFILE, "candidate_row": None}
    if not isinstance(reference_contract, dict) or reference_contract.get("profile") != CONTRACT_PROFILE:
        _refuse(refusals, "REFERENCE_CONTRACT_UNAVAILABLE")
        report.update(refusals=refusals)
        return report
    sources = reference_contract.get("sources") or []
    contract_paths = [s["path"] for s in sources]
    paths = contract_paths + [p for p in INFORMATIONAL_PATHS if p not in contract_paths]
    sides = {}
    for name, doc, version in (("reference", reference_doc, reference_version), ("side", side_doc, side_version)):
        if not isinstance(doc, dict) or doc.get("schema") != SOURCES_SCHEMA:
            _refuse(refusals, "SOURCES_SCHEMA_INVALID", side=name)
            doc = {}
        image = doc.get("image")
        if type(image) is not str or _PINNED.fullmatch(image) is None:
            _refuse(refusals, "IMAGE_NOT_PINNED", side=name)
        files = decode_files(doc, paths, refusals, name)
        sides[name] = {"version": version, "image": image, "python": doc.get("python"), "files": files}
    if reference_version == side_version or (sides["reference"]["image"] is not None
                                             and bare_image(sides["reference"]["image"]) == bare_image(sides["side"]["image"])):
        _refuse(refusals, "SIDE_IS_REFERENCE")

    # Reference anchor: the export must be the bytes the reviewed contract pinned.
    for source in sources:
        entry = sides["reference"]["files"][source["path"]]
        entry["anchor_ok"] = entry.get("status") == "OK" and entry["sha256"] == source["sha256"]
        if entry.get("status") == "OK" and not entry["anchor_ok"]:
            _refuse(refusals, "REFERENCE_IMAGE_MISMATCH", path=source["path"], expected=source["sha256"],
                    actual=entry["sha256"])

    side_index = {}
    for path, entry in sides["side"]["files"].items():
        text, tree = _parse(entry)
        if tree is not None:
            side_index[path] = (text, tree, index(tree))

    functions, new_sources, logger_lines = [], [], {}
    for source in sources:
        path = source["path"]
        ref_text, ref_tree = _parse(sides["reference"]["files"][path])
        if ref_tree is None:
            continue
        ranges = parse_lines(source["lines"])
        pairs = []
        for key, node in targets(ref_tree, ranges):
            row = {"path": path, "qualname": key, "reference_span": "%d-%d" % _span(node)}
            here = side_index.get(path)
            matches = here[2].get(key, []) if here else []
            if len(matches) > 1:
                row["status"] = "AMBIGUOUS"
            elif matches:
                other = matches[0]
                row["side_span"] = "%d-%d" % _span(other)
                if _shape(other) == _shape(node):
                    row["status"] = "IDENTICAL"
                    pairs.append({"key": key, "ref": node, "side": other,
                                  "text_identical": _segment(ref_text, node) == _segment(here[0], other)})
                elif _shape(other, strip=True) == _shape(node, strip=True):
                    row["status"] = "DOCSTRING_ONLY"
                else:
                    row["status"] = "CHANGED"
                    row["signature_equal"] = (getattr(other, "args", None) is not None
                                              and type(other) is type(node)
                                              and ast.dump(other.args) == ast.dump(node.args))
                if row["status"] != "IDENTICAL":
                    row["diff"] = "".join(difflib.unified_diff(
                        _segment(ref_text, node).splitlines(True), _segment(here[0], other).splitlines(True),
                        f"reference/{path}:{key}", f"side/{path}:{key}", n=2))
            else:
                moved = [p for p, (_, _, idx) in side_index.items() if p != path and key in idx]
                row["status"] = "MOVED" if moved else ("ABSENT" if here else "FILE_UNAVAILABLE")
                if moved:
                    row["moved_to"] = moved
            if row["status"] != "IDENTICAL":
                _refuse(refusals, "FUNCTION_" + row["status"], path=path, qualname=key)
            functions.append(row)
        here_ok = side_index.get(path) is not None
        if here_ok:
            mapped, widened, unmapped = _map_lines(ranges, pairs)
            if unmapped:
                _refuse(refusals, "CONTRACT_LINES_UNMAPPED", path=path, lines=unmapped)
            side_entry = sides["side"]["files"][path]
            new_sources.append({"path": path, "sha256": side_entry["sha256"], "lines": format_lines(mapped),
                                **({"lines_widened_for": widened} if widened else {})})
        if path == REQUEST_LOGGER_PATH:
            logger_lines["reference"] = info_lines(ref_tree)
            if here_ok:
                logger_lines["side"] = info_lines(side_index[path][1])

    if REQUEST_LOGGER_PATH not in contract_paths:
        _refuse(refusals, "REQUEST_LOGGER_NOT_IN_CONTRACT")
    line = {"reference": None, "side": None}
    for name in ("reference", "side"):
        found = logger_lines.get(name)
        if found is None:
            continue
        if len(found) != 1:
            _refuse(refusals, "REQUEST_LOGGER_LINE_AMBIGUOUS", side=name, lines=found)
        else:
            line[name] = found[0]
    if line["reference"] is not None and line["reference"] != reference_line:
        _refuse(refusals, "REFERENCE_LOGGER_LINE_MISMATCH", expected=reference_line, actual=line["reference"])
    side_logger = next((s for s in new_sources if s["path"] == REQUEST_LOGGER_PATH), None)
    if line["side"] is not None and side_logger is not None and not (
            side_logger["lines"] and any(a <= line["side"] <= b for a, b in parse_lines(side_logger["lines"]))):
        _refuse(refusals, "SIDE_LOGGER_LINE_OUTSIDE_CONTRACT", line=line["side"])
    if not functions:
        _refuse(refusals, "NO_CONTRACT_TARGETS")

    cross = None
    if known_side_pins is not None:
        known = {s["path"]: s["sha256"] for s in known_side_pins.get("sources", [])}
        cross = {"files": {}, "request_logger_line": {"known": known_side_pins.get("request_logger_line"),
                                                      "found": line["side"]}}
        for path in contract_paths:
            entry = sides["side"]["files"].get(path, {})
            same = path in known and entry.get("status") == "OK" and entry["sha256"] == known[path]
            cross["files"][path] = {"known": known.get(path), "matches": same}
            if not same:
                _refuse(refusals, "KNOWN_SIDE_PIN_MISMATCH", path=path)
        if known_side_pins.get("request_logger_line") != line["side"]:
            _refuse(refusals, "KNOWN_SIDE_LOGGER_LINE_MISMATCH")

    def view(name):
        return {"version": sides[name]["version"], "image": sides[name]["image"], "python": sides[name]["python"],
                "files": {p: {k: v for k, v in e.items() if k != "raw"} | {"informational": p in INFORMATIONAL_PATHS}
                          for p, e in sides[name]["files"].items()}}
    widened = {s["path"]: s["lines_widened_for"] for s in new_sources if s.get("lines_widened_for")}
    report.update(reference=view("reference"), side=view("side"), functions=functions, side_sources=new_sources,
                  request_logger_line=line, known_side_pins=cross, refusals=refusals)
    if not refusals:
        contract = copy.deepcopy(reference_contract)
        by_path = {s["path"]: s for s in new_sources}
        contract["sources"] = [{"path": p, "sha256": by_path[p]["sha256"], "lines": by_path[p]["lines"]}
                               for p in contract_paths]
        contract["logger_sha256"] = by_path[LOGGER_PATH]["sha256"]
        contract["formatter_sha256"] = by_path[FORMATTER_PATH]["sha256"]
        image = bare_image(sides["side"]["image"])
        report["candidate_row"] = {
            "candidate": True, "pin_status": "candidate_pin", "engine": "vllm", "version": side_version,
            "images": [image, "docker.io/" + image], "request_logger_line": line["side"], "contract": contract,
            "basis": {"reference_version": reference_version, "reference_image": sides["reference"]["image"],
                      "comparison": "every contract target AST-identical to the reviewed reference",
                      # Targets whose text differs (AST equal): their side lines cover the whole node.
                      "lines_widened_for": widened}}
    return report


def _reference_contract(image, version):
    from guard.adapters.vllm import VllmAdapter
    return VllmAdapter().native_log_contract(bare_image(image), version)


def _known_side_pins(image, version):
    """Reviewed replay pins for the side image, if any. A version mismatch raises ValueError."""
    from guard.adapters.engine_provider import VllmProvider
    found = VllmProvider().native_log_replay_profile(bare_image(image), version)
    if found is None:
        return None
    return {"sources": found["contract"]["sources"], "request_logger_line": found["request_logger_line"]}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--reference-sources", type=Path, required=True)
    parser.add_argument("--reference-version", required=True)
    parser.add_argument("--side-sources", type=Path, required=True)
    parser.add_argument("--side-version", required=True)
    parser.add_argument("--reference-line", type=int, default=DEFAULT_REFERENCE_LINE)
    parser.add_argument("--out", type=Path)
    parser.add_argument("--diff-dir", type=Path, help="거부된 대상 함수의 diff를 side.diff로 쓴다")
    args = parser.parse_args(argv)
    reference_doc = json.loads(args.reference_sources.read_text(encoding="utf-8"))
    side_doc = json.loads(args.side_sources.read_text(encoding="utf-8"))
    contract = _reference_contract(reference_doc.get("image"), args.reference_version)
    pre = []
    try:
        known = _known_side_pins(side_doc.get("image"), args.side_version)
    except ValueError as error:
        known = None
        pre.append({"code": "KNOWN_SIDE_PIN_VERSION_MISMATCH", "detail": str(error)})
    report = review(reference_doc, side_doc, reference_contract=contract,
                    reference_version=args.reference_version, side_version=args.side_version,
                    reference_line=args.reference_line, known_side_pins=known)
    if pre:
        report["refusals"] = pre + report.get("refusals", [])
        report["candidate_row"] = None
    if args.diff_dir:
        args.diff_dir.mkdir(parents=True, exist_ok=True)
        (args.diff_dir / "side.diff").write_text(
            "\n".join(row["diff"] for row in report.get("functions", []) if row.get("diff")), encoding="utf-8")
    text = json.dumps(report, indent=1, sort_keys=True, ensure_ascii=False) + "\n"
    if args.out:
        args.out.write_text(text, encoding="utf-8")
        print(json.dumps({"refusals": report["refusals"], "candidate": report["candidate_row"] is not None},
                         indent=1, ensure_ascii=False))
    else:
        sys.stdout.write(text)
    return 0 if report["candidate_row"] is not None else 1


if __name__ == "__main__":
    raise SystemExit(main())
