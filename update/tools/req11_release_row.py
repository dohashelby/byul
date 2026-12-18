"""REQ-11 소비 소스 계약(request-connection-binding-v1)을 새 판본의 설치 bytes로 줄 단위로 옮긴다.

일괄 앞단이 판본별로 내보낸 `image-sources.json`(`byul-image-sources/1`) 두 개를 읽는다.
기준(reference)은 이미 검토된 판본(현재 0.31.0 GPU manifest), 대상(side)은 행을 더할 판본(예: 0.30.0)이다.
`tools/obs09_release_row.py`는 감싼 노드 전체의 ast가 같아야 하지만, 이 도구는 계약 줄만 같기를 요구하고
감싼 함수(또는 클래스)의 나머지 변경은 사람이 검토한 기록으로만 받는다.

검사 순서:
1. 두 문서의 계약 소스 파일을 base64에서 되돌려 sha256·크기가 기록값과 같은지 본다.
2. 기준 export의 파일 SHA가 검토된 계약 `sources[].sha256`과 같은지 본다(기준 앵커).
3. 계약 `lines`의 각 구간을 대상 파일에서 글자 그대로 같은 블록으로 찾는다. 정확히 한 곳이어야 한다.
   글자가 다른 줄은 양쪽 모두 ast로 확인한 docstring 줄일 때만 허용하고 `contract_docstring_lines`에 적는다.
   그래도 없으면 양쪽의 주석만 있는 줄(tokenizer COMMENT 앞에 공백뿐인 줄, 문자열 안의 `#`은 아님)을 빼고
   같은 블록 하나를 찾는다(주석 줄 추가·삭제·변경 허용, 2026-12-15 사용자 결정). 대상 구간은 남긴 첫 줄부터
   마지막 줄까지이고 `contract_comment_lines`에 적는다. 코드 줄이 하나라도 다르면 그대로 거부한다.
4. 각 구간을 감싸는 가장 안쪽 함수·클래스(감싼 범위)를 기준 ast에서 찾고, 대상에서 같은 이름 경로를 찾는다.
   두 범위의 텍스트가 다르면 difflib으로 바뀐 구역을 모두 나열한다(구역마다 양쪽 줄 범위와 sha256).
5. 바뀐 감싼 범위마다 검토 기록(`guard-req11-consumer-line-review/1`)이 있어야 한다. 기록은 범위 텍스트의
   sha256 두 개가 정확히 맞고, 도구가 낸 모든 구역을 검토 구역이 포함하며, 모든 판단이 `non_affecting`이어야 한다.

모두 맞을 때만 adapter 데이터에 넣을 행(`candidate_row`)을 보고서에 싣는다. 이 도구는 adapters·assets에
쓰지 않는다. 엔진을 import하거나 실행하지 않는다. 로컬 Mac에서는 실행하지 않고 CI·원격에서 실행한다.

예:
  uv run python -m tools.req11_release_row \
      --reference-sources run/candidate/image-sources.json --reference-version 0.31.0 \
      --side-sources run/baseline/image-sources.json --side-version 0.30.0 \
      --review src/guard/adapters/assets/vllm_req11_030_consumer_review.json --out req11-review.json
"""
from __future__ import annotations

import argparse
import ast
import base64
import copy
import difflib
import hashlib
import io
import json
import re
import sys
import tokenize
from pathlib import Path

from tools.obs09_release_row import SOURCES_SCHEMA, _PINNED, bare_image, decode_files, format_lines, parse_lines

SCHEMA = "guard-req11-release-row-review/1"
REVIEW_SCHEMA = "guard-req11-consumer-line-review/1"
CONTRACT_NAME = "request_binding_contract"
CONTRACT_PROFILE = "request-connection-binding-v1"
ROW_STATUS = "reviewed_line_derivation"
NON_AFFECTING = "non_affecting"
JUDGMENTS = (NON_AFFECTING, "affecting")
MODULE_SCOPE = "<module>"
_SCOPES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
_LINE = re.compile(r"[^\n]*\n|[^\n]+\Z")


def _refuse(refusals, code, **detail):
    refusals.append({"code": code, **detail})


def _sha(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def split_lines(text):
    """Lines with their '\\n' endings, numbered as the CPython tokenizer numbers '\\n'-only text."""
    return _LINE.findall(text)


def _span(node):
    start = min([node.lineno] + [d.lineno for d in getattr(node, "decorator_list", ())])
    return start, node.end_lineno


def docstring_lines(tree):
    """Line numbers covered by a module, class or function docstring (first statement string constant)."""
    found = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, *_SCOPES)) and node.body:
            first = node.body[0]
            if (isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant)
                    and isinstance(first.value.value, str)):
                found.update(range(first.lineno, first.end_lineno + 1))
    return found


def scopes(tree):
    """Every function and class as (qualname, node), nested ones named by their enclosing path."""
    out = []

    def walk(body, prefix):
        for node in body:
            if isinstance(node, _SCOPES):
                name = prefix + node.name
                out.append((name, node))
                walk(node.body, name + ".")
            else:
                # Definitions nested in compound statements (if/try/with, except handlers) keep the
                # same name path; each statement list is walked once.
                for field in ("body", "orelse", "finalbody", "handlers"):
                    inner = getattr(node, field, None)
                    if isinstance(inner, list):
                        walk([n for n in inner if isinstance(n, ast.AST)], prefix)
    walk(tree.body, "")
    return out


def enclosing(tree, start, end, line_count):
    """Innermost function or class whose span holds the whole range; the module when none does."""
    best = None
    for name, node in scopes(tree):
        s, e = _span(node)
        if s <= start and end <= e and (best is None or e - s < best[2] - best[1]):
            best = (name, s, e)
    return best or (MODULE_SCOPE, 1, line_count)


def comment_lines(text):
    """Line numbers whose only content is a `#` comment: a tokenizer COMMENT with nothing before it.

    A `#` inside a string literal is no comment. A text the tokenizer refuses has no comment lines.
    """
    lines = split_lines(text)
    found = set()
    try:
        for token in tokenize.generate_tokens(io.StringIO(text).readline):
            if token.type == tokenize.COMMENT:
                row, col = token.start
                if 1 <= row <= len(lines) and not lines[row - 1][:col].strip():
                    found.add(row)
    except (tokenize.TokenError, SyntaxError):
        return set()
    return found


def locate(ref_lines, side_lines, start, end, ref_doc, side_doc, ref_comments=frozenset(), side_comments=frozenset()):
    """Side line range of the one block equal to reference lines start..end.

    Returns (status, side_start, side_end, docstring_pairs). A block with differing lines is accepted
    only when exactly one exact block is absent and either every differing line is a docstring line on
    both sides (same width), or, failing that, the block is equal once comment-only lines are dropped
    on both sides (comments inserted, removed or changed). The side range then runs from the side line
    of the first kept reference line to that of the last. Each relaxation must find exactly one block.
    """
    block = ref_lines[start - 1:end]
    if len(block) != end - start + 1:
        return "OUT_OF_RANGE", None, None, []
    width = len(block)
    positions = range(1, len(side_lines) - width + 2)
    exact = [p for p in positions if side_lines[p - 1:p - 1 + width] == block]
    if len(exact) == 1:
        return "IDENTICAL", exact[0], exact[0] + width - 1, []
    if exact:
        return "AMBIGUOUS", None, None, []
    masked = []
    for p in positions:
        pairs = []
        for k in range(width):
            if block[k] != side_lines[p - 1 + k]:
                if start + k not in ref_doc or p + k not in side_doc:
                    break
                pairs.append((start + k, p + k))
        else:
            masked.append((p, pairs))
    if len(masked) == 1:
        p = masked[0][0]
        return "DOCSTRING_LINES_DIFFER", p, p + width - 1, masked[0][1]
    if masked:
        return "AMBIGUOUS", None, None, []
    code = [line for k, line in enumerate(block) if start + k not in ref_comments]
    if not code:
        return "UNMAPPED", None, None, []
    kept = [n for n in range(1, len(side_lines) + 1) if n not in side_comments]
    sequence = [side_lines[n - 1] for n in kept]
    found = [(kept[q], kept[q + len(code) - 1]) for q in range(len(sequence) - len(code) + 1)
             if sequence[q:q + len(code)] == code]
    if len(found) == 1:
        return "COMMENT_LINES_DIFFER", found[0][0], found[0][1], []
    return ("AMBIGUOUS" if found else "UNMAPPED"), None, None, []


def regions(ref_lines, side_lines, ref_start, side_start):
    """Changed regions of two scope texts as half-open absolute line ranges [start, end)."""
    matcher = difflib.SequenceMatcher(None, ref_lines, side_lines, autojunk=False)
    out = []
    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag == "equal":
            continue
        out.append({"tag": tag, "reference_lines": [ref_start + i1, ref_start + i2],
                    "side_lines": [side_start + j1, side_start + j2],
                    "reference_sha256": _sha("".join(ref_lines[i1:i2])),
                    "side_sha256": _sha("".join(side_lines[j1:j2]))})
    return out


def _range(value):
    return (type(value) is list and len(value) == 2 and all(type(v) is int for v in value)
            and 1 <= value[0] <= value[1])


def _contains(outer, inner):
    return outer[0] <= inner[0] and inner[1] <= outer[1]


def check_review(record, changed, *, reference_version, side_version, reference_image, side_image):
    """Refusals for one parsed review record against the changed scopes the tool found."""
    refusals = []
    if record is None:
        for scope in changed:
            _refuse(refusals, "ENCLOSING_CHANGE_UNREVIEWED", path=scope["path"], qualname=scope["qualname"],
                    reason="no review record")
        return refusals
    if (not isinstance(record, dict) or record.get("schema") != REVIEW_SCHEMA
            or type(record.get("reviewer")) is not str or not record["reviewer"].strip()
            or not isinstance(record.get("reference"), dict) or not isinstance(record.get("side"), dict)
            or type(record.get("scopes")) is not list):
        _refuse(refusals, "REVIEW_RECORD_INVALID")
        return refusals
    if (record["reference"].get("version") != reference_version or record["side"].get("version") != side_version
            or bare_image(record["reference"].get("image")) != bare_image(reference_image)
            or bare_image(record["side"].get("image")) != bare_image(side_image)):
        _refuse(refusals, "REVIEW_RECORD_TARGET_MISMATCH")
    reviewed = {}
    for entry in record["scopes"]:
        key = (entry.get("path"), entry.get("qualname")) if isinstance(entry, dict) else None
        if key is None or key in reviewed or type(entry.get("regions")) is not list:
            _refuse(refusals, "REVIEW_RECORD_INVALID", scope=None if key is None else list(key))
            continue
        reviewed[key] = entry
    wanted = {(s["path"], s["qualname"]): s for s in changed}
    for key in reviewed.keys() - wanted.keys():
        _refuse(refusals, "REVIEW_RECORD_STALE", path=key[0], qualname=key[1])
    for key, scope in wanted.items():
        entry = reviewed.get(key)
        if entry is None:
            _refuse(refusals, "ENCLOSING_CHANGE_UNREVIEWED", path=key[0], qualname=key[1], reason="scope not reviewed")
            continue
        if (entry.get("reference_sha256") != scope["reference_sha256"]
                or entry.get("side_sha256") != scope["side_sha256"]):
            _refuse(refusals, "ENCLOSING_CHANGE_UNREVIEWED", path=key[0], qualname=key[1],
                    reason="reviewed scope bytes differ")
            continue
        boxes = []
        for item in entry["regions"]:
            if (not isinstance(item, dict) or not _range(item.get("reference_lines"))
                    or not _range(item.get("side_lines")) or item.get("judgment") not in JUDGMENTS
                    or type(item.get("change")) is not str or not item["change"].strip()
                    or type(item.get("reasoning")) is not str or not item["reasoning"].strip()):
                _refuse(refusals, "REVIEW_RECORD_INVALID", path=key[0], qualname=key[1])
                continue
            boxes.append(item)
            if item["judgment"] != NON_AFFECTING:
                _refuse(refusals, "ENCLOSING_CHANGE_AFFECTS_REQUEST", path=key[0], qualname=key[1],
                        reference_lines=item["reference_lines"], side_lines=item["side_lines"])
        for region in scope["regions"]:
            if not any(_contains(b["reference_lines"], region["reference_lines"])
                       and _contains(b["side_lines"], region["side_lines"]) for b in boxes):
                _refuse(refusals, "ENCLOSING_CHANGE_UNREVIEWED", path=key[0], qualname=key[1],
                        reference_lines=region["reference_lines"], side_lines=region["side_lines"])
        for box in boxes:
            if not any(_contains(box["reference_lines"], r["reference_lines"])
                       and _contains(box["side_lines"], r["side_lines"]) for r in scope["regions"]):
                _refuse(refusals, "REVIEW_RECORD_STALE", path=key[0], qualname=key[1],
                        reference_lines=box["reference_lines"], side_lines=box["side_lines"])
    return refusals


def _parse(entry):
    if entry is None or entry.get("status") != "OK":
        return None
    try:
        text = entry["raw"].decode("utf-8")
        if "\r" in text:
            return None  # Line numbers would depend on the tokenizer's CR handling; refuse instead.
        return text, split_lines(text), ast.parse(text)
    except (UnicodeDecodeError, SyntaxError, ValueError):
        return None


def review(reference_doc, side_doc, *, reference_contract, reference_version, side_version,
           review_record=None, review_record_name=None):
    """Pure review. `review_record` is the record file bytes. `candidate_row` is set only without refusals."""
    refusals = []
    report = {"schema": SCHEMA, "contract_profile": CONTRACT_PROFILE, "candidate_row": None}
    if not isinstance(reference_contract, dict) or reference_contract.get("profile") != CONTRACT_PROFILE:
        _refuse(refusals, "REFERENCE_CONTRACT_UNAVAILABLE")
        report.update(refusals=refusals)
        return report
    sources = reference_contract.get("sources") or []
    paths = [s["path"] for s in sources]
    sides = {}
    for name, doc, version in (("reference", reference_doc, reference_version), ("side", side_doc, side_version)):
        if not isinstance(doc, dict) or doc.get("schema") != SOURCES_SCHEMA:
            _refuse(refusals, "SOURCES_SCHEMA_INVALID", side=name)
            doc = {}
        image = doc.get("image")
        if type(image) is not str or _PINNED.fullmatch(image) is None:
            _refuse(refusals, "IMAGE_NOT_PINNED", side=name)
        sides[name] = {"version": version, "image": image, "python": doc.get("python"),
                       "files": decode_files(doc, paths, refusals, name)}
    if reference_version == side_version or (type(sides["reference"]["image"]) is str
                                             and bare_image(sides["reference"]["image"]) == bare_image(sides["side"]["image"])):
        _refuse(refusals, "SIDE_IS_REFERENCE")
    if (type(sides["reference"]["image"]) is str and type(reference_contract.get("image_digest")) is str
            and bare_image(sides["reference"]["image"]) != bare_image(reference_contract["image_digest"])):
        _refuse(refusals, "REFERENCE_IMAGE_NOT_CONTRACT_IMAGE")

    for source in sources:
        entry = sides["reference"]["files"][source["path"]]
        entry["anchor_ok"] = entry.get("status") == "OK" and entry["sha256"] == source["sha256"]
        if entry.get("status") == "OK" and not entry["anchor_ok"]:
            _refuse(refusals, "REFERENCE_IMAGE_MISMATCH", path=source["path"], expected=source["sha256"],
                    actual=entry["sha256"])

    mapped_sources, docstring_pairs, comment_rows, line_rows, changed, scope_rows = [], [], [], [], [], {}
    for source in sources:
        path = source["path"]
        ref = _parse(sides["reference"]["files"][path])
        side = _parse(sides["side"]["files"][path])
        if ref is None or side is None:
            if sides["reference"]["files"][path].get("status") == "OK" and ref is None:
                _refuse(refusals, "SOURCE_UNPARSABLE", side="reference", path=path)
            if sides["side"]["files"][path].get("status") == "OK" and side is None:
                _refuse(refusals, "SOURCE_UNPARSABLE", side="side", path=path)
            continue
        (ref_source, ref_lines, ref_tree), (side_source, side_lines, side_tree) = ref, side
        ref_doc, side_doc = docstring_lines(ref_tree), docstring_lines(side_tree)
        ref_comments, side_comments = comment_lines(ref_source), comment_lines(side_source)
        side_scopes = {}
        for qualname, node in scopes(side_tree):
            side_scopes.setdefault(qualname, []).append(node)
        mapped = []
        for start, end in parse_lines(source["lines"]):
            status, side_start, side_end, pairs = locate(ref_lines, side_lines, start, end, ref_doc, side_doc,
                                                         ref_comments, side_comments)
            row = {"path": path, "reference_lines": f"{start}-{end}", "status": status}
            qualname, s_ref, e_ref = enclosing(ref_tree, start, end, len(ref_lines))
            row["scope"] = qualname
            if side_start is None:
                _refuse(refusals, "CONTRACT_LINES_" + status, path=path, lines=f"{start}-{end}")
                line_rows.append(row)
                continue
            row["side_lines"] = f"{side_start}-{side_end}"
            mapped.append((side_start, side_end))
            for ref_line, side_line in pairs:
                docstring_pairs.append({"path": path, "reference_line": ref_line, "side_line": side_line})
            if status == "COMMENT_LINES_DIFFER":
                comment_rows.append({
                    "path": path, "reference_lines": row["reference_lines"], "side_lines": row["side_lines"],
                    "reference_comment_lines": sorted(n for n in ref_comments if start <= n <= end),
                    "side_comment_lines": sorted(n for n in side_comments if side_start <= n <= side_end)})
            if qualname == MODULE_SCOPE:
                s_side, e_side = 1, len(side_lines)
            else:
                found = side_scopes.get(qualname, [])
                if len(found) != 1:
                    _refuse(refusals, "ENCLOSING_SCOPE_AMBIGUOUS" if found else "ENCLOSING_SCOPE_ABSENT",
                            path=path, qualname=qualname)
                    line_rows.append(row)
                    continue
                s_side, e_side = _span(found[0])
            if not (s_side <= side_start and side_end <= e_side):
                _refuse(refusals, "CONTRACT_LINES_OUTSIDE_SCOPE", path=path, qualname=qualname,
                        side_lines=row["side_lines"])
            line_rows.append(row)
            key = (path, qualname)
            if key in scope_rows:
                continue
            ref_text, side_text = ref_lines[s_ref - 1:e_ref], side_lines[s_side - 1:e_side]
            scope = {"path": path, "qualname": qualname, "reference_span": f"{s_ref}-{e_ref}",
                     "side_span": f"{s_side}-{e_side}", "reference_sha256": _sha("".join(ref_text)),
                     "side_sha256": _sha("".join(side_text)),
                     "regions": [] if ref_text == side_text else regions(ref_text, side_text, s_ref, s_side)}
            scope_rows[key] = scope
            if scope["regions"]:
                changed.append(scope)
        side_entry = sides["side"]["files"][path]
        mapped_sources.append({"path": path, "sha256": side_entry["sha256"], "lines": format_lines(mapped)})
    if not line_rows:
        _refuse(refusals, "NO_CONTRACT_LINES")

    record, record_sha = None, None
    if review_record is not None:
        record_sha = hashlib.sha256(review_record).hexdigest()
        try:
            record = json.loads(review_record.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            record = {}
    refusals.extend(check_review(record, changed, reference_version=reference_version, side_version=side_version,
                                 reference_image=sides["reference"]["image"], side_image=sides["side"]["image"]))

    def view(name):
        return {"version": sides[name]["version"], "image": sides[name]["image"], "python": sides[name]["python"],
                "files": {p: {k: v for k, v in e.items() if k != "raw"} for p, e in sides[name]["files"].items()}}
    report.update(reference=view("reference"), side=view("side"), contract_lines=line_rows,
                  contract_docstring_lines=docstring_pairs, contract_comment_lines=comment_rows,
                  scopes=list(scope_rows.values()), side_sources=mapped_sources, review_record_sha256=record_sha,
                  refusals=refusals)
    if refusals:
        return report
    contract = {k: copy.deepcopy(v) for k, v in reference_contract.items() if k not in ("engine_version", "image_digest")}
    by_path = {s["path"]: s for s in mapped_sources}
    contract["sources"] = [{"path": p, "sha256": by_path[p]["sha256"], "lines": by_path[p]["lines"]} for p in paths]
    image = bare_image(sides["side"]["image"])
    # A row that needed the comment-only exception says so; rows without it keep their earlier basis bytes.
    excepted = "docstring-only and comment-only lines" if comment_rows else "docstring-only lines"
    report["candidate_row"] = {
        "name": CONTRACT_NAME, "engine": "vllm", "version": side_version, "status": ROW_STATUS,
        "images": [image, "docker.io/" + image], "contract": contract,
        "review_record": review_record_name if record_sha is not None else None, "review_record_sha256": record_sha,
        "basis": {"tool": "tools/req11_release_row.py", "schema": SCHEMA, "reference_version": reference_version,
                  "reference_image": bare_image(sides["reference"]["image"]),
                  "comparison": ("every reference contract line range maps to exactly one equal side line block "
                                 f"({excepted} excepted); every changed region of the enclosing "
                                 "function or class is reviewed as not affecting the fixed request"),
                  "contract_docstring_lines": docstring_pairs,
                  **({"contract_comment_lines": comment_rows} if comment_rows else {}),
                  # Region lists stay in the report and the review record; the row keeps the scope bytes.
                  "scopes": [{k: v for k, v in s.items() if k != "regions"} | {"changed": bool(s["regions"])}
                             for s in scope_rows.values()]}}
    return report


def _reference_contract(image, version):
    from guard.adapters.vllm import VllmAdapter
    return VllmAdapter().request_binding_contract(bare_image(image), version)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--reference-sources", type=Path, required=True)
    parser.add_argument("--reference-version", required=True)
    parser.add_argument("--side-sources", type=Path, required=True)
    parser.add_argument("--side-version", required=True)
    parser.add_argument("--review", type=Path, help="검토 기록(guard-req11-consumer-line-review/1)")
    parser.add_argument("--out", type=Path)
    parser.add_argument("--diff-dir", type=Path, help="바뀐 감싼 범위의 unified diff를 scopes.diff로 쓴다")
    args = parser.parse_args(argv)
    reference_doc = json.loads(args.reference_sources.read_text(encoding="utf-8"))
    side_doc = json.loads(args.side_sources.read_text(encoding="utf-8"))
    contract = _reference_contract(reference_doc.get("image"), args.reference_version)
    record = args.review.read_bytes() if args.review else None
    report = review(reference_doc, side_doc, reference_contract=contract, reference_version=args.reference_version,
                    side_version=args.side_version, review_record=record,
                    review_record_name=args.review.name if args.review else None)
    report["exports"] = {"reference_sha256": hashlib.sha256(args.reference_sources.read_bytes()).hexdigest(),
                         "side_sha256": hashlib.sha256(args.side_sources.read_bytes()).hexdigest()}
    if args.diff_dir:
        args.diff_dir.mkdir(parents=True, exist_ok=True)
        chunks = []
        for scope in report.get("scopes", []):
            if not scope["regions"]:
                continue
            ref = split_lines(_decoded(reference_doc, scope["path"]))
            side = split_lines(_decoded(side_doc, scope["path"]))
            rs, re_ = (int(x) for x in scope["reference_span"].split("-"))
            ss, se = (int(x) for x in scope["side_span"].split("-"))
            chunks.append("".join(difflib.unified_diff(
                ref[rs - 1:re_], side[ss - 1:se], f"reference/{scope['path']}:{scope['qualname']}",
                f"side/{scope['path']}:{scope['qualname']}", n=3)))
        (args.diff_dir / "scopes.diff").write_text("\n".join(chunks), encoding="utf-8")
    text = json.dumps(report, indent=1, sort_keys=True, ensure_ascii=False) + "\n"
    if args.out:
        args.out.write_text(text, encoding="utf-8")
        print(json.dumps({"refusals": report["refusals"], "candidate": report["candidate_row"] is not None},
                         indent=1, ensure_ascii=False))
    else:
        sys.stdout.write(text)
    return 0 if report["candidate_row"] is not None else 1


def _decoded(doc, path):
    return base64.b64decode(doc["files"][path]["base64"]).decode("utf-8")


if __name__ == "__main__":
    raise SystemExit(main())
