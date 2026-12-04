"""Producer re-qualification run review for REQ-08·09·10·19·20 (2026-12-04 user decision).

"남은 PASS 경로 세 갈래를 연다", third branch: the changed and new producers are qualified
on the GPU in a run separate from measurement. This tool is that run's host side:

- `plan`: per producer key, the current producer identity (from this checkout), the
  positive cases, the negative controls and the independent basis a qualification run
  must produce. It starts nothing.
- `review`: reads one qualification bundle directory and, when every rule holds, writes
  candidate registration rows to a review file. It never writes the live registry
  (`src/guard/adapters/assets/stock_producer_registrations.json`); a reviewed commit moves
  rows there.

Rules of `review` (fail closed; any failure writes nothing):
- the bundle declares `mode: qualification` and `measurement: false`; it holds no guard
  result objects (no RES/EVD/RPT file and no `store/` directory): a qualification run
  produces no verdict;
- every listed file exists with its SHA-256; the bundle names one engine image;
- the producer identity equals the one computed from this checkout (a stale bundle of
  other bytes registers nothing);
- every positive case and every negative control (tampered observer source refused,
  missing record incomplete) passed, each with an evidence file in the bundle; the
  independent basis is exactly the one the producer key needs;
- REQ-19·REQ-20 rows declare the V1 runner and the actual cudagraph mode.

The rows keep `producer_authenticated: false` and `data_origin: DECLARED`: registration
means "these bytes ran on this image as qualified", not authentication.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

from guard.executors import stock_producer_registration as registry
from guard.models import canonical_json, sha256_hex

BUNDLE_SCHEMA = 'byul-producer-qualification-run/1'
BUNDLE_FILE = 'qualification.json'
REVIEW_SCHEMA = 'byul-producer-qualification-review/1'
_RESULT_OBJECT = re.compile(r'(?i)^(res|evd|rpt)[-_.]')
_BUNDLE_KEYS = {'schema', 'mode', 'measurement', 'engine', 'version', 'image', 'producer_key', 'producer', 'scope',
                'positive_cases', 'negative_controls', 'independent_basis', 'files'}
MAX_FILES = 4096


class QualificationRefused(ValueError):
    """The bundle cannot yield a candidate row; `codes` says why."""

    def __init__(self, codes):
        super().__init__(','.join(sorted(set(codes))))
        self.codes = sorted(set(codes))


def plan(keys=registry.PRODUCER_KEYS):
    """What a qualification run must produce for each producer key, with current identities."""
    producers = registry.current_producers(keys)
    return {'schema': 'byul-producer-qualification-plan/1', 'measurement': False,
            'negative_controls': list(registry.NEGATIVE_CONTROLS),
            'checks': {check: list(keys_) for check, keys_ in registry.CHECK_PRODUCERS.items()},
            'producers': {key: {'producer': producers[key],
                                'positive_cases': list(registry.REQUIRED_EVIDENCE[key]['positive']),
                                'independent_basis': sorted(registry.REQUIRED_EVIDENCE[key]['independent_basis']),
                                'scope': registry.SCOPES.get(key, {'runner': registry.RUNNER_SCOPE,
                                                                    'cudagraph_mode': 'declared by the run'})}
                          for key in keys}}


def _sha_file(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _result_objects(root):
    found = []
    for path in root.rglob('*'):
        relative = path.relative_to(root)
        if path.is_dir() and path.name == 'store':
            found.append(relative.as_posix())
        elif path.is_file() and _RESULT_OBJECT.match(path.name):
            found.append(relative.as_posix())
    return sorted(found)


def _cases(value, required, files):
    """{name: True} when every required case passed with a listed evidence file; codes otherwise."""
    codes = []
    if type(value) is not dict or set(value) != set(required):
        return None, ['QUALIFICATION_CASES_INCOMPLETE']
    for name in required:
        row = value[name]
        if (type(row) is not dict or set(row) != {'passed', 'evidence'} or row['passed'] is not True
                or type(row['evidence']) is not str or row['evidence'] not in files):
            codes.append('QUALIFICATION_CASE_NOT_PASSED:' + name)
    return ({name: True for name in required} if not codes else None), codes


def review(bundle, *, producers=None):
    """The candidate row and review summary of one bundle directory, or `QualificationRefused`."""
    root = Path(bundle).resolve()
    try:
        raw = (root / BUNDLE_FILE).read_bytes()
        document = json.loads(raw)
    except (OSError, ValueError):
        raise QualificationRefused(["QUALIFICATION_BUNDLE_INVALID"]) from None
    codes = []
    if type(document) is not dict or set(document) != _BUNDLE_KEYS or document['schema'] != BUNDLE_SCHEMA:
        raise QualificationRefused(['QUALIFICATION_BUNDLE_INVALID'])
    if document['mode'] != 'qualification' or document['measurement'] is not False:
        codes.append('QUALIFICATION_MODE_REQUIRED')
    leaked = _result_objects(root)
    if leaked:
        codes.append('QUALIFICATION_RESULT_OBJECTS_PRESENT')
    files = document['files']
    if type(files) is not dict or not 1 <= len(files) <= MAX_FILES:
        raise QualificationRefused(['QUALIFICATION_FILES_INVALID', *codes])
    for name, digest in files.items():
        if type(name) is not str or not name or name.startswith("/"):
            codes.append("QUALIFICATION_FILE_CHANGED"); continue
        listed = root / name
        path = listed.resolve()
        if (listed.is_symlink() or root not in path.parents or not path.is_file()
                or type(digest) is not str or _sha_file(path) != digest):
            codes.append('QUALIFICATION_FILE_CHANGED')
    key = document['producer_key']
    if type(key) is not str or key not in registry.REQUIRED_EVIDENCE:
        raise QualificationRefused(['QUALIFICATION_PRODUCER_KEY_INVALID', *codes])
    current = (producers or registry.current_producers((key,)))[key]
    if document['producer'] != current:
        codes.append('QUALIFICATION_PRODUCER_NOT_CURRENT')
    required = registry.REQUIRED_EVIDENCE[key]
    positive, problems = _cases(document['positive_cases'], required['positive'], files)
    codes.extend(problems)
    negative, problems = _cases(document['negative_controls'], registry.NEGATIVE_CONTROLS, files)
    codes.extend('QUALIFICATION_NEGATIVE_CONTROL_' + code.removeprefix('QUALIFICATION_') for code in problems)
    if document['independent_basis'] != sorted(required['independent_basis']):
        codes.append('QUALIFICATION_INDEPENDENT_BASIS_MISSING')
    if codes:
        raise QualificationRefused(codes)
    summary = {'schema': REVIEW_SCHEMA, 'bundle_sha256': sha256_hex(raw), 'files': dict(sorted(files.items())),
               'producer_key': key, 'producer': current, 'result_objects': [], 'measurement': False}
    row = {'schema': registry.ROW_SCHEMA, 'producer_key': key, 'producer': current, 'engine': document['engine'],
           'version': document['version'], 'image': document['image'], 'scope': document['scope'],
           'qualification_export_sha256': sha256_hex(raw),
           'qualification_review_sha256': sha256_hex(canonical_json(summary)),
           'positive_cases': positive, 'negative_controls': negative,
           'independent_basis': sorted(required['independent_basis']),
           'data_origin': 'DECLARED', 'producer_authenticated': False}
    try:
        registry.validate_row(row)
    except ValueError:
        raise QualificationRefused(['QUALIFICATION_ROW_INVALID']) from None
    return row, summary


def write_candidates(rows, output):
    """Write the review file. The live registry (and its asset directory) is never a target."""
    output = Path(output).resolve()
    live = registry.REGISTRY.resolve()
    if output == live or output.parent == live.parent:
        raise QualificationRefused(['QUALIFICATION_OUTPUT_IS_LIVE_REGISTRY'])
    if output.exists():
        raise QualificationRefused(['QUALIFICATION_OUTPUT_EXISTS'])
    document = {'schema': registry.CANDIDATE_SCHEMA, 'reviewed': False, 'rows': rows}
    output.write_bytes(canonical_json(document))
    return output


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest='command', required=True)
    commands.add_parser('plan')
    command = commands.add_parser('review')
    command.add_argument('--bundle', action='append', required=True)
    command.add_argument('--output', required=True)
    args = parser.parse_args(argv)
    if args.command == 'plan':
        sys.stdout.write(json.dumps(plan(), indent=1, sort_keys=True) + '\n')
        return 0
    try:
        rows = [review(bundle)[0] for bundle in args.bundle]
        write_candidates(rows, args.output)
    except QualificationRefused as error:
        sys.stderr.write('REFUSED ' + ' '.join(error.codes) + '\n')
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
