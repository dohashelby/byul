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


# ---------------------------------------------------------------- native_input qualification candidate
# The REQ-08·09 lookup (`collectors/native_input_qualification`) reads its own registry file and an
# evidence document beside it. A reviewed native_input bundle yields both as candidates; they are
# checked with the unchanged `status()` reading the candidate copies (never the live asset folder).
NATIVE_EVIDENCE_SCHEMA = 'byul-native-input-actual-source-qualification/1'
NATIVE_PREPARED_FILE = 'native-input-prepared-manifest.json'
NATIVE_EVIDENCE_LIMIT = 32768


def native_input_candidate(bundle, row):
    """(qualification row, evidence bytes) from a native_input bundle that `review` already accepted."""
    from guard.collectors import native_input_qualification as qualification
    root = Path(bundle).resolve()
    if row.get('producer_key') != 'native_input':
        raise QualificationRefused(['QUALIFICATION_NATIVE_INPUT_ROW_REQUIRED'])
    document = json.loads((root / BUNDLE_FILE).read_bytes())
    if NATIVE_PREPARED_FILE not in document['files']:
        raise QualificationRefused(['QUALIFICATION_NATIVE_INPUT_PREPARED_MISSING'])
    try:
        prepared = json.loads((root / NATIVE_PREPARED_FILE).read_bytes())
        source_manifest = prepared['source_manifest_sha256']
        if prepared.get('image') != row['image'] or type(source_manifest) is not str or not re.fullmatch('[0-9a-f]{64}', source_manifest):
            raise ValueError
    except (OSError, ValueError, KeyError, TypeError):
        raise QualificationRefused(['QUALIFICATION_NATIVE_INPUT_PREPARED_INVALID']) from None
    # Every flag is a fact the accepted bundle carries: all positive cases, both negative controls,
    # the producer equal to this checkout. The full REQ-08/09 scope and the 69-check set stay incomplete.
    evidence = {'schema': NATIVE_EVIDENCE_SCHEMA, **{flag: True for flag in qualification.REQUIRED},
                'producer': row['producer'], 'image': row['image'], 'scope': row['scope'],
                'source_manifest_sha256': source_manifest, 'qualification_export_sha256': row['qualification_export_sha256'],
                'whole69_complete': False, 'full_req08_or_req09_scope_complete': False,
                'producer_authenticated': False, 'data_origin': 'DECLARED'}
    raw = canonical_json(evidence)
    if len(raw) > NATIVE_EVIDENCE_LIMIT:
        raise QualificationRefused(['QUALIFICATION_NATIVE_INPUT_EVIDENCE_TOO_LARGE'])
    digest = sha256_hex(raw)
    name = 'native-input-qualification-' + row['version'].replace('.', '_') + '-' + digest[:12] + '.json'
    candidate = {'engine': row['engine'], 'version': row['version'], 'image': row['image'], 'producer': row['producer'],
                 'scope': row['scope'], 'evidence_file': name, 'evidence_bytes': len(raw), 'evidence_sha256': digest,
                 'verified_export_sha256': row['qualification_export_sha256']}
    if set(candidate) != qualification.FIELDS:
        raise QualificationRefused(['QUALIFICATION_NATIVE_INPUT_ROW_INVALID'])
    return candidate, raw


def validate_native_input_candidate(candidate, raw, scratch):
    """Run the unchanged lookup on a scratch copy of the candidate file; registered or refused."""
    from guard.collectors import native_input_qualification as qualification
    scratch = Path(scratch)
    scratch.mkdir(parents=True, exist_ok=False)
    (scratch / candidate['evidence_file']).write_bytes(raw)
    path = scratch / 'native_input_qualifications.json'
    path.write_bytes(canonical_json({'schema': 'guard-native-input-qualifications/1', 'qualifications': [candidate]}))
    try:
        result = qualification.status(candidate['engine'], candidate['version'], candidate['image'], path=path, assets=scratch)
    except ValueError:
        raise QualificationRefused(['QUALIFICATION_NATIVE_INPUT_CANDIDATE_INVALID']) from None
    if result['registered'] is not True:
        raise QualificationRefused(['QUALIFICATION_NATIVE_INPUT_CANDIDATE_NOT_ADMITTED'])
    return result


# ---------------------------------------------------------------- SUP-03 consumer-side candidates
# The supply-read producer (`gpu_input_producers.supply_producer`) and the role producer
# (`supply_template_probe.py`) are admitted by two code tables in `executors/supply_scope_rules.py`
# (`REQUALIFIED_SUPPLY_READ_PRODUCERS`, `REGISTERED_ROLE_PRODUCERS`). A supply bundle yields a
# candidate value for one of them; a reviewed commit edits the table.
SUPPLY_BUNDLE_SCHEMA = 'byul-supply-producer-qualification-run/1'
SUPPLY_CANDIDATE_SCHEMA = 'byul-supply-producer-candidate/1'
_SUPPLY_BUNDLE_KEYS = {'schema', 'mode', 'measurement', 'kind', 'engine', 'version', 'image', 'producer',
                       'positive_cases', 'negative_controls', 'independent_basis', 'files'}
SUPPLY_EVIDENCE = {
    'supply_read': {'positive': ('approved_open_rows_attributed', 'readonly_mount_hash_matched'),
                    'independent_basis': ('node_side_hash',), 'table': 'REQUALIFIED_SUPPLY_READ_PRODUCERS'},
    'role': {'positive': ('normal_role_clean', 'challenge_removed_file_detected_exactly'),
             'independent_basis': ('bundle_bytes_compared',), 'table': 'REGISTERED_ROLE_PRODUCERS'},
}
ROLE_PRODUCER_SOURCE = Path(__file__).resolve().parents[2] / '.github' / 'scripts' / 'gpu63' / 'supply_template_probe.py'


def current_supply_producers():
    """{'supply_read': {name, version, source_sha256}, 'role': {name, version, source_sha256}} of this checkout."""
    from guard.collectors import gpu_input_producers
    return {'supply_read': gpu_input_producers.supply_producer(),
            'role': {'name': ROLE_PRODUCER_SOURCE.name, 'version': '1', 'source_sha256': _sha_file(ROLE_PRODUCER_SOURCE)}}


def _bundle_files(root, files, codes):
    if type(files) is not dict or not 1 <= len(files) <= MAX_FILES:
        raise QualificationRefused(['QUALIFICATION_FILES_INVALID', *codes])
    for name, digest in files.items():
        if type(name) is not str or not name or name.startswith('/'):
            codes.append('QUALIFICATION_FILE_CHANGED'); continue
        listed = root / name
        path = listed.resolve()
        if (listed.is_symlink() or root not in path.parents or not path.is_file()
                or type(digest) is not str or _sha_file(path) != digest):
            codes.append('QUALIFICATION_FILE_CHANGED')


def review_supply(bundle, *, producers=None):
    """The candidate table value of one SUP-03 producer bundle, or `QualificationRefused`."""
    root = Path(bundle).resolve()
    try:
        raw = (root / BUNDLE_FILE).read_bytes()
        document = json.loads(raw)
    except (OSError, ValueError):
        raise QualificationRefused(['QUALIFICATION_BUNDLE_INVALID']) from None
    if (type(document) is not dict or set(document) != _SUPPLY_BUNDLE_KEYS or document['schema'] != SUPPLY_BUNDLE_SCHEMA
            or document['kind'] not in SUPPLY_EVIDENCE):
        raise QualificationRefused(['QUALIFICATION_BUNDLE_INVALID'])
    codes = []
    if document['mode'] != 'qualification' or document['measurement'] is not False:
        codes.append('QUALIFICATION_MODE_REQUIRED')
    if _result_objects(root):
        codes.append('QUALIFICATION_RESULT_OBJECTS_PRESENT')
    files = document['files']
    _bundle_files(root, files, codes)
    kind = document['kind']
    current = (producers or current_supply_producers())[kind]
    if document['producer'] != current:
        codes.append('QUALIFICATION_PRODUCER_NOT_CURRENT')
    required = SUPPLY_EVIDENCE[kind]
    positive, problems = _cases(document['positive_cases'], required['positive'], files)
    codes.extend(problems)
    negative, problems = _cases(document['negative_controls'], registry.NEGATIVE_CONTROLS, files)
    codes.extend('QUALIFICATION_NEGATIVE_CONTROL_' + code.removeprefix('QUALIFICATION_') for code in problems)
    if document['independent_basis'] != sorted(required['independent_basis']):
        codes.append('QUALIFICATION_INDEPENDENT_BASIS_MISSING')
    if (registry.normalize_image(document['image']) is None or type(document['version']) is not str
            or not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', document['version'])
            or type(document['engine']) is not str or not re.fullmatch(r'[a-z][a-z0-9_.-]{0,63}', document['engine'])):
        codes.append('QUALIFICATION_TARGET_INVALID')
    if codes:
        raise QualificationRefused(codes)
    candidate = {'schema': SUPPLY_CANDIDATE_SCHEMA, 'kind': kind, 'table': required['table'], 'producer': current,
                 'engine': document['engine'], 'version': document['version'], 'image': document['image'],
                 'qualification_export_sha256': sha256_hex(raw), 'positive_cases': positive,
                 'negative_controls': negative, 'independent_basis': sorted(required['independent_basis']),
                 'data_origin': 'DECLARED', 'producer_authenticated': False}
    validate_supply_candidate(candidate, producers=producers)
    return candidate


def validate_supply_candidate(candidate, *, producers=None):
    """The candidate admits exactly the current producer through the consumer's own lookup."""
    from guard.executors import supply_scope_rules as rules
    current = (producers or current_supply_producers())[candidate['kind']]
    if candidate['producer'] != current:
        raise QualificationRefused(['QUALIFICATION_PRODUCER_NOT_CURRENT'])
    sha = candidate['producer']['source_sha256']
    if candidate['kind'] == 'role':
        admitted = rules.role_producer_registered({'probe_source_sha256': sha}, registered=frozenset({sha}))
        stale = rules.role_producer_registered({'probe_source_sha256': '0' * 64}, registered=frozenset({sha}))
    else:
        table = {(current['name'], current['version']): sha}
        out = rules.evaluate([], {'supported': True, 'gaps': []}, [], {}, {'chat_template': '0' * 64}, template_sha256=None,
                             readonly={}, secondary=[], secondary_gaps=[], producer=current, requalified=table)
        admitted = out['requalified_producer'] is True
        other = {**current, 'source_sha256': '0' * 64}
        stale = rules.evaluate([], {'supported': True, 'gaps': []}, [], {}, {'chat_template': '0' * 64}, template_sha256=None,
                               readonly={}, secondary=[], secondary_gaps=[], producer=other,
                               requalified=table)['requalified_producer'] is True
    if not admitted or stale:
        raise QualificationRefused(['QUALIFICATION_SUPPLY_CANDIDATE_NOT_ADMITTED'])
    return candidate


def write_candidates(rows, output, *, native_input=None, supply=None):
    """Write the review file. No live registry, asset folder or product source is ever a target.

    `native_input`: [{'row': qualification row, 'evidence_file': name, 'evidence': text}] candidates for
    `native_input_qualifications.json`; `supply`: SUP-03 table candidates. Old rows stay where they are.
    """
    output = Path(output).resolve()
    live = registry.REGISTRY.resolve()
    product = live.parents[2]  # src/guard
    if output == live or output.parent == live.parent or product in output.parents:
        raise QualificationRefused(['QUALIFICATION_OUTPUT_IS_LIVE_REGISTRY'])
    if output.exists():
        raise QualificationRefused(['QUALIFICATION_OUTPUT_EXISTS'])
    document = {'schema': registry.CANDIDATE_SCHEMA, 'reviewed': False, 'rows': rows}
    if native_input:
        document['native_input_qualifications'] = native_input
    if supply:
        document['supply_producers'] = supply
    output.write_bytes(canonical_json(document))
    return output


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest='command', required=True)
    commands.add_parser('plan')
    command = commands.add_parser('review')
    command.add_argument('--bundle', action='append', default=[])
    command.add_argument('--supply-bundle', action='append', default=[])
    command.add_argument('--output', required=True)
    args = parser.parse_args(argv)
    if args.command == 'plan':
        sys.stdout.write(json.dumps(plan(), indent=1, sort_keys=True) + '\n')
        return 0
    if not args.bundle and not args.supply_bundle:
        parser.error('review needs --bundle or --supply-bundle')
    import tempfile
    try:
        rows, native = [], []
        for bundle in args.bundle:
            row, _ = review(bundle)
            rows.append(row)
            if row['producer_key'] == 'native_input':
                candidate, raw = native_input_candidate(bundle, row)
                with tempfile.TemporaryDirectory() as scratch:
                    validate_native_input_candidate(candidate, raw, Path(scratch) / 'candidate')
                native.append({'row': candidate, 'evidence_file': candidate['evidence_file'], 'evidence': raw.decode()})
        supply = [review_supply(bundle) for bundle in args.supply_bundle]
        write_candidates(rows, args.output, native_input=native, supply=supply)
    except QualificationRefused as error:
        sys.stderr.write('REFUSED ' + ' '.join(error.codes) + '\n')
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
