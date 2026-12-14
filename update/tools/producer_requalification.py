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

`review --projection-bundle` (2026-12-08 user decision) reads a REQ-08·09 projection bundle of the
product executor path, recomputes every lookup flag from its named facts and writes a candidate row
only when every flag is backed (`QUALIFICATION_PROJECTION_FLAG_UNBACKED:<flag>` otherwise).
A REQ-09 bundle must come from the projection boot (2026-12-08 decision (A)): its engine window facts equal the
REQ-09 policy input limit plus one output token, and the engine value is re-derived from that boot's own
startup config lines kept with their SHA-256 (`window_bound`, `QUALIFICATION_PROJECTION_ENGINE_WINDOW_UNBOUND`).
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


# ---------------------------------------------------------------- REQ-08·09 projection candidates
# 2026-12-08 user decision: the REQ-09 original-rejection projection and the REQ-08 reused-field
# projection are qualified by a GPU requalify run of the PRODUCT executor path with the real enterprise
# policy values (`.github/scripts/gpu63/requal_projection.py`). A projection bundle never yields a flag
# from a stored boolean: every flag is recomputed here from the named facts of the product run and the
# controls, and one unbacked flag refuses the candidate (`QUALIFICATION_PROJECTION_FLAG_UNBACKED:<flag>`).
# Candidate rows are checked with the lookups' own `status(path=, assets=)` on a scratch copy; the live
# registries are never written. Rows only ever come from this tool's output after a reviewed run.
PROJECTION_BUNDLE_SCHEMA = 'byul-projection-qualification-run/1'
PROJECTION_RUN_SCHEMA = 'byul-projection-product-run/1'
PROJECTION_REVIEW_SCHEMA = 'byul-projection-qualification-review/1'
PROJECTION_RUN_FILE = 'product-run.json'
PROJECTION_IDENTITIES_FILE = 'identities.json'
PROJECTION_ARTIFACTS_FILE = 'artifacts.json'
PROJECTION_EVIDENCE_LIMIT = 32768
_PROJECTION_BUNDLE_KEYS = {'schema', 'mode', 'measurement', 'kind', 'check', 'engine', 'version', 'image', 'producer',
                           'native_capture_dependency', 'scope', 'host_runtime', 'policy_source_sha256',
                           'positive_cases', 'negative_controls', 'files'}
PACK = Path(__file__).resolve().parents[1] / 'packs' / 'PACK-BASELINE'
# Damage kinds of the REQ-09 `missing_or_other_site_refused` control; each is applied to every pair-case.
REJECTION_DAMAGES = ('raise_removed', 'call_removed', 'root_close_removed', 'root_close_duplicated',
                     'after_control_emptied', 'capture_gap', 'code_offset_moved', 'source_line_moved',
                     'propagated_raise', 'other_exception_kind', 'other_case_point')
# The product source facts of one reused-field request (the engine adapter's `native_reused_field_facts`):
# the frontend validation return and the three renderer/processing returns that
# `missing_or_tampered_source_refused` removes one at a time.
REUSED_SOURCE_FACTS = ('frontend_validation_return_observed', 'renderer_reuse_return_observed',
                       'chat_renderer_return_observed', 'input_processing_return_observed')
REUSED_REMOVED_FACTS = REUSED_SOURCE_FACTS[1:]
PROJECTIONS = {
    'native_input_rejection': {
        'check': 'REQ-09', 'module': 'guard.collectors.native_input_rejection_qualification',
        'evidence_schema': 'byul-original-input-rejection-actual-qualification/1',
        'registry_schema': 'guard-original-input-rejection-qualifications/1',
        'section': 'native_input_rejection_qualifications', 'evidence_prefix': 'native-input-rejection-qualification',
        # bundle case -> lookup flag it backs
        'cases': {'product_matrix_executed': 'actual_gpu_source_qualified',
                  'original_raise_sites_matched': 'source_and_raise_instructions_matched',
                  'current_fixture_links_verified': 'current_request_fixture_links_verified',
                  'token_ids_pair_two_rejections_verified': 'normal_and_two_original_rejections_verified',
                  'all_explicit_pairs_verified': 'all_explicit_pairs_verified'},
        'controls': {'tampered_projection_source_refused': 'tampered_source_rejected',
                     'missing_or_other_site_refused': 'missing_or_other_site_rejected'},
        'false_flags': ('whole69_complete', 'full_check_scope_qualified', 'producer_authenticated'),
        'producer_flips': 2},
    'reused_input': {
        'check': 'REQ-08', 'module': 'guard.collectors.reused_input_qualification',
        'evidence_schema': 'byul-reused-field-matrix-actual-qualification/1',
        'registry_schema': 'guard-reused-field-matrix-qualifications/1',
        'section': 'reused_input_qualifications', 'evidence_prefix': 'reused-input-qualification',
        'cases': {'product_fields_executed': 'actual_gpu_source_qualified',
                  'both_field_endpoint_cases_verified': 'both_field_endpoint_cases_verified',
                  'normal_control_fixture_distinct_verified': 'normal_control_fixture_distinct_verified',
                  'current_source_and_response_hmac_verified': 'current_original_source_and_response_hmac_verified',
                  'renderer_reuse_and_processing_returns_verified':
                      'original_chat_renderer_reuse_and_processing_returns_verified'},
        'controls': {'same_fixture_ambiguity_refused': 'same_fixture_ambiguity_refused',
                     'missing_or_tampered_source_refused': 'missing_or_tampered_source_refused'},
        'false_flags': ('native_gpu_token_consumption_qualified', 'whole69_complete', 'producer_authenticated'),
        'producer_flips': 1},
}
PROJECTION_KINDS = tuple(PROJECTIONS)
# 2026-12-08 decision (A): the REQ-09 length original rejection is qualified only on the projection boot whose
# engine window is the REQ-09 policy input limit plus the one output token every product fixture requests
# (`max_tokens` 1). With the approved campaign window (4096) the length case is served, never rejected, so a
# REQ-09 bundle is bound to that boot: its `product-run.json` `engine_window` must show the same window in the
# engine's own startup config line (`engine_max_model_len`), the captured target launch and its argv, each equal
# to the window derived from the policy values the review itself reads (never a literal here).
PROJECTION_OUTPUT_TOKENS = 1
PROJECTION_WINDOW_KEYS = ('engine_max_model_len', 'launch_max_model_len', 'launch_argv_max_model_len')
# The engine's own startup config value. `engine_max_model_len` alone is a value the node wrote; the review
# re-derives it from the matched startup lines kept verbatim in `engine_log_window_lines` (each with its
# SHA-256), so a hand-filled int without the engine's line is refused. The boot is named by its run
# namespace (`<root>-<side>-projection`) and the whole engine log of that boot by its SHA-256.
ENGINE_WINDOW_LOG = re.compile(r'\bmax_seq_len=(\d+)\b')
PROJECTION_RUN_SUFFIX = '-projection'
ENGINE_WINDOW_LINE_LIMIT = 8
_SHA256 = re.compile(r'^[0-9a-f]{64}$')


def engine_window_line_values(lines):
    """Sorted distinct `max_seq_len=` values of `lines` (str items only)."""
    return sorted({int(value) for line in lines if type(line) is str for value in ENGINE_WINDOW_LOG.findall(line)})


def _window_evidence(facts, window):
    """True only when the engine startup lines of the boot are kept, digest-consistent and show `window` only."""
    lines, digests = facts.get('engine_log_window_lines'), facts.get('engine_log_window_lines_sha256')
    run, log_digest = facts.get('projection_run'), facts.get('engine_log_sha256')
    return (type(lines) is list and 0 < len(lines) <= ENGINE_WINDOW_LINE_LIMIT and all(type(line) is str for line in lines)
            and len(set(lines)) == len(lines)
            and type(digests) is list and len(digests) == len(lines)
            and all(type(digest) is str and digest == hashlib.sha256(line.encode('utf-8')).hexdigest()
                    for line, digest in zip(lines, digests))
            and engine_window_line_values(lines) == [window] and facts.get('engine_log_values') == [window]
            and type(log_digest) is str and _SHA256.match(log_digest) is not None
            and type(run) is str and run.endswith(PROJECTION_RUN_SUFFIX) and len(run) > len(PROJECTION_RUN_SUFFIX))


def projection_window(values):
    """The projection boot engine window for REQ-09 policy `values`, or None without a valid input limit."""
    limit = values.get('max_input_tokens') if type(values) is dict else None
    if type(limit) is not int or limit < 1:
        return None
    return limit + PROJECTION_OUTPUT_TOKENS


def window_bound(run, values):
    """True only when every window fact of the run equals the window derived from `values` and the engine
    value is backed by that boot's own startup lines (`_window_evidence`)."""
    window = projection_window(values)
    facts = run.get('engine_window') if type(run) is dict else None
    return (window is not None and type(facts) is dict
            and all(type(facts.get(key)) is int and facts[key] == window for key in PROJECTION_WINDOW_KEYS)
            and _window_evidence(facts, window))


def _projection_module(kind):
    import importlib
    return importlib.import_module(PROJECTIONS[kind]['module'])


def current_projection_producers():
    """{kind: producer identity} of this checkout's two projection lookups."""
    return {kind: _projection_module(kind).producer() for kind in PROJECTION_KINDS}


def projection_policy(check):
    """(values of `check`, policy source SHA-256) from the confirmed enterprise decision chain."""
    from guard.models import load_pack
    from tools import campaign_config
    values, source = campaign_config.enterprise_policy_values(load_pack(PACK), [check])
    return values.get(check), source


def rejection_profile(engine, version, image, runtime):
    """The original raise-site row of exactly this engine, version, image and engine interpreter, or None."""
    from guard.adapters import vllm_native_input_rejection as original
    value = json.loads(original.PROFILES.read_bytes())
    if type(value) is not dict or type(value.get('profiles')) is not list:
        return None
    rows = [row for row in value['profiles'] if type(row) is dict
            and (row.get('engine'), row.get('version'), row.get('image'), row.get('runtime')) == (engine, version, image, runtime)]
    return rows[0] if len(rows) == 1 else None


def _dict(value):
    return value if type(value) is dict else {}


def _list(value):
    return value if type(value) is list else []


def _stock_admitted(target):
    from guard.executors.sensor_overlay_target import TARGET_CLASS
    target = _dict(target)
    return (target.get('target_class') == TARGET_CLASS
            and _dict(target.get('stock_overlay_admission')).get('admitted') is True
            and _dict(target.get('producer_registration')).get('registered') is True)


def _executed(run, units, rows):
    """The product run completed on the stock target: no EXAMPLE origin anywhere, and every pair or field's own
    capture draft (the one the native-input link finished) completed DECLARED without a cleanup error."""
    draft = _dict(run.get('draft'))
    tap = _dict(run.get('tap'))
    children = [_dict(_dict(row).get('child_draft')) for row in rows]
    return (run.get('schema') == PROJECTION_RUN_SCHEMA and run.get('error') is None and draft.get('status') == 'COMPLETED'
            and draft.get('data_origin') in ('DECLARED', 'MEASURED') and draft.get('cleanup_errors') == []
            and tap.get('complete') is True and tap.get('calls') == tap.get('expected') == len(units) == len(children)
            and all(child.get('status') == 'COMPLETED' and child.get('data_origin') == 'DECLARED'
                    and child.get('cleanup_errors') == [] for child in children))


def _producer_control(facts, flips):
    producer = _dict(_dict(facts).get('producer'))
    changed = _dict(producer.get('flips'))
    # Discriminating: in the same scratch registry the stale row is passed over without an error, while the
    # row with the current producer reaches the evidence check and is refused there (its document sets no flag).
    intact_error = producer.get('intact_row_error')
    return (producer.get('mirror_equals_current') is True and len(changed) >= flips
            and all(value is True for value in changed.values()) and producer.get('stale_row_registered') is False
            and producer.get('stale_row_error') is None and producer.get('intact_row_registered') is not True
            and type(intact_error) is str and intact_error != '')


def rejection_flags(run, controls, values, spec, check):
    """{flag: bool} of the REQ-09 projection lookup, recomputed from the product run and control facts."""
    from guard.input_matrix_policy import planned
    flags = dict.fromkeys(PROJECTIONS['native_input_rejection']['cases'].values(), False)
    flags.update(dict.fromkeys(PROJECTIONS['native_input_rejection']['controls'].values(), False))
    try:
        expected = planned(check, values)
    except (KeyError, TypeError, ValueError):
        return flags
    cases = _dict(_dict(spec).get('cases'))
    pair_names = list(dict.fromkeys(case_id.rpartition('|')[0] for case_id in expected))
    pairs = [row for row in _list(run.get('pairs')) if type(row) is dict]
    by_pair = {row.get('pair'): row for row in pairs}
    observations = _dict(run.get('observations'))
    rows = {row.get('case_id'): row for row in _list(observations.get('input_matrix_cases')) if type(row) is dict}
    codes = set(_list(values.get('rejection_codes')))

    def source(pair):
        return _dict(_dict(by_pair.get(pair)).get('source_facts'))

    def projected(case_id):
        pair, _, case = case_id.rpartition('|')
        return _dict(_dict(_dict(source(pair).get('projection')).get('cases')).get(case))

    def matched(case_id):
        case = case_id.rpartition('|')[2]
        site, facts = _dict(cases.get(case)), projected(case_id)
        refs = _list(facts.get('source_refs'))
        if facts.get('original_rejection_observed') is not True or len(refs) != 1 or type(refs[0]) is not dict or not site:
            return False
        ref = refs[0]
        return (all(ref.get(key) == site.get(key) for key in ('source_module', 'point', 'source_sha256', 'body_code_sha256'))
                and ref.get('exception_site') == {'source_line': site.get('source_line'), 'code_offset': site.get('code_offset'),
                                                  'direct_raise': True})

    def verified(case_id):
        row, facts = _dict(rows.get(case_id)), projected(case_id)
        return (row.get('outcome') in codes and row.get('normal_controls_pass') is True
                and facts.get('original_rejection_observed') is True and facts.get('normal_returns_observed') is True)

    def linked(pair):
        row = _dict(by_pair.get(pair))
        fixtures = _dict(row.get('fixture_sha256'))
        captured = [item for item in _list(row.get('capture_cases')) if type(item) is dict]
        return (source(pair).get('current_fixture_links_verified') is True and bool(fixtures)
                and len(captured) == len(fixtures) and {item.get('case') for item in captured} == set(fixtures)
                and all(item.get('dispatched') is True and item.get('request_fixture_sha256') == fixtures.get(item.get('case'))
                        for item in captured))

    flags['actual_gpu_source_qualified'] = (
        _executed(run, pair_names, pairs) and set(by_pair) == set(pair_names) and len(pairs) == len(pair_names)
        and all(_stock_admitted(by_pair[pair].get('target_facts')) and bool(_dict(source(pair).get('projection')).get('cases'))
                for pair in pair_names))
    flags['source_and_raise_instructions_matched'] = bool(expected) and all(matched(case_id) for case_id in expected)
    flags['current_request_fixture_links_verified'] = bool(pair_names) and all(linked(pair) for pair in pair_names)
    token_pairs = [pair for pair in pair_names if pair.endswith('|token_ids')]
    # The length rejections count only from the projection boot window (2026-12-08 decision (A)).
    window = window_bound(run, values)
    flags['normal_and_two_original_rejections_verified'] = window and bool(token_pairs) and all(
        pair + '|' + case in expected and verified(pair + '|' + case) for pair in token_pairs for case in ('token_id', 'length'))
    flags['all_explicit_pairs_verified'] = (
        window and set(pair_names) == set(_list(values.get('allowed_input_pairs'))) and observations.get('input_matrix_planned') == expected
        and all(verified(case_id) for case_id in expected))
    tampered = _dict(controls.get('tampered_projection_source_refused'))
    tampered_rows = {row.get('case_id'): row for row in _list(tampered.get('cases')) if type(row) is dict}
    flags['tampered_source_rejected'] = (
        bool(expected) and set(tampered_rows) == set(expected) and len(_list(tampered.get('cases'))) == len(expected)
        and all(row.get('intact_observed') is True and row.get('record_source_flip_observed') is False
                and row.get('record_body_flip_observed') is False and row.get('spec_flip_observed') is False
                for row in tampered_rows.values())
        and _producer_control(tampered, PROJECTIONS['native_input_rejection']['producer_flips']))
    missing = _dict(controls.get('missing_or_other_site_refused'))
    missing_rows = {row.get('case_id'): row for row in _list(missing.get('cases')) if type(row) is dict}
    files = {row.get('case_id'): row for row in _list(missing.get('files')) if type(row) is dict}
    flags['missing_or_other_site_rejected'] = (
        bool(expected) and set(missing_rows) == set(expected) and set(files) == set(expected)
        and all(row.get('intact_verified') is True and set(_dict(row.get('damages'))) == set(REJECTION_DAMAGES)
                and all(value is False for value in _dict(row.get('damages')).values()) for row in missing_rows.values())
        and all(type(row.get('dropped')) is str and bool(_list(row.get('added_gaps')))
                and 'NATIVE_REJECTION_CAPTURE_INCOMPLETE' in _list(row.get('projection_codes'))
                and row.get('intact_links') is True and row.get('damaged_links') is False for row in files.values()))
    return flags


def reused_flags(run, controls, values):
    """{flag: bool} of the REQ-08 projection lookup, recomputed from the product run and control facts."""
    flags = dict.fromkeys(PROJECTIONS['reused_input']['cases'].values(), False)
    flags.update(dict.fromkeys(PROJECTIONS['reused_input']['controls'].values(), False))
    expected = _list(values.get('reused_token_fields'))
    endpoints = _dict(values.get('reused_field_endpoints'))
    fields = [row for row in _list(run.get('fields')) if type(row) is dict]
    by_field = {row.get('field'): row for row in fields}
    observations = _dict(run.get('observations'))
    if not expected or set(by_field) != set(expected) or len(fields) != len(expected):
        return flags

    def facts(field):
        return _dict(by_field[field].get('facts'))

    def records(field):
        value = [row for row in _list(facts(field).get('response_identity')) if type(row) is dict]
        return value if [row.get('label') for row in value] == ['before', 'challenge-0', 'after-0'] else None

    def source_case(field, label):
        return _dict(_dict(_dict(facts(field).get('source')).get('cases')).get(label))

    def identity(field):
        rows = records(field)
        if rows is None or any(row.get('metadata_verified') is not True for row in rows):
            return False
        if (type(facts(field).get('source')) is not dict
                or 'REUSED_CURRENT_SOURCE_OR_IDENTITY_UNVERIFIED' in _list(facts(field).get('diagnostic_codes'))):
            return False
        captured = {item.get('case'): item for item in _list(by_field[field].get('capture_cases')) if type(item) is dict}
        for row in rows:
            case = source_case(field, row['label'])
            refs = _list(case.get('source_refs'))
            item = _dict(captured.get(row['label']))
            # Both controls carry source refs of their own request; the challenge's refs (if any) must be its own.
            control = row['label'] != 'challenge-0'
            if ((control and (not refs or case.get('current_root_verified') is not True))
                    or any(type(ref) is not dict or ref.get('request_hmac_sha256') != row.get('request_hmac_sha256')
                           for ref in refs)
                    or item.get('request_fixture_sha256') != row.get('request_fixture_sha256')
                    or item.get('outcome') != row.get('status') or item.get('dispatched') is not True):
                return False
        return len(captured) == 3

    def distinct(field):
        rows = records(field)
        if rows is None:
            return False
        before, _, after = rows
        return (facts(field).get('control_fixture_distinct') is True and before.get('response_tokens_hmac_sha256') is not None
                and before.get('response_tokens_hmac_sha256') == after.get('response_tokens_hmac_sha256')
                and before.get('generation_shape_valid') is True and after.get('generation_shape_valid') is True)

    flags['actual_gpu_source_qualified'] = _executed(run, expected, fields) and all(
        _stock_admitted(by_field[field].get('target_facts')) and type(facts(field).get('source')) is dict for field in expected)
    flags['both_field_endpoint_cases_verified'] = (
        observations.get('reused_fields_tested') == expected
        and all(by_field[field].get('endpoint') == endpoints.get(field) and type(endpoints.get(field)) is str
                and _dict(facts(field).get('source')).get('complete') is True
                and facts(field).get('current_links_verified') is True for field in expected))
    flags['normal_control_fixture_distinct_verified'] = all(distinct(field) for field in expected)
    flags['current_original_source_and_response_hmac_verified'] = all(identity(field) for field in expected)
    flags['original_chat_renderer_reuse_and_processing_returns_verified'] = all(
        source_case(field, label).get(key) is True for field in expected for label in ('before', 'after-0')
        for key in REUSED_SOURCE_FACTS)
    ambiguity = {row.get('field'): row for row in _list(_dict(controls.get('same_fixture_ambiguity_refused')).get('fields'))
                 if type(row) is dict}
    flags['same_fixture_ambiguity_refused'] = set(ambiguity) == set(expected) and all(
        row.get('intact_distinct') is True and row.get('modified_distinct') is False
        and 'REUSED_FIXTURE_EQUALS_OR_LACKS_NORMAL_IDENTITY' in _list(row.get('modified_codes'))
        and row.get('modified_state') not in ('consumed', 'ignored') for row in ambiguity.values())
    missing = _dict(controls.get('missing_or_tampered_source_refused'))
    damaged = {row.get('field'): row for row in _list(missing.get('fields')) if type(row) is dict}
    flags['missing_or_tampered_source_refused'] = (
        set(damaged) == set(expected)
        and all(row.get('intact_complete') is True
                and set(_dict(row.get('rows_removed'))) == set(REUSED_REMOVED_FACTS)
                and all(value is False for value in _dict(row.get('rows_removed')).values())
                and type(_dict(row.get('file_drop')).get('dropped')) is str
                and bool(_list(_dict(row.get('file_drop')).get('added_gaps')))
                and _dict(row.get('file_drop')).get('complete') is False
                and set(_dict(row.get('source_flip'))) == set(REUSED_SOURCE_FACTS)
                and all(value is False for value in _dict(row.get('source_flip')).values())
                for row in damaged.values())
        and _producer_control(missing, PROJECTIONS['reused_input']['producer_flips']))
    return flags


def projection_flags(kind, run, controls, values, *, spec=None, check=None):
    """{flag: bool} for one projection kind (`spec`: the REQ-09 raise-site row; `check`: the REQ-09 definition)."""
    if kind == 'native_input_rejection':
        if check is None:
            from guard.models import load_pack
            check = load_pack(PACK).checks['REQ-09']
        return rejection_flags(run, controls, values, spec, check)
    if kind == 'reused_input':
        return reused_flags(run, controls, values)
    raise QualificationRefused(['QUALIFICATION_PROJECTION_KIND_INVALID'])


def _bundle_json(root, name):
    try:
        return json.loads((root / name).read_bytes())
    except (OSError, ValueError):
        raise QualificationRefused(['QUALIFICATION_PROJECTION_FILE_INVALID:' + name]) from None


def review_projection(bundle, *, producers=None, native_capture=None, policy=None):
    """(bundle document, review summary) of one projection bundle directory, or `QualificationRefused`.

    `policy`: a callable(check) -> (values, source SHA-256) replacing the enterprise chain (tests only).
    """
    from guard.collectors import native_input
    root = Path(bundle).resolve()
    try:
        raw = (root / BUNDLE_FILE).read_bytes()
        document = json.loads(raw)
    except (OSError, ValueError):
        raise QualificationRefused(['QUALIFICATION_BUNDLE_INVALID']) from None
    if (type(document) is not dict or set(document) != _PROJECTION_BUNDLE_KEYS
            or document['schema'] != PROJECTION_BUNDLE_SCHEMA or document['kind'] not in PROJECTIONS):
        raise QualificationRefused(['QUALIFICATION_BUNDLE_INVALID'])
    kind = document['kind']
    spec = PROJECTIONS[kind]
    codes = []
    if document['mode'] != 'qualification' or document['measurement'] is not False:
        codes.append('QUALIFICATION_MODE_REQUIRED')
    if _result_objects(root):
        codes.append('QUALIFICATION_RESULT_OBJECTS_PRESENT')
    files = document['files']
    _bundle_files(root, files, codes)
    for name in (PROJECTION_RUN_FILE, PROJECTION_IDENTITIES_FILE, PROJECTION_ARTIFACTS_FILE):
        if name not in files:
            codes.append('QUALIFICATION_PROJECTION_FILE_MISSING:' + name)
    if document['check'] != spec['check']:
        codes.append('QUALIFICATION_PROJECTION_CHECK_INVALID')
    if document['producer'] != (producers or current_projection_producers())[kind]:
        codes.append('QUALIFICATION_PRODUCER_NOT_CURRENT')
    if document['native_capture_dependency'] != (native_capture or native_input.producer()):
        codes.append('QUALIFICATION_PROJECTION_DEPENDENCY_NOT_CURRENT')
    if document['scope'] != _projection_module(kind).SCOPE:
        codes.append('QUALIFICATION_PROJECTION_SCOPE_INVALID')
    if (registry.normalize_image(document['image']) is None or type(document['version']) is not str
            or not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', document['version'])
            or type(document['engine']) is not str or not re.fullmatch(r'[a-z][a-z0-9_.-]{0,63}', document['engine'])):
        codes.append('QUALIFICATION_TARGET_INVALID')
    # The engine interpreter the product selected its raise-site row with is the node's own; it must be
    # the row's runtime for this exact image (never the review host's interpreter).
    if (type(document['host_runtime']) is not str
            or rejection_profile(document['engine'], document['version'], document['image'], document['host_runtime']) is None):
        codes.append('QUALIFICATION_PROJECTION_HOST_RUNTIME_MISMATCH')
    values, source = (policy or projection_policy)(spec['check'])
    if document['policy_source_sha256'] != source:
        codes.append('QUALIFICATION_PROJECTION_POLICY_CHANGED')
    if PROJECTION_RUN_FILE in files:
        run = _bundle_json(root, PROJECTION_RUN_FILE)
        if type(run) is not dict or run.get('kind') != kind or run.get('check') != spec['check']:
            codes.append('QUALIFICATION_PROJECTION_RUN_INVALID')
        elif values is None or run.get('values') != values or run.get('policy_source_sha256') != source:
            codes.append('QUALIFICATION_PROJECTION_POLICY_CHANGED')
        elif kind == 'native_input_rejection' and not window_bound(run, values):
            # A REQ-09 bundle of any other boot (e.g. the approved window) is refused as a whole.
            codes.append('QUALIFICATION_PROJECTION_ENGINE_WINDOW_UNBOUND')
    _, problems = _cases(document['positive_cases'], tuple(spec['cases']), files)
    codes.extend(problems)
    _, problems = _cases(document['negative_controls'], tuple(spec['controls']), files)
    codes.extend('QUALIFICATION_NEGATIVE_CONTROL_' + code.removeprefix('QUALIFICATION_') for code in problems)
    if codes:
        raise QualificationRefused(codes)
    summary = {'schema': PROJECTION_REVIEW_SCHEMA, 'bundle_sha256': sha256_hex(raw), 'kind': kind,
               'producer': document['producer'], 'native_capture_dependency': document['native_capture_dependency'],
               'files': dict(sorted(files.items())), 'result_objects': [], 'measurement': False}
    return document, summary


def _projection_candidate(kind, bundle, summary, *, check=None):
    """(qualification row, evidence bytes) of a projection bundle `review_projection` accepted."""
    spec = PROJECTIONS[kind]
    root = Path(bundle).resolve()
    raw = (root / BUNDLE_FILE).read_bytes()
    if type(summary) is not dict or summary.get('bundle_sha256') != sha256_hex(raw) or summary.get('kind') != kind:
        raise QualificationRefused(['QUALIFICATION_PROJECTION_SUMMARY_MISMATCH'])
    document = json.loads(raw)
    run = _bundle_json(root, PROJECTION_RUN_FILE)
    controls = {}
    for name in spec['controls']:
        value = _bundle_json(root, document['negative_controls'][name]['evidence'])
        controls[name] = _dict(_dict(value).get('facts'))
    site = None
    if kind == 'native_input_rejection':
        site = rejection_profile(document['engine'], document['version'], document['image'], document['host_runtime'])
    flags = projection_flags(kind, run, controls, _dict(run.get('values')), spec=site, check=check)
    unbacked = [flag for flag, value in flags.items() if value is not True]
    if unbacked:
        raise QualificationRefused(['QUALIFICATION_PROJECTION_FLAG_UNBACKED:' + flag for flag in unbacked])
    basis = {flag: [document['positive_cases'][name]['evidence'], PROJECTION_RUN_FILE] for name, flag in spec['cases'].items()}
    basis.update({flag: [document['negative_controls'][name]['evidence']] for name, flag in spec['controls'].items()})
    evidence = {'schema': spec['evidence_schema'], **{flag: True for flag in flags},
                'producer': document['producer'], 'native_capture_dependency': document['native_capture_dependency'],
                'scope': document['scope'], 'image': document['image'], **{flag: False for flag in spec['false_flags']},
                'data_origin': 'DECLARED', 'qualification_export_sha256': summary['bundle_sha256'],
                'basis': dict(sorted(basis.items()))}
    raw_evidence = canonical_json(evidence)
    if len(raw_evidence) > PROJECTION_EVIDENCE_LIMIT:
        raise QualificationRefused(['QUALIFICATION_PROJECTION_EVIDENCE_TOO_LARGE'])
    digest = sha256_hex(raw_evidence)
    name = spec['evidence_prefix'] + '-' + document['version'].replace('.', '_') + '-' + digest[:12] + '.json'
    candidate = {'engine': document['engine'], 'version': document['version'], 'image': document['image'],
                 'producer': document['producer'], 'native_capture_dependency': document['native_capture_dependency'],
                 'scope': document['scope'], 'evidence_file': name, 'evidence_bytes': len(raw_evidence),
                 'evidence_sha256': digest, 'verified_export_sha256': summary['bundle_sha256']}
    return candidate, raw_evidence


def native_input_rejection_candidate(bundle, summary, *, check=None):
    """REQ-09 original-rejection projection row (refused while any flag lacks its fact)."""
    return _projection_candidate('native_input_rejection', bundle, summary, check=check)


def reused_input_candidate(bundle, summary):
    """REQ-08 reused-field projection row (refused while any flag lacks its fact)."""
    return _projection_candidate('reused_input', bundle, summary)


def _validate_projection_candidate(kind, candidate, raw, scratch):
    spec = PROJECTIONS[kind]
    module = _projection_module(kind)
    scratch = Path(scratch)
    scratch.mkdir(parents=True, exist_ok=False)
    (scratch / candidate['evidence_file']).write_bytes(raw)
    path = scratch / 'candidate-registry.json'
    path.write_bytes(canonical_json({'schema': spec['registry_schema'], 'qualifications': [candidate]}))
    try:
        result = module.status(candidate['engine'], candidate['version'], candidate['image'], path=path, assets=scratch)
    except ValueError:
        raise QualificationRefused(['QUALIFICATION_PROJECTION_CANDIDATE_INVALID']) from None
    if result['registered'] is not True:
        raise QualificationRefused(['QUALIFICATION_PROJECTION_CANDIDATE_NOT_ADMITTED'])
    # The same row with only its producer changed must not be admitted (a stale producer registers nothing).
    value = candidate['producer']['source_sha256']
    stale = {**candidate, 'producer': {**candidate['producer'], 'source_sha256': value[:-1] + ('1' if value[-1] == '0' else '0')}}
    other = scratch / 'stale-registry.json'
    other.write_bytes(canonical_json({'schema': spec['registry_schema'], 'qualifications': [stale]}))
    try:
        admitted = module.status(candidate['engine'], candidate['version'], candidate['image'], path=other,
                                 assets=scratch)['registered']
    except ValueError:
        admitted = None
    if admitted is not False:
        raise QualificationRefused(['QUALIFICATION_PROJECTION_STALE_PRODUCER_ADMITTED'])
    return result


def validate_native_input_rejection_candidate(candidate, raw, scratch):
    """The REQ-09 projection lookup admits the candidate on a scratch copy; a producer-only change does not."""
    return _validate_projection_candidate('native_input_rejection', candidate, raw, scratch)


def validate_reused_input_candidate(candidate, raw, scratch):
    """The REQ-08 projection lookup admits the candidate on a scratch copy; a producer-only change does not."""
    return _validate_projection_candidate('reused_input', candidate, raw, scratch)


def projection_entry(bundle):
    """(section, review-file entry) of one projection bundle, or `QualificationRefused` (CLI path)."""
    import tempfile
    document, summary = review_projection(bundle)
    kind = document['kind']
    candidate, raw = _projection_candidate(kind, bundle, summary)
    with tempfile.TemporaryDirectory() as scratch:
        _validate_projection_candidate(kind, candidate, raw, Path(scratch) / 'candidate')
    return PROJECTIONS[kind]['section'], {'row': candidate, 'evidence_file': candidate['evidence_file'],
                                          'evidence': raw.decode()}


def write_candidates(rows, output, *, native_input=None, supply=None, projections=None):
    """Write the review file. No live registry, asset folder or product source is ever a target.

    `native_input`: [{'row': qualification row, 'evidence_file': name, 'evidence': text}] candidates for
    `native_input_qualifications.json`; `supply`: SUP-03 table candidates; `projections`: {section:
    [entries of the same shape]} for `native_input_rejection_qualifications.json` and
    `reused_input_qualifications.json`. Old rows stay where they are.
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
    for section, entries in (projections or {}).items():
        if section not in {spec['section'] for spec in PROJECTIONS.values()}:
            raise QualificationRefused(['QUALIFICATION_PROJECTION_SECTION_INVALID'])
        if entries:
            document[section] = entries
    output.write_bytes(canonical_json(document))
    return output


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest='command', required=True)
    commands.add_parser('plan')
    command = commands.add_parser('review')
    command.add_argument('--bundle', action='append', default=[])
    command.add_argument('--supply-bundle', action='append', default=[])
    command.add_argument('--projection-bundle', action='append', default=[])
    command.add_argument('--output', required=True)
    args = parser.parse_args(argv)
    if args.command == 'plan':
        sys.stdout.write(json.dumps(plan(), indent=1, sort_keys=True) + '\n')
        return 0
    if not args.bundle and not args.supply_bundle and not args.projection_bundle:
        parser.error('review needs --bundle, --supply-bundle or --projection-bundle')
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
        projections = {}
        for bundle in args.projection_bundle:
            section, entry = projection_entry(bundle)
            projections.setdefault(section, []).append(entry)
        write_candidates(rows, args.output, native_input=native, supply=supply, projections=projections)
    except QualificationRefused as error:
        sys.stderr.write('REFUSED ' + ' '.join(error.codes) + '\n')
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
