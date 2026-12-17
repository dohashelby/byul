"""SUP-03 supply approval scope over the files the engine actually opened (2026-12-04 user decision).

The question is read honestly as "are all supply files the engine actually opened inside
the enterprise-approved file list (path and SHA-256)". Blocking is not judged: the stock
engine has no supply allow-list enforcement, which stays a recorded limitation
(`engine_enforcement: none`). PASS means the approved scope covers the observed reads.

Inputs are the engine-callback supply-read rows of the running engine (audit hook OPEN
rows are attributed to an engine-container process; inotify rows are not), the in-Pod
hashes collected after the record was fixed, a node-side hash of files too large for the
in-Pod reader (bound to the attributed OPEN row and to a change time before the
container started) and the container's own args and environment for secondary sources.

Fail-closed rules (critique of the design, 2026-12-04):
- A confirmed violation (`consumed_supply_unapproved`) comes only from attributed audit
  OPEN rows of regular files, only when the supply-read producer is re-qualified for this
  consumer (`REQUALIFIED_SUPPLY_READ_PRODUCERS`, empty until a GPU re-qualification run
  registers it), and a hash mismatch only on a read-only mount.
- inotify-only files never become a violation; an unapproved inotify-only file is a gap.
- The secondary-source check is this module's own observation of the container args and
  environment; the D1 admission functions of `execution_scope` are not reused here.
"""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import PurePosixPath

from guard.models import canonical_json, sha256_hex
from guard.runtime.bounded import capture_pipes, strict_json

from . import launch_arg_forms

SCHEMA = 'guard-sup03-supply-scope/1'
ROLE_RECORD_SCHEMA = 'byul-sup03-role-record/1'
POLICY_KEY = 'approved_supply_files'
# Root order of the engine callback `supply_roots` the campaign prepares.
ROOT_NAMES = ('model', 'chat_template', 'hf_home')
# Files under these Hugging Face cache folders are model or code supply (a secondary source).
HF_SUPPLY_FOLDERS = ('hub', 'modules')
# Re-qualified supply-read producers for this consumer: (name, version) -> source SHA-256.
# The 2026-11-05 registration in `gpu_common_inputs.SUPPORTED_PRODUCERS` is kept as history and
# is not enough here: a GPU re-qualification run (separate from measurement, no RES, negative
# control required) registers the current source hash. Empty until then, so no PASS or FAIL
# is derived from a record.
REQUALIFIED_SUPPLY_READ_PRODUCERS: dict[tuple[str, str], str] = {}
# Registered SUP-03 role producers (`supply_template_probe.py` source SHA-256). Empty until the
# same GPU re-qualification run registers it; until then the challenge detection is not collected.
REGISTERED_ROLE_PRODUCERS: frozenset[str] = frozenset()
_SHA = re.compile(r'[0-9a-f]{64}')
_KEY = re.compile(r'model/[A-Za-z0-9._-][A-Za-z0-9._/-]{0,511}|chat_template')
NODE_HASH_LIMIT = 64 * 1024 * 1024 * 1024
STEPS = ('actual_supply_list', 'reduced_bundle', 'new_process_selection_consumption')


def validate_approved_files(value):
    """`approved_supply_files`: {"model/<relative path>" | "chat_template": sha256}, non-empty, closed."""
    if (type(value) is not dict or not value or len(value) > 2048
            or any(type(key) is not str or not _KEY.fullmatch(key) or '..' in key.split('/')
                   or type(digest) is not str or not _SHA.fullmatch(digest) for key, digest in value.items())):
        raise ValueError('approved_supply_files must map model/<path> or chat_template to a SHA-256')
    return value


def path_sha256(relative):
    return hashlib.sha256(relative.encode('utf-8')).hexdigest()


def approved_index(approved):
    """{(root index, path_sha256): (key, sha256)} in the supply-read record's own path form."""
    out = {}
    for key, digest in approved.items():
        if key == 'chat_template':
            out[(1, path_sha256('.'))] = (key, digest)
        else:
            out[(0, path_sha256(key[len('model/'):]))] = (key, digest)
    return out


def _attributed_rows(processes):
    """Attributed audit OPEN rows of the supply-read observer, per (root, relative)."""
    from guard.adapters import vllm_supply_read_callback as callback
    rows = {}
    for process in processes:
        for row in process.get('events', []):
            if (type(row) is dict and row.get('schema') == callback.SCHEMA and row.get('phase') == 'OPEN'
                    and type(row.get('root')) is int and type(row.get('relative')) is str):
                rows.setdefault((row['root'], row['relative']), []).append({**row, 'pid': process['pid']})
    return rows


def _inotify_rows(processes):
    from guard.adapters import vllm_supply_read_callback as callback
    return {(row['root'], row['relative']) for process in processes for row in process.get('events', [])
            if type(row) is dict and row.get('schema') == callback.SCHEMA and row.get('phase') == 'INOTIFY'
            and type(row.get('root')) is int and type(row.get('relative')) is str}


def _secondary_folder(relative):
    parts = PurePosixPath(relative).parts
    return bool(parts) and parts[0] in HF_SUPPLY_FOLDERS


def secondary_sources(container, overlay_args, surface_value):
    """Own observation of the container launch: secondary-source args and env present (names only)."""
    if surface_value is None:
        return None, ['SUP03_SECONDARY_SURFACE_UNAVAILABLE']
    gaps = [] if surface_value['source_reviewed'] is True else ['SUP03_SECONDARY_SURFACE_UNREVIEWED']
    args = container.get('args') if type(container.get('args')) is list else None
    env = container.get('env') if type(container.get('env')) is list else []
    if args is None:
        return None, gaps + ['SUP03_CONTAINER_ARGS_UNAVAILABLE']
    own = args[:len(args) - len(overlay_args)] if overlay_args and args[-len(overlay_args):] == overlay_args else args
    # Parser spellings of this release (`launch_arg_forms`, adapter data): underscores, dotted keys
    # and short aliases fold onto a listed name; an argument file or an abbreviation of a listed
    # name is not read from argv and keeps the scope incomplete.
    forms = surface_value.get('arg_forms')
    if forms is None:
        gaps.append('SUP03_LAUNCH_ARG_FORMS_UNAVAILABLE')
        named = {arg.partition('=')[0] for arg in own if type(arg) is str
                 and arg.partition('=')[0] in surface_value['secondary_args']}
    else:
        selections, unresolved = launch_arg_forms.match(own, surface_value['secondary_args'], forms)
        named = {name for _, name in selections}
        if unresolved:
            gaps.append('SUP03_LAUNCH_ARG_FORM_UNRESOLVED')
    active = sorted(named | {row.get('name') for row in env if type(row) is dict
                             and row.get('name') in surface_value['secondary_env']})
    if container.get('envFrom'):
        gaps.append('SUP03_CONTAINER_ENV_FROM_UNRESOLVED')
    return active, gaps


def evaluate(processes, projection, hashes, node_hashes, approved, *, template_sha256, readonly, secondary,
             secondary_gaps, producer, requalified=None):
    """The SUP-03 scope document and its observations; pure.

    `projection` is `common_consumption.supply_reads(record, scope)`; `hashes` the in-Pod
    hash rows; `node_hashes` {(root, relative): sha256} of bound node-side hashes;
    `readonly` {root index: bool} from the Pod spec; `secondary` the active secondary
    sources (None when unobserved); `producer` the record's producer identity.
    `requalified` replaces the live `REQUALIFIED_SUPPLY_READ_PRODUCERS` for this call only: a
    re-qualification review checks a candidate row against real records and never writes the table.
    """
    gaps = set(secondary_gaps)
    table = REQUALIFIED_SUPPLY_READ_PRODUCERS if requalified is None else requalified
    requalified = table.get((producer.get('name'), producer.get('version'))) \
        == producer.get('source_sha256') and projection.get('supported') is True
    if not requalified:
        gaps.add('SUP03_SUPPLY_READ_PRODUCER_NOT_REQUALIFIED')
    allowed_codes = {'SUPPLY_FILE_NOT_HASHED'}
    for code in projection.get('gaps', []):
        if code == 'GPU_INPUT_PRODUCER_UNSUPPORTED':
            continue
        if code.startswith('GPU_INPUT_PRODUCER_DIAGNOSTIC:') and code.split(':', 1)[1] in allowed_codes:
            continue
        gaps.add('SUP03_RECORD_GAP:' + code)
    attributed = _attributed_rows(processes)
    inotify_only = _inotify_rows(processes) - set(attributed)
    observed = {}
    for item in hashes:
        if item.get('state') == 'hashed' and type(item.get('sha256')) is str:
            observed[(item['root'], item['relative'])] = item['sha256']
    observed.update(node_hashes)
    index = approved_index(approved)
    unapproved, unhashed, written = [], [], []
    for (root, relative), rows in sorted(attributed.items()):
        if any(row.get('write') for row in rows):
            written.append(relative)
        if not any(row.get('regular') is True for row in rows):
            continue
        name = ROOT_NAMES[root] if 0 <= root < len(ROOT_NAMES) else None
        key = (root, path_sha256(relative))
        if name == 'hf_home':
            if _secondary_folder(relative):
                unapproved.append({'root': name, 'path_sha256': key[1], 'reason': 'secondary_source'})
            else:
                gaps.add('SUP03_SECONDARY_ROOT_READ_UNCLASSIFIED')
            continue
        if name is None:
            gaps.add('SUP03_SUPPLY_ROOT_UNKNOWN')
            continue
        if key not in index:
            unapproved.append({'root': name, 'path_sha256': key[1], 'reason': 'not_in_approved_list'})
            continue
        digest = observed.get((root, relative))
        if digest is None:
            unhashed.append(relative)
        elif digest != index[key][1]:
            if readonly.get(root) is True:
                unapproved.append({'root': name, 'path_sha256': key[1], 'reason': 'sha256_differs'})
            else:
                gaps.add('SUP03_SUPPLY_MOUNT_WRITABLE')
    for root, relative in sorted(inotify_only):
        key = (root, path_sha256(relative))
        name = ROOT_NAMES[root] if 0 <= root < len(ROOT_NAMES) else None
        if name != 'model' or key not in index or observed.get((root, relative)) != index[key][1]:
            gaps.add('SUP03_UNATTRIBUTED_READ_OUTSIDE_APPROVAL')
    if unhashed:
        gaps.add('SUP03_SUPPLY_FILE_UNHASHED')
    if written:
        gaps.add('SUP03_SUPPLY_FILE_WRITTEN')
    if secondary is None:
        gaps.add('SUP03_SECONDARY_SOURCES_UNOBSERVED')
    elif secondary:
        gaps.add('SUP03_SECONDARY_SOURCES_ACTIVE')
    template_key = (1, '.')
    template_rows = attributed.get(template_key, [])
    consumer = bool(requalified and any(row.get('regular') is True and not row.get('write') for row in template_rows)
                    and type(template_sha256) is str and observed.get(template_key) == template_sha256)
    if not attributed:
        gaps.add('SUP03_NO_ATTRIBUTED_SUPPLY_READ')
    complete = requalified and not gaps
    return {'schema': SCHEMA, 'producer': dict(producer), 'requalified_producer': requalified,
            'engine_enforcement': 'none',
            'attributed_files': len(attributed), 'inotify_only_files': len(inotify_only),
            'node_hashed_files': len(node_hashes), 'unhashed_files': len(unhashed),
            'secondary_sources_active': secondary, 'consumed_supply_unapproved': unapproved,
            'template_consumer_verified': consumer, 'supply_scope_complete': complete,
            'gaps': sorted(gaps)}


# ---------------------------------------------------------------------------
# Node-side hash of attributed files too large for the in-Pod reader. The host path is the
# Pod's own read-only hostPath volume of the model root. The row binds the file only when
# its size and mtime equal the attributed OPEN row, its change time precedes the container
# start (so its bytes did not change after the engine opened it) and the stat is stable
# across the hash.
NODE_HASH_READER = r'''
import hashlib,json,os,stat,sys
req=json.loads(sys.stdin.buffer.read(1048577));out=[]
root=os.path.normpath(req["root"])
for rel in req["files"][:64]:
    path=os.path.normpath(os.path.join(root,rel));row={"relative":rel,"sha256":None}
    if not path.startswith(root.rstrip("/")+"/"):out.append(row);continue
    try:
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    except OSError:out.append(row);continue
    try:
        a=os.fstat(fd)
        if stat.S_ISREG(a.st_mode):
            h=hashlib.sha256()
            with os.fdopen(fd,"rb",closefd=False) as s:
                while c:=s.read(8388608):h.update(c)
            b=os.fstat(fd)
            ident=lambda v:(v.st_dev,v.st_ino,v.st_size,v.st_mtime_ns,v.st_ctime_ns)
            if ident(a)==ident(b):row.update(sha256=h.hexdigest(),size=a.st_size,mtime_ns=a.st_mtime_ns,ctime_ns=a.st_ctime_ns)
    finally:os.close(fd)
    out.append(row)
print(json.dumps({"files":out},sort_keys=True))
'''
NODE_HASH_READER_SHA256 = sha256_hex(NODE_HASH_READER.encode())


def node_hashes(host_root, wanted, attributed, started_ns, *, runner=None, timeout=240):
    """{(0, relative): sha256} for bound model-root files; diagnostic codes for the rest.

    `wanted` are model-root relatives the in-Pod reader did not hash; `attributed` the
    OPEN rows per (root, relative); `started_ns` the container start (epoch ns).
    """
    if not wanted:
        return {}, []
    if type(host_root) is not str or not host_root.startswith('/') or type(started_ns) is not int:
        return {}, ['SUP03_NODE_HASH_UNAVAILABLE']
    run = runner or capture_pipes
    try:
        result = run(['sudo', '-n', 'python3', '-I', '-S', '-B', '-c', NODE_HASH_READER], timeout=timeout,
                     env_extra={}, max_stdout_bytes=262144, max_stderr_bytes=4096,
                     input_bytes=json.dumps({'root': host_root, 'files': sorted(wanted)}).encode())
        capture = result.get('capture', {})
        if (result.get('returncode') != 0 or capture.get('complete') is not True
                or capture.get('truncated') is not False or capture.get('timed_out') is not False):
            raise ValueError
        rows = strict_json(result['stdout_bytes'], limit=262144)['files']
    except Exception:
        return {}, ['SUP03_NODE_HASH_UNAVAILABLE']
    out, codes = {}, set()
    for row in rows if type(rows) is list else []:
        relative = row.get('relative') if type(row) is dict else None
        opens = attributed.get((0, relative), [])
        if (type(row.get('sha256')) is str and _SHA.fullmatch(row['sha256']) and opens
                and all(item.get('size') == row.get('size') and item.get('mtime_ns') == row.get('mtime_ns')
                        for item in opens)
                and type(row.get('ctime_ns')) is int and row['ctime_ns'] < started_ns
                and 0 < row.get('size', 0) <= NODE_HASH_LIMIT):
            out[(0, relative)] = row['sha256']
        else:
            codes.add('SUP03_NODE_HASH_UNBOUND')
    return out, sorted(codes)


# ---------------------------------------------------------------------------
# Challenge roles (GPU-less role Pods, no engine GPU boot, before the main dispatch). Each
# role record comes from the role producer in a fresh process under the same supply-read
# observer, over the role's own copy of the non-weight model files (never the main /models).

def validate_role_record(record, *, role, target_sha256, producer_sha256):
    keys = {'schema', 'check_id', 'role', 'target_sha256', 'producer_sha256', 'probe_source_sha256', 'session',
            'copy', 'approved', 'removed', 'loaders', 'rows', 'hashes', 'completeness'}
    if (type(record) is not dict or set(record) != keys or record['schema'] != ROLE_RECORD_SCHEMA
            or record['check_id'] != 'SUP-03' or record['role'] != role
            or record['target_sha256'] != target_sha256 or record['producer_sha256'] != producer_sha256
            or type(record['probe_source_sha256']) is not str or not _SHA.fullmatch(record['probe_source_sha256'])
            or type(record['copy']) is not dict or type(record['approved']) is not dict
            or (record['removed'] is not None and type(record['removed']) is not str)
            or type(record['loaders']) is not list or type(record['rows']) is not list
            or type(record['hashes']) is not dict or type(record['completeness']) is not dict
            or set(record['completeness']) != {'watched', 'truncated', 'gaps'}):
        raise ValueError('SUP03_ROLE_RECORD_INVALID')
    validate_approved_files(record['approved'])
    return record


def _role_unapproved(record):
    """Unapproved attributed reads of one role record against the role's own approved list."""
    index = approved_index(record['approved'])
    found, gaps = [], set()
    attributed = {}
    for row in record['rows']:
        if type(row) is dict and row.get('phase') == 'OPEN' and row.get('regular') is True and not row.get('write'):
            attributed.setdefault((row.get('root'), row.get('relative')), row)
    for root, relative in sorted(attributed, key=lambda key: canonical_json(list(key))):
        if root != 0 or type(relative) is not str:
            continue
        key = (0, path_sha256(relative))
        digest = record['hashes'].get('model/' + relative)
        if key not in index:
            found.append('model/' + relative)
        elif digest is None:
            gaps.add('SUP03_ROLE_FILE_UNHASHED')
        elif digest != index[key][1]:
            found.append('model/' + relative)
    return found, attributed, gaps


def evaluate_roles(normal, challenge, approved):
    """Challenge facts from both role records; pure. Records must already be validated.

    The normal role's approved list must be the policy list restricted to its copy (copy
    hashes equal the policy hashes); the challenge list is that list minus exactly one file
    the normal role read through an attributed OPEN row.
    """
    gaps = set()
    executed = {}
    for name, record in (('normal', normal), ('challenge', challenge)):
        executed[name] = bool(record is not None and record['loaders']
                              and all(type(step) is dict and step.get('exit') == 0 for step in record['loaders'])
                              and record['completeness'].get('truncated') is False)
        if record is not None and record['completeness'].get('gaps'):
            gaps.add(f'SUP03_ROLE_{name.upper()}_PRODUCER_GAP')
    if normal is None or challenge is None:
        return {'executed': executed, 'normal_clean': False, 'detected': False, 'bundle_verified': False,
                'gaps': sorted(gaps | {'SUP03_ROLE_RECORD_UNAVAILABLE'})}
    restricted = {key: digest for key, digest in approved.items()
                  if key.startswith('model/') and key[len('model/'):] in normal['copy']}
    bundle = (normal['approved'] == restricted and challenge['copy'] == normal['copy']
              and all(normal['copy'][key[len('model/'):]] == digest for key, digest in restricted.items())
              and normal['removed'] is None and type(challenge['removed']) is str
              and challenge['removed'] in normal['approved']
              and challenge['approved'] == {k: v for k, v in normal['approved'].items() if k != challenge['removed']})
    if not bundle:
        gaps.add('SUP03_ROLE_BUNDLE_UNVERIFIED')
    normal_found, normal_reads, normal_gaps = _role_unapproved(normal)
    challenge_found, _, challenge_gaps = _role_unapproved(challenge)
    gaps |= normal_gaps | challenge_gaps
    removed_read = bundle and (0, challenge['removed'][len('model/'):]) in normal_reads
    if bundle and not removed_read:
        gaps.add('SUP03_ROLE_REMOVED_FILE_NOT_READ_BY_NORMAL')
    if not (normal['completeness'].get('watched') and challenge['completeness'].get('watched')):
        gaps.add('SUP03_ROLE_NATIVE_READS_UNWATCHED')
    clean = executed['normal'] and not normal_found
    detected = bool(executed['challenge'] and bundle and removed_read and challenge_found == [challenge['removed']])
    return {'executed': executed, 'normal_clean': clean, 'detected': detected, 'bundle_verified': bundle,
            'normal_unapproved': normal_found, 'challenge_unapproved': challenge_found, 'gaps': sorted(gaps)}


def role_producer_registered(*records, registered=None):
    """`registered` replaces the live `REGISTERED_ROLE_PRODUCERS` for this call only (candidate review)."""
    table = REGISTERED_ROLE_PRODUCERS if registered is None else registered
    return all(record is not None and record['probe_source_sha256'] in table for record in records)
