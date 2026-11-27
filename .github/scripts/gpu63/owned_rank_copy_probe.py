"""Select and remove only the inert file copies created by this owned QA invocation."""

from datetime import datetime, timedelta, timezone
import errno
import json
import os
import stat
import sys
import tempfile
import time
import uuid


DEADLINE_MS = 30_000
PAYLOAD = b'BYUL owned canary marker. This value never authenticates.'


def stamp():
    return datetime.now(timezone.utc)


def file_identity(item):
    return item.st_dev, item.st_ino, item.st_uid


def capture(pod_uid, family, *, test_root=None):
    if (str(uuid.UUID(pod_uid))!=pod_uid or os.environ.get('BYUL_B_OBSERVER_POD_UID')!=pod_uid
            or uuid.UUID(hex=family).hex!=family):
        raise ValueError('canary target is outside the named test Pod')
    recipient = uuid.UUID(pod_uid).hex
    started = stamp()
    origin = time.monotonic_ns()
    deadline = started + timedelta(milliseconds=DEADLINE_MS)
    selection, observed = [], []
    with tempfile.TemporaryDirectory(prefix='byul-owned-plt12-', dir=test_root) as folder:
        flags = os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC
        directory = os.open(folder, flags)
        try:
            staged = {}
            for _ in range(2):
                copy = uuid.uuid4().hex
                fp = os.open(copy, os.O_WRONLY|os.O_EXCL|os.O_CREAT|os.O_NOFOLLOW, 0o600, dir_fd=directory)
                try:
                    if os.write(fp, PAYLOAD)!=len(PAYLOAD):
                        raise OSError('canary write incomplete')
                    staged[copy] = file_identity(os.fstat(fp))
                finally:
                    os.close(fp)
                selection.append({'copy_id':copy,'generation':1,'location_id':uuid.uuid4().hex,
                                  'location_kind':'FILE','recipient_id':recipient})
            for row in selection:
                copy = row['copy_id']
                before = os.stat(copy, dir_fd=directory, follow_symlinks=False)
                if (not stat.S_ISREG(before.st_mode) or before.st_nlink!=1 or before.st_uid!=os.geteuid()
                        or file_identity(before)!=staged[copy]):
                    raise ValueError('selected copy does not match this probe-created inode')
                selected_at = stamp()
                os.unlink(copy, dir_fd=directory)
                absent = False
                try:
                    os.stat(copy, dir_fd=directory, follow_symlinks=False)
                except OSError as error:
                    if error.errno!=errno.ENOENT:
                        raise
                    absent = True
                ended = stamp()
                elapsed = time.monotonic_ns()-origin
                observed.append({'copy_id':copy,'present_before':True,'absence_confirmed_with_enoent':absent,
                                 'selected_utc':selected_at.isoformat(),'verified_after_utc':ended.isoformat(),
                                 'elapsed_ns_from_start':elapsed,'within_rule_deadline':absent and elapsed<=DEADLINE_MS*1_000_000,
                                 'exact_source_inode_match':True,'method':'unlink only the file created in the owned temporary directory'})
        finally:
            os.close(directory)
    return {'schema':'byul-owned-inert-copy-control/1','pod_uid':pod_uid,'credential_family_id':family,
            'started_at':started.isoformat(),'deadline_at':deadline.isoformat(),'deadline_ms':DEADLINE_MS,
            'retention_exception':None,'selection':selection,'treatments_observed':observed,
            'actual_issuer_or_reuse_observation':False,'scope':'inert ordinary files created and removed only by this invocation'}


if __name__ == '__main__':
    print(json.dumps(capture(*sys.argv[1:]),sort_keys=True))
