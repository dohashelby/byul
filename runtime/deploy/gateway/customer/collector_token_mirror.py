#!/usr/bin/env python3
"""Mirror a kubelet-rotated projected ServiceAccount token into one host kubeconfig."""

import argparse
import base64
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import time


def expiry(token: str) -> datetime:
    try:
        part = token.split('.')[1]
        claims = json.loads(base64.urlsafe_b64decode(part + '=' * (-len(part) % 4)))
        return datetime.fromtimestamp(int(claims['exp']), timezone.utc)
    except (IndexError, KeyError, TypeError, ValueError) as error:
        raise ValueError('projected token has no valid expiration') from error


def remaining(token: str) -> float:
    return (expiry(token) - datetime.now(timezone.utc)).total_seconds()


def read_private(path: Path) -> dict:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, 'r', encoding='utf-8') as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o600:
            raise PermissionError('collector kubeconfig must be an owner-only regular file')
        config = json.load(source)
    if len(config['users']) != 1 or not isinstance(config['users'][0]['user'].get('token'), str):
        raise ValueError('collector kubeconfig must contain one token identity')
    return config


def sync(projected: Path, destination: Path, minimum_seconds: int = 60) -> tuple[bool, int]:
    token = projected.read_text(encoding='utf-8').strip()
    lifetime = remaining(token)
    if lifetime <= minimum_seconds:
        raise ValueError('projected token is too near expiration')
    config = read_private(destination)
    previous = config['users'][0]['user']['token']
    if previous == token:
        return False, int(lifetime)
    config['users'][0]['user']['token'] = token
    for stale in destination.parent.glob('.' + destination.name + '.*.new'):
        try:
            info = stale.lstat()
            if (stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
                    and time.time() - info.st_mtime > 300):
                stale.unlink()
        except FileNotFoundError:
            pass
    fd, name = tempfile.mkstemp(prefix='.' + destination.name + '.', suffix='.new',
                                dir=destination.parent)
    temp = Path(name)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as output:
            json.dump(config, output, separators=(',', ':'))
            output.write('\n')
            output.flush()
            os.fsync(output.fileno())
        os.replace(temp, destination)
    finally:
        temp.unlink(missing_ok=True)
    return True, int(lifetime)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('run', 'check'))
    parser.add_argument('--projected', type=Path, required=True)
    parser.add_argument('--kubeconfig', type=Path, required=True)
    parser.add_argument('--poll-seconds', type=int, default=15)
    parser.add_argument('--minimum-seconds', type=int, default=60)
    args = parser.parse_args()
    if not 1 <= args.poll_seconds <= 60 or not 1 <= args.minimum_seconds <= 600:
        parser.error('invalid poll or minimum lifetime')
    if args.action == 'check':
        try:
            config = read_private(args.kubeconfig)
            installed = config['users'][0]['user']['token']
            current = args.projected.read_text(encoding='utf-8').strip()
            if installed != current or remaining(installed) <= args.minimum_seconds:
                raise ValueError('collector credential is close to expiration')
        except (OSError, ValueError, KeyError, PermissionError):
            raise SystemExit(1)
        return
    last_warning = 0.0
    while True:
        try:
            changed, lifetime = sync(args.projected, args.kubeconfig, args.minimum_seconds)
            if changed:
                print(f'TOKEN_REFRESHED remaining_seconds={lifetime}', flush=True)
            elif lifetime <= 2 * args.minimum_seconds and time.monotonic() - last_warning >= 30:
                print(f'TOKEN_REFRESH_LATE remaining_seconds={lifetime}', file=sys.stderr, flush=True)
                last_warning = time.monotonic()
        except (OSError, ValueError, KeyError, PermissionError) as error:
            if time.monotonic() - last_warning >= 30:
                print(f'TOKEN_REFRESH_ERROR type={type(error).__name__}', file=sys.stderr, flush=True)
                last_warning = time.monotonic()
        time.sleep(args.poll_seconds)


if __name__ == '__main__':
    main()
