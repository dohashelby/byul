"""Explicit Running/Unready startup lab; ordinary Ready-gated HTTP unchanged."""
from copy import deepcopy
from pathlib import Path
import re
import threading

from guard.models import canonical_json, sha256_hex, utcnow
from .engine_http import KubernetesHTTP, KubernetesBindingError, REQUEST_BINDING_PROFILE, BINDING_PROBE_SHA256
from .engine_startup_binding import read_startup_binding, read_startup_source_snapshot

PHASES = ('before', 'during', 'after')


def probe_source():
    root = Path(__file__).parents[1]
    stream = (root / 'executors/stream_probe.py').read_text(encoding='utf-8')
    if sha256_hex(stream.encode()) != BINDING_PROBE_SHA256:
        raise KubernetesBindingError()
    template = (root / 'runtime/assets/startup_admission_probe_v1.py.txt').read_text(encoding='utf-8')
    source = template.replace('__GUARD_STREAM_SOURCE__', repr(stream))
    return ("import math,os,sys,threading\nlimit=float(sys.argv[1])\n"
        "if not math.isfinite(limit) or not 0 < limit <= 31: sys.exit(124)\n"
        "watchdog=threading.Timer(limit,lambda:os._exit(124))\nwatchdog.daemon=True\nwatchdog.start()\n"
        + "exec(compile(" + repr(source) + ",'guard-startup-admission-probe','exec'),{'__name__':'__main__'})\n")


class KubernetesCandidateInitializationHTTP:
    profile = REQUEST_BINDING_PROFILE

    def __init__(self, target, env, *, strategy, duration=300, binary='kubectl', runner=None):
        if (target.get('lab') is not True or type(strategy) is not dict
                or set(strategy) != {'requests', 'responses'} or any(not callable(strategy[k]) for k in strategy)):
            raise KubernetesBindingError()
        self.base = KubernetesHTTP(target, env, duration=duration, binary=binary, runner=runner, profile=REQUEST_BINDING_PROFILE)
        self.binding, self.api_model, self.model_mapping = self.base.binding, self.base.api_model, self.base.model_mapping
        self._url, self._strategy = target['engine']['trusted_url'].rstrip('/'), strategy
        self.source = probe_source()
        self.source_sha256 = sha256_hex(self.source.encode())
        self._lock, self._index, self._token, self.rows = threading.Lock(), -1, None, []
        self.controls = []

    def __getattr__(self, name):
        return getattr(self.base, name)

    def __call__(self, *args, **kwargs):
        raise KubernetesBindingError()

    def _verify(self, *, capture_snapshot=False):
        return read_startup_source_snapshot(self.base)

    def startup(self):
        return read_startup_binding(self.base)

    def control(self, strategy, *, target, target_sha256):
        from guard.collectors.owned_profiler import collect
        result = collect(self, strategy, target=target, target_sha256=target_sha256, kind='initialization')
        self.controls.append(deepcopy(result))
        return result

    def perform(self, phase, token, *, timeout=2):
        with self._lock:
            expired_hold = phase == 'after' and self._index == 0 and any(
                row['projection']['action'] == 'inspect'
                and row['projection'].get('configured_hold_deadline_elapsed') is True for row in self.controls)
            if (type(phase) is not str or phase not in PHASES
                    or PHASES.index(phase) != self._index + 1 and not expired_hold
                    or type(token) is not str or re.fullmatch('[0-9a-f]{32}', token) is None
                    or self._token is not None and self._token != token
                    or type(timeout) not in (int, float) or not 0 < timeout <= 10):
                raise KubernetesBindingError()
            self._index, self._token = PHASES.index(phase), token
            started = utcnow()
            before = self.startup()
            requests = self._strategy['requests'](phase, token, self.api_model, self._url)
            if type(requests) is not list or len(requests) != 3: raise KubernetesBindingError()
            remaining = self.base.deadline - self.base.clock()
            budget = min(timeout * len(requests) + 1, remaining)
            if budget <= 0: raise KubernetesBindingError()
            probe = self.binding['probe']
            packet = self.base._call(['--namespace=' + probe['namespace'], 'exec', '-i', probe['pod'],
                '--container=' + probe['container'], '--', 'python3', '-I', '-S', '-c', self.source, str(budget)],
                payload=canonical_json({'requests': requests, 'timeout': min(timeout, budget / len(requests))}),
                cap=2 * 1024**2, budget=budget)
            after = self.startup()
            projected = self._strategy['responses'](packet, phase, token, self.api_model)
            row = {'phase': phase, 'binding_verified_before_after': True,
                'started_at': started.isoformat(), 'finished_at': utcnow().isoformat(),
                'engine_readiness_before': before['engine_readiness'], 'engine_readiness_after': after['engine_readiness'],
                **projected}
            self.rows.append(row)
            return deepcopy(row)

    def report(self):
        return {**self.base.report(), 'profile': 'candidate-startup-admission-http/1', 'startup_trials': deepcopy(self.rows),
                'startup_controls': deepcopy(self.controls),
                'probe_source_sha256': self.source_sha256,
                'actual_worker_prepared_verified': False, 'actual_service_admission_verified': False}
