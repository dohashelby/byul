"""Explicit startup-trial boundary for the owned sequential update coordinator.

Ordinary targets/Ready checks remain unchanged. The separate lab target may
only differ in its lab flag and is used solely to admit the startup trial.
"""
from copy import deepcopy
import re
from pathlib import Path

from guard.collectors.file import load_bounded_json
from guard.configuration import STARTUP_ADMISSION_CONTROL_OPTION
from .engine_startup_binding import read_startup_source_snapshot
from .kubernetes_http import KubernetesBindingError, KubernetesHTTP, REQUEST_BINDING_PROFILE
from .kubernetes_transition import KubernetesTransition


class CandidateStartupTransition(KubernetesTransition):
    def __init__(self, envs, side_configs, *, startup_trials, **kwargs):
        if (kwargs.get('candidate_binding') != 'after_baseline' or type(startup_trials) is not dict
                or set(startup_trials) != {'baseline', 'candidate'}):
            raise ValueError('STARTUP_TRANSITION_SCOPE_INVALID')
        self.startup_trials, self.startup_transports = deepcopy(startup_trials), {}
        for side, trial in self.startup_trials.items():
            if trial is None: continue
            if (type(trial) is not dict or set(trial) != {'check_id', 'executor', 'settings'}
                    or type(trial['check_id']) is not str or re.fullmatch('[A-Z]{3}-[0-9]{2}', trial['check_id']) is None
                    or trial['executor'] != 'initialization' or type(trial['settings']) is not dict
                    or trial['settings'].get(STARTUP_ADMISSION_CONTROL_OPTION) is not True
                    or type(trial['settings'].get('target')) is not str or not trial['settings']['target']
                    or side_configs[side].get('executors', {}).get(trial['executor']) != 'kubernetes'):
                raise ValueError('STARTUP_TRANSITION_SCOPE_INVALID')
        if not any(self.startup_trials.values()):
            raise ValueError('STARTUP_TRANSITION_SCOPE_INVALID')
        super().__init__(envs, side_configs, **kwargs)

    def _load(self, side):
        ordinary = super()._load(side)
        trial = self.startup_trials[side]
        if trial is None: return ordinary
        settings = trial['settings']
        target = load_bounded_json(settings['target'])
        original = load_bounded_json(self.side_configs[side][self.executors[0]]['target'])
        if (original.get('lab') is not False or target.get('lab') is not True
                or {k:v for k,v in target.items() if k!='lab'} != {k:v for k,v in original.items() if k!='lab'}):
            raise ValueError('STARTUP_TRANSITION_GENERATION_MISMATCH')
        transport = KubernetesHTTP(target, self.envs[side], duration=self.duration, runner=self.runner,
            binary=settings.get('kubectl_binary', 'kubectl'), profile=REQUEST_BINDING_PROFILE, clock=self.clock)
        if transport.binding != ordinary.binding:
            raise ValueError('STARTUP_TRANSITION_GENERATION_MISMATCH')
        transport.deadline = self.deadline
        self.startup_transports[side] = transport
        return ordinary

    def prepare_baseline(self):
        transport = self.startup_transports.get('baseline')
        if transport is None: return super().prepare_baseline()
        read_startup_source_snapshot(transport)
        self.events.append('BASELINE_STARTUP_RUNNING_OBSERVED')

    def _candidate_admitted(self, candidate, pods):
        transport = self.startup_transports.get('candidate')
        if transport is None: return super()._candidate_admitted(candidate, pods)
        transport.deadline = self.deadline
        read_startup_source_snapshot(transport)
        self.events.append('CANDIDATE_STARTUP_RUNNING_OBSERVED')
        return True

    def wait_for_ordinary_ready(self, side):
        transport = self.transports[side]
        deadline = transport.deadline = self.clock() + self.duration
        self.events.append(side.upper() + '_WAITING_ORDINARY_READY')
        while self.clock() < deadline:
            try:
                pods = transport._verify(require_ready=False)
                if self._pods_ready(transport, pods):
                    transport._verify()
                    self.events.append(side.upper() + '_ORDINARY_READY_OBSERVED')
                    return
            except KubernetesBindingError as error:
                raise ValueError('KUBERNETES_ORDINARY_READY_UNVERIFIED') from error
            self.sleep(min(self.interval, max(0, deadline - self.clock())))
        raise ValueError('KUBERNETES_ORDINARY_READY_TIMEOUT')

    def _candidate_target_paths(self):
        paths = super()._candidate_target_paths()
        trial = self.startup_trials['candidate']
        return paths if trial is None else (*paths, Path(trial['settings']['target']))

    def startup_target_pins(self, side):
        transport = self.startup_transports.get(side)
        return {} if transport is None else {self.startup_trials[side]['check_id']:transport.target_sha256}

    def report(self):
        result = super().report()
        result['startup_running_boundary'] = {s:trial is not None for s,trial in self.startup_trials.items()}
        result['limitations'].append('A startup Running boundary is not Ready, worker preparation or service admission. Ordinary checks retain their Ready gate.')
        return result
