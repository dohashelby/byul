"""EXAMPLE read-only Running boundary; never a GPU or actual Ready result."""
from copy import deepcopy
import json

import pytest

from guard.configuration import REVIEWED_NORMAL_OPTION
from guard.models import canonical_json
from guard.runtime.candidate_startup_transition import CandidateStartupTransition
from guard.runtime.kubernetes_http import KubernetesBindingError
from tests.test_kubernetes_transition import Pair, Clock


def setup(tmp_path, *, fault=None):
    pair, clock = Pair(), Clock()
    for world in pair.worlds:world.target['lab']=False
    configs = pair.configs(tmp_path)
    trials, documents = {}, {}
    for side, world in zip(('baseline','candidate'), pair.worlds, strict=True):
        cfg = configs[side]
        cfg['executors']['initialization'] = 'kubernetes'
        cfg['initialization'] = {'target':cfg['request_binding']['target']}
        cfg['update'] = {REVIEWED_NORMAL_OPTION:True, 'mode':'external',
            'allowed_checks':['LIF-07','REQ-11'], 'kubernetes_candidate_binding':'after_baseline'}
        target = deepcopy(world.target)
        target['lab'] = True
        if side == 'baseline':
            if fault == 'model':target['model_mapping']['api_model'] = 'EXAMPLE-other'
            if fault == 'owner':target['kubernetes']['engine']['pod_uid'] = '0'*36
            if fault == 'nonlab':target['lab'] = False
        path = tmp_path/(side+'-startup.json')
        settings = {'startup_admission_control_only':True, 'target':str(path)}
        cfg['check_config'] = {'LIF-07':settings}
        trials[side] = {'check_id':'LIF-07','executor':'initialization','settings':settings}
        documents[side] = target
        if side == 'baseline' or fault == 'stale-candidate':path.write_bytes(canonical_json(target))
    # A staged candidate target is created only after the preceding generation.
    candidate_path = tmp_path/'candidate.json'
    candidate_raw = candidate_path.read_bytes()
    candidate_path.unlink()
    released = {'value':False}

    def runner(argv, **kwargs):
        result = pair.runner(argv, **kwargs)
        if 'namespaces' in argv:
            doc=json.loads(result['stdout_bytes'])
            for row in doc['items']:row['kind']='Namespace'
            result['stdout_bytes']=canonical_json(doc)
        if 'get' in argv and 'pod' in argv and '--ignore-not-found' not in argv:
            doc = json.loads(result['stdout_bytes'])
            doc['kind']='Pod'
            is_engine = 'engine-pod' in argv or 'candidate-pod' in argv
            if is_engine or fault == 'probe-unready':
                doc['status']['containerStatuses'][0]['ready'] = released['value']
                for condition in doc['status']['conditions']:
                    if condition['type']=='Ready':condition['status'] = 'True' if released['value'] else 'False'
            result['stdout_bytes'] = canonical_json(doc)
        return result

    def publish_candidate():
        candidate_path.write_bytes(candidate_raw)
        (tmp_path/'candidate-startup.json').write_bytes(canonical_json(documents['candidate']))

    return pair, clock, configs, trials, runner, publish_candidate, released


def test_running_startup_trial_does_not_disable_the_ordinary_ready_gate(tmp_path):
    pair,clock,cfg,trials,runner,publish,released = setup(tmp_path)
    gate = CandidateStartupTransition(pair.envs,cfg,startup_trials=trials,candidate_binding='after_baseline',
        runner=runner,clock=clock,sleep=clock.sleep,timeout=1,poll_interval=.01)
    gate.prepare_baseline()
    with pytest.raises(KubernetesBindingError):gate.transports['baseline']._verify()
    assert gate.events == ['BASELINE_STARTUP_RUNNING_OBSERVED']
    publish()
    gate.candidate_ready()
    assert gate.events == ['BASELINE_STARTUP_RUNNING_OBSERVED','WAITING_BASELINE_API_TERMINATION',
        'BASELINE_API_TERMINATION_OBSERVED','CANDIDATE_STARTUP_RUNNING_OBSERVED']
    with pytest.raises(KubernetesBindingError):gate.transports['candidate']._verify()
    for side in ('baseline','candidate'):
        assert gate.startup_target_pins(side)=={'LIF-07':gate.startup_transports[side].target_sha256}
        assert gate.startup_transports[side].binding==gate.transports[side].binding
        assert gate.startup_transports[side].target_sha256!=gate.transports[side].target_sha256
    released['value'] = True
    gate.transports['candidate']._verify()
    report = gate.report()
    assert report['startup_running_boundary']=={'baseline':True,'candidate':True}
    assert report['gpu_release_verified'] is report['workloads_mutated'] is False
    assert all('get' in call and not any(v in call for v in ('exec','apply','patch','delete')) for call in pair.calls)


@pytest.mark.parametrize('release', [False, True])
def test_ordinary_dispatch_waits_for_ready_after_candidate_startup(tmp_path, release):
    pair, clock, cfg, trials, runner, publish, released = setup(tmp_path)

    def sleep(delay):
        clock.sleep(delay)
        released['value'] = release

    gate = CandidateStartupTransition(pair.envs, cfg, startup_trials=trials, candidate_binding='after_baseline',
        runner=runner, clock=clock, sleep=sleep, timeout=.05, poll_interval=.01)
    gate.prepare_baseline()
    publish()
    gate.candidate_ready()
    assert gate.events[-1] == 'CANDIDATE_STARTUP_RUNNING_OBSERVED'

    if release:
        gate.wait_for_ordinary_ready('candidate')
        assert gate.events[-2:] == ['CANDIDATE_WAITING_ORDINARY_READY', 'CANDIDATE_ORDINARY_READY_OBSERVED']
    else:
        with pytest.raises(ValueError, match='KUBERNETES_ORDINARY_READY_TIMEOUT'):
            gate.wait_for_ordinary_ready('candidate')
        assert 'CANDIDATE_ORDINARY_READY_OBSERVED' not in gate.events


@pytest.mark.parametrize('fault',['model','owner','nonlab','stale-candidate','probe-unready'])
def test_other_target_or_unready_probe_is_never_admitted_as_startup(tmp_path,fault):
    pair,clock,cfg,trials,runner,publish,released = setup(tmp_path,fault=fault)
    with pytest.raises((ValueError,KubernetesBindingError)):
        gate=CandidateStartupTransition(pair.envs,cfg,startup_trials=trials,candidate_binding='after_baseline',
            runner=runner,clock=clock,sleep=clock.sleep,timeout=.1,poll_interval=.01)
        gate.prepare_baseline()
    if fault!='probe-unready':assert not pair.calls


@pytest.mark.parametrize('damage',['prebound','empty','foreign-field','not-explicit'])
def test_internal_trial_selection_is_closed_and_explicit(tmp_path,damage):
    pair,clock,cfg,trials,runner,publish,released = setup(tmp_path)
    binding='after_baseline'
    if damage=='prebound':binding='prebound'
    if damage=='empty':trials=dict.fromkeys(trials)
    if damage=='foreign-field':trials['baseline']['unexpected']=True
    if damage=='not-explicit':trials['baseline']['settings']['startup_admission_control_only']='true'
    with pytest.raises(ValueError):CandidateStartupTransition(pair.envs,cfg,startup_trials=trials,candidate_binding=binding,runner=runner)
    assert not pair.calls


@pytest.mark.parametrize('startup_side',['baseline','candidate'])
def test_unselected_side_still_requires_ordinary_ready(tmp_path,startup_side):
    pair,clock,cfg,trials,runner,publish,released=setup(tmp_path)
    trials['candidate' if startup_side=='baseline' else 'baseline']=None
    gate=CandidateStartupTransition(pair.envs,cfg,startup_trials=trials,candidate_binding='after_baseline',
        runner=runner,clock=clock,sleep=clock.sleep,timeout=.05,poll_interval=.01)
    if startup_side=='baseline':
        gate.prepare_baseline();publish()
        with pytest.raises(ValueError,match='TRANSITION_TIMEOUT'):gate.candidate_ready()
        assert 'CANDIDATE_STARTUP_RUNNING_OBSERVED' not in gate.events
    else:
        with pytest.raises(KubernetesBindingError):gate.prepare_baseline()
        released['value']=True;gate.prepare_baseline()
        assert gate.events==['BASELINE_READY_OBSERVED']
        released['value']=False;publish();gate.candidate_ready()
        assert gate.events[-1]=='CANDIDATE_STARTUP_RUNNING_OBSERVED'


def test_application_selects_the_owned_startup_gate_and_keeps_its_pin_per_check(tmp_path,monkeypatch):
    from types import SimpleNamespace
    from guard import application
    from guard.core.select import select
    from guard.models import DataOrigin, ExecStatus, Side, load_pack
    from guard.store import Store
    from tests.builders import ROOT, environment, policy
    pack=load_pack(ROOT/'packs/PACK-BASELINE')
    envs=[environment(id='ENV-EXAMPLE-BASELINE'),environment(id='ENV-EXAMPLE-CANDIDATE')]
    pol=policy(pack.ref(),scope={'include':['LIF-07','REQ-11']},values={})
    plan=select(pack,envs,pol,mode='update')
    options={'mode':'external','kubernetes_candidate_binding':'after_baseline'}
    sides={side:{'executors':{'initialization':'kubernetes','request_binding':'kubernetes'},
        'update':dict(options),'request_binding':{'target':str(tmp_path/(side+'.json'))},
        'initialization':{'target':str(tmp_path/(side+'.json'))},
        'check_config':{'LIF-07':{'startup_admission_control_only':True,
            'target':str(tmp_path/(side+'-startup.json'))}}} for side in ('baseline','candidate')}
    events=[]
    class Gate:
        executors=('request_binding',)
        candidate_binding='after_baseline'
        transports={s:SimpleNamespace(target_sha256='1'*64) for s in sides}
        def prepare_baseline(self):events.append('baseline-running')
        def candidate_ready(self):events.append('candidate-running')
        def startup_target_pins(self,side):return {'LIF-07':'2'*64}
        def wait_for_ordinary_ready(self,side):events.append(side+'-ordinary-ready')
        def report(self):return {'gpu_release_verified':False}
    def factory(envs_,configs,options_,*,startup_trials,candidate_target_paths):
        assert envs_==envs and options_==options
        assert candidate_target_paths == ()
        assert all(t['check_id']=='LIF-07' and t['settings']['target'].endswith('-startup.json') for t in startup_trials.values())
        return Gate()
    def dispatch(store,pack,plan,rc,*,only_side):
        assert rc.side_configs[only_side.value].raw['_kubernetes_target_sha256_by_check']=={'LIF-07':'2'*64}
        assert rc.side_configs[only_side.value].kubernetes_target_pins=={'request_binding':'1'*64}
        events.append(only_side.value+'-dispatch')
        rc.side_configs[only_side.value].before_ordinary_checks()
        return [SimpleNamespace(side=only_side,execution=SimpleNamespace(status=ExecStatus.COMPLETED,
            cleanup_errors=[],attempt_id=rc.attempt_id),data_origin=DataOrigin.EXAMPLE)]
    monkeypatch.setattr(application,'_kubernetes_transition',factory)
    monkeypatch.setattr(application,'run_plan_locked',dispatch)
    run_dir=tmp_path/'run';run_dir.mkdir()
    result=application._run_update_sides(Store(tmp_path/'store'),pack,plan,envs,{'update':options},run_dir,
        ('external',sides,{}),{},False,{}, {}, None)
    assert events==['baseline-running','baseline-dispatch','baseline-ordinary-ready',
                    'candidate-running','candidate-dispatch','candidate-ordinary-ready']
    assert not result[2] and all(e.data_origin==DataOrigin.EXAMPLE for e in result[0])
