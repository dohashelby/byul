"""Owned stdlib parser/pipe-protocol examples; no SGLang/Linux/GPU launch."""
import base64
from copy import deepcopy
import json
import stat
import types
import pytest
from guard.models import canonical_json, sha256_hex
from guard_sglang.native_b import stderr_pipe as host, stderr_pipe_observation as raw
from guard_sglang.native_b import parser_support, parser_evidence, process_observation, process_analysis
from test_native_b_parser_effects import episode
from test_native_b_process import world_process


def frame(tmp_path, monkeypatch, version='0.5.23'):
    prep, cli, error = episode(tmp_path, monkeypatch, version)
    rows = [json.loads(line) for line in cli['records_raw'].splitlines()]
    first, last = rows[0]['monotonic_ns'], rows[-1]['monotonic_ns']
    actor = deepcopy(cli['actor_before']); context = actor['context']
    config = host.prepare_stderr_pipe(prep, case='configuration_parse_rejection', context=context,
        pipe_identity=[11, 22, context['uid'], stat.S_IFIFO | 0o600, 0], timeout_ms=100)
    w = process_observation.prepare_watch_input(actor, version=version,
        **{k: prep[k] for k in ('environment_sha256','target_sha256','binding_sha256','attempt_sha256')}, timeout_ms=100)
    recipe = process_analysis.process_watch_contract(w)
    _, watch_env, _ = world_process()
    watch_env.update(source_before_sha256=recipe['source_sha256'], source_after_sha256=recipe['source_sha256'],
        stdin_sha256=recipe['stdin_sha256'], binding_before_sha256=prep['binding_sha256'], binding_after_sha256=prep['binding_sha256'])
    observer = deepcopy(context); observer['pid'] += 1
    watch_env.update(observer_before=observer, observer_after=deepcopy(observer))
    watch_env['packet'].update(**{k:w[k] for k in ('version','environment_sha256','target_sha256','binding_sha256','attempt_sha256')},
        observed_identity=actor, observer_context=observer, watch_started_ns=first-30, watch_finished_ns=last+5,
        exit_between_monotonic_ns=[last+2, last+3])
    packet = {'schema':raw.SCHEMA, 'input_sha256':sha256_hex(canonical_json(config)), 'started_ns':first-5,
        'finished_ns':last+10, 'pipe_identity_before':config['pipe_identity'], 'pipe_identity_after':deepcopy(config['pipe_identity']),
        'total_bytes':len(error['raw']), 'retained_bytes':len(error['raw']), 'omitted_bytes':0,
        'raw_base64':base64.b64encode(error['raw']).decode(), 'retained_sha256':sha256_hex(error['raw']),
        'complete_stream_sha256':sha256_hex(error['raw']), 'EOF_observed':True, 'gaps':[],
        'writer_authenticated':False, 'process_exit_verified':False, 'resource_cleanup_verified':False, 'whole_check_verified':False}
    before = deepcopy(actor); before.update(context=observer, source_process_context=observer,
        namespace_pid_chain=[observer['pid']], observed_started_ns=first-20, observed_finished_ns=first-10)
    after = deepcopy(before);after.update(observed_started_ns=last+11, observed_finished_ns=last+12)
    env = {'source_before_sha256':host.SOURCE_SHA256, 'source_after_sha256':host.SOURCE_SHA256,
        'stdin_sha256':packet['input_sha256'], 'binding_before_sha256':prep['binding_sha256'],
        'binding_after_sha256':prep['binding_sha256'], 'reader_before':before, 'reader_after':after,
        'packet':packet, 'data_origin':'EXAMPLE', 'transport_report':{'capture_complete':True,'collection_gap':False,'cleanup_errors':[]}}
    return prep, cli, config, env, {'config':w,'envelope':watch_env}


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_pipe_eof_and_generic_parent_exit_reach_existing_private_archive(tmp_path, monkeypatch, version):
    prep, cli, cfg, env, exit_bundle = frame(tmp_path, monkeypatch, version)
    result = host.project_stderr_pipe(env, config=cfg, preparation=prep, case='configuration_parse_rejection', exit_bundle=exit_bundle)
    assert result['collection_usable'] and result['details_complete']
    assert not result['resource_cleanup_verified'] and not result['writer_and_selected_child_routing_authenticated']
    cli['actor_after'] = None
    review = parser_support.project_parser_support(cli, preparation=prep, case='configuration_parse_rejection', exit_bundle=exit_bundle)
    assert review['collection_usable'] and review['facts']['independent_exit']['pidfd_exit_interval_observed']
    packed = parser_evidence.configuration_episode_evidence_files(cli, preparation=prep,
        error_original=result['error_original'], exit_bundle=exit_bundle)
    payloads = {'episode-receipt.json':packed['receipt_raw'], **packed['private_files']}
    replay = parser_evidence.replay_configuration_episode_files(payloads, receipt_sha256=sha256_hex(packed['receipt_raw']))
    assert replay['review'] == packed['review']
    assert replay['review']['facts']['error_correspondence']['same_actor_attempt_fixed_diagnostic_correspondence']
    assert 'actual_source_worker_inventory_or_independent_absence_probe' in replay['review']['missing']
    assert not replay['whole_check_verified']
    assert result['error_original']['raw'] == payloads['protected-stderr-original.bin']
    assert 'raw' not in json.loads(payloads['protected-stderr-envelope.json'])
    originals=host.stderr_pipe_evidence_files(env,config=cfg,preparation=prep,case='configuration_parse_rejection',exit_bundle=exit_bundle)
    files={'stderr-pipe-receipt.json':originals['receipt_raw'],**originals['private_files']}
    assert host.replay_stderr_pipe_files(files,receipt_sha256=sha256_hex(originals['receipt_raw']))==result


@pytest.mark.parametrize('damage',['config-type','exit-type','exit-scope','different-executable','old-archive-bytes'])
def test_original_identity_and_replay_boundaries(tmp_path,monkeypatch,damage):
    prep,cli,cfg,env,ex=frame(tmp_path,monkeypatch)
    cli['actor_after']=None
    if damage=='old-archive-bytes':
        b=host.stderr_pipe_evidence_files(env,config=cfg,preparation=prep,case='configuration_parse_rejection',exit_bundle=ex)
        payloads={'stderr-pipe-receipt.json':b['receipt_raw'],**b['private_files']}
        payloads['stderr-pipe-envelope.json']+=b' '
        with pytest.raises(ValueError,match='ARCHIVE_UNVERIFIED'):
            host.replay_stderr_pipe_files(payloads,receipt_sha256=sha256_hex(b['receipt_raw']))
        return
    if damage=='config-type':
        with pytest.raises(ValueError,match='UNVERIFIED'):
            host.project_stderr_pipe(env,config=[],preparation=prep,case='configuration_parse_rejection',exit_bundle=ex)
        return
    if damage=='exit-type': ex['config']=[]
    if damage=='exit-scope': ex['config']['attempt_sha256']='0'*64
    if damage=='different-executable':
        ex['config']['expected']['executable_inode']+=1
        ex['envelope']['packet']['observed_identity']['executable_inode']+=1
    with pytest.raises(ValueError,match='UNVERIFIED'):
        parser_support.project_parser_support(cli,preparation=prep,case='configuration_parse_rejection',exit_bundle=ex)


@pytest.mark.parametrize('damage',['source','hash','origin-shape','counter','EOF-hash','upgrade','reader-shape'])
def test_structurally_unverified_packet_is_rejected(tmp_path, monkeypatch, damage):
    prep, cli, cfg, env, ex = frame(tmp_path, monkeypatch)
    if damage=='source': env['source_before_sha256']='0'*64
    if damage=='hash': env['packet']['retained_sha256']='0'*64
    if damage=='origin-shape': env['data_origin']=[]
    if damage=='counter': env['packet']['omitted_bytes']=1
    if damage=='EOF-hash': env['packet']['complete_stream_sha256']=None
    if damage=='upgrade': env['packet']['resource_cleanup_verified']=True
    if damage=='reader-shape': env['reader_before']['extra']='EXAMPLE'
    with pytest.raises(ValueError, match='UNVERIFIED'):
        host.project_stderr_pipe(env, config=cfg, preparation=prep, case='configuration_parse_rejection', exit_bundle=ex)


@pytest.mark.parametrize('damage',['no-EOF','timeout','reader-generation','reader-clock','reader-late','transport','target','cleanup','exit-timeout','exit-window'])
def test_partial_or_unbound_capture_preserves_bytes_without_positive_correspondence(tmp_path, monkeypatch, damage):
    prep, cli, cfg, env, ex = frame(tmp_path, monkeypatch)
    if damage=='no-EOF': env['packet'].update(EOF_observed=False,complete_stream_sha256=None)
    if damage=='timeout': env['packet']['gaps']=['stderr_pipe_deadline_reached']
    if damage=='reader-generation':
        env['reader_after']['context']={**env['reader_after']['context'],'start_ticks':99}
        env['reader_after']['source_process_context']=env['reader_after']['context']
    if damage=='reader-clock':
        for name in ('reader_before','reader_after'):
            env[name]['context']={**env[name]['context'],'time_offsets_sha256':'0'*64}
            env[name]['source_process_context']=env[name]['context']
    if damage=='reader-late': env['reader_before']['observed_finished_ns']=env['packet']['started_ns']+1
    if damage=='transport': env['transport_report']['collection_gap']=True
    if damage=='target': env['binding_after_sha256']='0'*64
    if damage=='cleanup': env['transport_report']['cleanup_errors']=['EXAMPLE-read-FD-close-unverified']
    if damage=='exit-timeout':
        ex['envelope']['packet'].update(pidfd_readable_observed=False,exit_between_monotonic_ns=None,
            current_identity_after_watch=deepcopy(ex['envelope']['packet']['observed_identity']),gaps=[])
    if damage=='exit-window': env['packet']['finished_ns']=ex['envelope']['packet']['exit_between_monotonic_ns'][0]
    result = host.project_stderr_pipe(env,config=cfg,preparation=prep,case='configuration_parse_rejection',exit_bundle=ex)
    assert not result['collection_usable'] and result['missing']
    assert result['error_original']['raw'] and not result['error_original']['capture_complete']


def producer_fixture(monkeypatch, config, chunks, *, events=None):
    monkeypatch.setattr(raw.sys,'platform','linux')
    values = dict(zip(('st_dev','st_ino','st_uid','st_mode','st_nlink'),config['pipe_identity']))
    monkeypatch.setattr(raw.os,'fstat',lambda fd:types.SimpleNamespace(**values))
    monkeypatch.setattr(raw.os,'geteuid',lambda:config['context']['uid'],raising=False)
    reads = iter(chunks)
    monkeypatch.setattr(raw.os,'read',lambda fd,size:next(reads))
    class Poll:
        def register(self,fd,flags): self.fd=fd
        def poll(self,timeout): return [(self.fd,1)] if events is None else events
    monkeypatch.setattr(raw.select,'poll',Poll,raising=False)
    monkeypatch.setattr(raw.select,'POLLIN',1,raising=False)
    monkeypatch.setattr(raw.select,'POLLHUP',16,raising=False)


@pytest.mark.parametrize('size',[0,10,raw.MAX_DETAIL_BYTES+19])
def test_actual_producer_keeps_total_detail_and_EOF_distinct(tmp_path,monkeypatch,size):
    prep,cli,cfg,env,ex = frame(tmp_path,monkeypatch)
    content=b'x'*size; producer_fixture(monkeypatch,cfg,[content,b''] if size else [b''])
    packet=raw.observe(cfg,9)
    assert packet['EOF_observed'] and packet['total_bytes']==size
    assert packet['retained_bytes']==min(size,raw.MAX_DETAIL_BYTES)
    assert packet['omitted_bytes']==max(0,size-raw.MAX_DETAIL_BYTES)
    assert packet['complete_stream_sha256']==sha256_hex(content)
    assert not packet['resource_cleanup_verified'] and not packet['process_exit_verified']
    assert ('stderr_pipe_details_omitted' in packet['gaps']) == (size>raw.MAX_DETAIL_BYTES)
    # Producer output, not a hand-crafted positive packet, enters the consumer.
    env['packet']=packet
    env['reader_before'].update(observed_started_ns=packet['started_ns']-2,observed_finished_ns=packet['started_ns']-1)
    env['reader_after'].update(observed_started_ns=packet['finished_ns']+1,observed_finished_ns=packet['finished_ns']+2)
    ex['envelope']['packet'].update(exit_between_monotonic_ns=[packet['started_ns']-3,packet['started_ns']-2],
        watch_started_ns=min(ex['envelope']['packet']['watch_started_ns'],packet['started_ns']-4),
        watch_finished_ns=max(ex['envelope']['packet']['watch_finished_ns'],packet['started_ns']-1))
    # Its independent example exit predates this new capture, so it cannot qualify.
    result=host.project_stderr_pipe(env,config=cfg,preparation=prep,case='configuration_parse_rejection',exit_bundle=ex)
    assert not result['collection_usable'] and 'stderr_pipe_exit_capture_window_unverified' in result['missing']


def test_unsupported_producer_is_not_a_successful_empty_capture(tmp_path,monkeypatch):
    prep,cli,cfg,env,ex=frame(tmp_path,monkeypatch)
    monkeypatch.setattr(raw.sys,'platform','win32')
    env['packet']=raw.observe(cfg,9)
    p=env['packet'];env['reader_before'].update(observed_started_ns=p['started_ns']-2,observed_finished_ns=p['started_ns']-1)
    env['reader_after'].update(observed_started_ns=p['finished_ns']+1,observed_finished_ns=p['finished_ns']+2)
    result=host.project_stderr_pipe(env,config=cfg,preparation=prep,case='configuration_parse_rejection',exit_bundle=ex)
    assert result['error_original'] is None and not result['collection_usable']
    assert 'linux_pipe_poll_unavailable' in result['missing']


def test_ready_is_after_poll_registration_before_any_read_and_never_stop_authorization(tmp_path,monkeypatch):
    prep,cli,cfg,env,ex=frame(tmp_path,monkeypatch);producer_fixture(monkeypatch,cfg,[b''])
    observed=[]
    def ready(value):
        observed.append(value)
        assert not value['pidfd_armed'] and not value['execution_authorized']
    packet=raw.observe(cfg,9,ready)
    assert len(observed)==1 and observed[0]['input_sha256']==packet['input_sha256']
    assert packet['started_ns']<=observed[0]['registered_ns']<=packet['finished_ns']
    assert packet['EOF_observed']


def test_ready_callback_control_exception_is_preserved_and_no_retry(tmp_path,monkeypatch):
    prep,cli,cfg,env,ex=frame(tmp_path,monkeypatch);producer_fixture(monkeypatch,cfg,[b''])
    cancel=RuntimeError('EXAMPLE-private-Main-cancel')
    def ready(value): raise cancel
    with pytest.raises(RuntimeError) as caught:raw.observe(cfg,9,ready)
    assert caught.value is cancel
