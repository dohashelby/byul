"""Explicit protected ancestry sideband -> B124 original consumer, no effects.

The original lifecycle Writer and original B124 source hooks are unchanged.
This separate opt-in recipe never consumes a stored review as qualification.
"""
import base64
from copy import deepcopy
from importlib.resources import files
from guard.models import canonical_json,sha256_hex
from guard.runtime.bounded import strict_json
from . import ancestry_journal_observation as raw,termination_ancestry,supply

PROJECTION_KEYS={'contract','ancestry_config','binding_before_sha256','binding_after_sha256',
    'source_before_sha256','source_after_sha256','ancestry_source_before_sha256','ancestry_source_after_sha256',
    'transport_report','data_origin'}


def projection_contract(contract):
    return {k:deepcopy(contract[k]) for k in ('config','config_sha256','source_sha256')}


def project_bundle(bundle):
    if (type(bundle) is not dict or set(bundle)!={'original_raw','projection_inputs'}
            or type(bundle['projection_inputs']) is not dict or set(bundle['projection_inputs'])!=PROJECTION_KEYS
            or type(bundle['projection_inputs']['contract']) is not dict
            or set(bundle['projection_inputs']['contract'])!={'config','config_sha256','source_sha256'}):
        raise ValueError('SGLANG_ANCESTRY_JOURNAL_BUNDLE_UNVERIFIED')
    return project_ancestry_journal(bundle['original_raw'],**bundle['projection_inputs'])


def encode_bundle(bundle):
    project_bundle(bundle)
    value=deepcopy(bundle);original=value['original_raw']
    value['original_raw']={'bytes':len(original),'sha256':sha256_hex(original),'base64':base64.b64encode(original).decode()}
    return canonical_json(value)


def decode_bundle(original):
    try:
        value=strict_json(original,limit=524288);box=value['original_raw']
        if (type(box) is not dict or set(box)!={'bytes','sha256','base64'} or type(box['bytes']) is not int
                or not 0<box['bytes']<=raw.MAX_JOURNAL or type(box['base64']) is not str or len(box['base64'])>349528):raise ValueError
        data=base64.b64decode(box['base64'],validate=True)
        if len(data)!=box['bytes'] or sha256_hex(data)!=box['sha256'] or base64.b64encode(data).decode()!=box['base64']:raise ValueError
        value['original_raw']=data
        if encode_bundle(value)!=original:raise ValueError
        return value
    except (ValueError,KeyError,TypeError,RecursionError):raise ValueError('SGLANG_ANCESTRY_JOURNAL_ARCHIVE_UNVERIFIED') from None


def ancestry_journal_contract(ancestry_contract,*,session,directory):
    if (type(ancestry_contract) is not dict or ancestry_contract.get('schema')!='guard-sglang-termination-ancestry-contract/1'
            or ancestry_contract.get('input_sha256')!=sha256_hex(canonical_json(ancestry_contract.get('config')))):
        raise ValueError('SGLANG_ANCESTRY_JOURNAL_ANCESTRY_CONTRACT_UNVERIFIED')
    c=ancestry_contract['config']
    # Actual sessions are independently supplied; the B124 input pins their
    # complete receipts, while the raw source packet names these sessions.
    return _contract(c,ancestry_contract['input_sha256'],session,directory)


def _contract(c,input_sha,session,directory):
    if type(session) is not dict or set(session)!={'journal','startup','termination'}:
        raise ValueError('SGLANG_ANCESTRY_JOURNAL_SESSIONS_REQUIRED')
    config={'schema':'guard-sglang-ancestry-journal-input/1','session':session['journal'],'directory':directory,
        'expected_context':deepcopy(c['expected_context']),'ancestry_input_sha256':input_sha,
        'startup_session':session['startup'],'termination_session':session['termination']}
    config['input_sha256']=sha256_hex(canonical_json(config));raw.validate_config(config)
    source=files(__package__).joinpath('ancestry_journal_observation.py').read_bytes()
    return {'schema':'guard-sglang-ancestry-journal-contract/1','config':config,'config_sha256':sha256_hex(canonical_json(config)),
        'source':source,'source_sha256':sha256_hex(source),'private_base_source':supply.lifecycle_base(),
        'private_base_sha256':raw.BASE_SHA256,'install':'open_ancestry_journal(config, base_module=fresh exact private base, base_source=..., observer_source=...)',
        'write':'Pass journal.write as B124 on_record_for_context; no parent writer/FD reuse',
        'close':'B124 handle.close() first, then journal.close(final_status), Main collection/seal after close',
        'collect':'collect_ancestry_journal(config, base_module=another fresh private exact base, base_source=...)',
        'source_context_or_raw_is_not_writer_authority':True,'installed':False,'whole_check_verified':False}


def project_ancestry_journal(original,*,contract,ancestry_config,binding_before_sha256,binding_after_sha256,
        source_before_sha256,source_after_sha256,ancestry_source_before_sha256,ancestry_source_after_sha256,
        transport_report,data_origin):
    """Reconstruct exact callback bytes only after chain/source/selection gates.

    A truncated/auto-sealed journal retains its raw hash and explicit gap;
    no final status or callback bytes are invented to make B124 usable.
    """
    c=contract['config'];raw.validate_config(c)
    if (type(original) is not bytes or not 0<len(original)<=raw.MAX_JOURNAL
            or c['ancestry_input_sha256']!=sha256_hex(canonical_json(ancestry_config))
            or contract['config_sha256']!=sha256_hex(canonical_json(c))
            or source_before_sha256!=contract['source_sha256'] or source_after_sha256!=contract['source_sha256']
            or ancestry_source_before_sha256!=sha256_hex(files(__package__).joinpath('termination_ancestry_observation.py').read_bytes())
            or ancestry_source_after_sha256!=ancestry_source_before_sha256
            or contract['source_sha256']!=sha256_hex(files(__package__).joinpath('ancestry_journal_observation.py').read_bytes())
            or c['expected_context']!=ancestry_config['expected_context'] or data_origin!='EXAMPLE'):
        raise ValueError('SGLANG_ANCESTRY_JOURNAL_ORIGINAL_UNVERIFIED')
    values=[];previous='0'*64;last_time=-1;records=[];final=None;closed=False
    lines=original.splitlines(keepends=True)
    if not 1<=len(lines)<=raw.MAX_RECORDS+3:raise ValueError('SGLANG_ANCESTRY_JOURNAL_BOUND')
    for seq,line in enumerate(lines):
        v=strict_json(line,limit=16384)
        if (type(v) is not dict or set(v)!={'seq','event','monotonic_ns','previous_sha256','payload'}
                or raw.canonical(v)+b'\n'!=line or type(v['seq']) is not int or v['seq']!=seq
                or type(v['monotonic_ns']) is not int or not last_time<=v['monotonic_ns']<2**63
                or v['previous_sha256']!=previous or type(v['event']) is not str or type(v['payload']) is not dict):
            raise ValueError('SGLANG_ANCESTRY_JOURNAL_CHAIN_UNVERIFIED')
        p=v['payload'];event=v['event']
        if seq==0:
            if (event!='START' or set(p)!={'schema','profile','commit','session','settings_sha256','sensor_sha256','context','producer_authenticated'}
                    or raw.canonical(p)!=raw.canonical({'schema':raw.SCHEMA,'profile':raw.PROFILE,'commit':'sideband-not-engine-commit','session':c['session'],
                        'settings_sha256':contract['config_sha256'],'sensor_sha256':contract['source_sha256'],
                        'context':c['expected_context'],'producer_authenticated':False})):
                raise ValueError('SGLANG_ANCESTRY_JOURNAL_START_UNVERIFIED')
        elif event=='ANCESTRY' and final is None and not closed:
            try:
                if set(p)!={'raw_base64','sha256'} or type(p['raw_base64']) is not str or len(p['raw_base64'])>10924:raise ValueError
                item=base64.b64decode(p['raw_base64'],validate=True)
                if not 0<len(item)<=raw.MAX_RAW or base64.b64encode(item).decode()!=p['raw_base64'] or sha256_hex(item)!=p['sha256']:raise ValueError
                records.append(item)
            except (ValueError,TypeError):raise ValueError('SGLANG_ANCESTRY_JOURNAL_RECORD_UNVERIFIED') from None
        elif event=='FINAL' and final is None and not closed:
            if set(p)!={'observer_status','publication_status'}:raise ValueError('SGLANG_ANCESTRY_JOURNAL_FINAL_UNVERIFIED')
            final=p
        elif event=='END' and seq==len(lines)-1:
            closed=p=={'reason':'OBSERVER_CLOSED'} and final is not None
        else:raise ValueError('SGLANG_ANCESTRY_JOURNAL_EVENT_UNVERIFIED')
        previous=sha256_hex(line);last_time=v['monotonic_ns'];values.append(v)
    gaps=[]
    if not closed:gaps.append('ancestry_sideband_finalization_unobserved')
    if final is not None:
        status=final['publication_status']
        if (type(status) is not dict or set(status)!={'attempted','published','last_gap','closed'}
                or any(type(status[k]) is not int or not 0<=status[k]<2**63 for k in ('attempted','published'))
                or status['closed'] is not False or status['published']!=len(records)
                or status['attempted']<status['published'] or status['last_gap'] not in (None,'sideband_publication_unconfirmed')):
            raise ValueError('SGLANG_ANCESTRY_JOURNAL_FINAL_UNVERIFIED')
        if status['attempted']!=status['published'] or status['last_gap'] is not None:gaps.append('ancestry_sideband_publication_incomplete')
    bundle=None
    if closed:
        report=deepcopy(transport_report)
        if gaps and type(report) is dict:report['collection_gap']=True
        bundle={'config':deepcopy(ancestry_config),'envelope':{'source_before_sha256':ancestry_source_before_sha256,
            'source_after_sha256':ancestry_source_after_sha256,
            'input_sha256':c['ancestry_input_sha256'],'binding_before_sha256':binding_before_sha256,
            'binding_after_sha256':binding_after_sha256,'records_raw':b''.join(records),'observer_status':deepcopy(final['observer_status']),
            'transport_report':report,'data_origin':data_origin}}
    return {'schema':'guard-sglang-ancestry-journal-review/1','original_sha256':sha256_hex(original),
        'records':len(records),'closed':closed,'missing':gaps,'ancestry_bundle':bundle,
        'ancestry_source_and_actor_revalidation_still_required':True,'writer_authenticated':False,'whole_check_verified':False}
