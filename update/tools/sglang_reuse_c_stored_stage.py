"""Stage existing same-owner HTTP and post-cleanup originals for product input.

This tool reads local pinned files only. It never sends requests, reads keys,
starts a workload or performs cleanup. Run after the approved owner's fixture
and the separate operator post-GET cleanup collection have finished.
"""
import argparse
import os
from pathlib import Path
import re

from guard.adapters.sglang_audit_auth_stored_originals import (
    read_product_normal, review_post_cleanup, review_post_cleanup_source, review_pre_cleanup_process,
    review_http_capture_receipt,
)
from guard.adapters.vllm_file_read_sensor import dependency
from guard.executors.stored_response_contract import reviewed_sources
from guard.executors.kubernetes_stored_response_source import KubernetesStoredResponseSourceExecutor
from guard.models import Environment, canonical_json, sha256_hex, load_pack
from guard.runtime.bounded import strict_json
from guard.runtime.kubernetes_http import KubernetesHTTP, REQUEST_BINDING_PROFILE
from tools.sglang_reuse_c_deployment_inputs import _scope

_HASH=re.compile('[0-9a-f]{64}')


def _read(ref,limit=65536,*,reader=None):
    if (type(ref) is not dict or set(ref)!={'path','sha256'}
            or type(ref['path']) is not str or not ref['path']
            or type(ref['sha256']) is not str or not _HASH.fullmatch(ref['sha256'])):
        raise ValueError('C_STORED_STAGE_ORIGINAL_PIN_REQUIRED')
    raw=dependency(ref['path'],ref['sha256']) if reader is None else reader(ref,limit)
    if type(raw) is not bytes or not 0<len(raw)<=limit:raise ValueError('C_STORED_STAGE_ORIGINAL_SIZE_INVALID')
    if sha256_hex(raw)!=ref['sha256']:raise ValueError('C_STORED_STAGE_ORIGINAL_BYTES_MISMATCH')
    return raw


def stage(inputs, *, output_dir, read_original=None):
    """Return settings only after the existing product reader accepts the bundle.

    Explicit incomplete input retains normal HTTP facts with unknown cleanup;
    the resulting executor must report ABORTED. A local archive-location reader
    may resolve original references, but every returned byte hash is rechecked.
    """
    refs={'environment','values','target','prepared','trial_policy','capture','post_cleanup','post_cleanup_source'}
    required={'schema','side','gpu_state',*refs}
    source_shapes=(required|{'installed_source_before_get'},required|{'installed_source_before_get','capture_incomplete'})
    if (type(inputs) is not dict or set(inputs)-{'native_observer'} not in
            (required,*source_shapes,*(s|{'pre_cleanup_process'} for s in source_shapes))
            or inputs['schema']!='guard-owned-stored-product-stage-input/1'
            or inputs['side'] not in {'baseline','candidate'}):
        raise ValueError('C_STORED_STAGE_INPUT_INVALID')
    incomplete='capture_incomplete' in inputs
    if incomplete and (inputs['capture_incomplete'] is not True
            or inputs['post_cleanup'] is not None or inputs['post_cleanup_source'] is not None):
        raise ValueError('C_STORED_STAGE_INCOMPLETE_INPUT_INVALID')
    def original(ref,limit=65536):return _read(ref,limit,reader=read_original)
    raw={k:original(inputs[k],256*1024) for k in refs if not incomplete or k not in {'post_cleanup','post_cleanup_source'}}
    saved_source = 'installed_source_before_get' in inputs
    if saved_source:
        original(inputs['installed_source_before_get'],65536)
    env=Environment.model_validate(strict_json(raw['environment'],limit=256*1024));_scope(env)
    values=strict_json(raw['values'],limit=65536)
    target=strict_json(raw['target'],limit=65536)
    capture=strict_json(raw['capture'],limit=65536)
    if (type(capture) is not dict or set(capture)!={'schema','environment_sha256','target_sha256','session',
            'owner_principal_claim_sha256','proof','receipt','create_body','get_body'}
            or capture['schema']!='guard-owned-stored-product-capture/1'):
        raise ValueError('C_STORED_STAGE_CAPTURE_INVALID')
    proof_raw=original(capture['proof'],256*1024);proof=strict_json(proof_raw,limit=256*1024)
    scope,generation=proof['declared_scope'],proof['owned_pod_generation']
    receipt_raw=original(capture['receipt']);receipt=strict_json(receipt_raw,limit=65536)
    target_sha=sha256_hex(canonical_json(target))
    if (capture['environment_sha256']!=env.ref().sha256
            or any(capture[k]!=scope[k] for k in ('environment_sha256','target_sha256','session'))
            or capture['owner_principal_claim_sha256']!=scope['owner_principal_sha256']
            or scope['target_sha256']!=target_sha
            or target.get('schema')!='guard-kubernetes-request-binding-target/1' or target.get('lab') is not False
            or target.get('environment_ref')!=env.ref().model_dump(mode='json')
            or type(receipt) is not dict or receipt.get('schema')!='guard-owned-stored-HTTP-original-receipt/1'
            or receipt.get('scope_sha256')!=proof['scope_sha256']
            or any(receipt.get(k)!=scope[k] for k in ('target_sha256','session'))
            or receipt.get('owner_principal_claim_sha256')!=scope['owner_principal_sha256']
            or receipt.get('originals')!={k:capture[k] for k in ('create_body','get_body')}
            or any(receipt.get(k) is not False for k in
                   ('HTTP_principal_authenticated','store_worker_verified','whole_scope_complete'))):
        raise ValueError('C_STORED_STAGE_EXECUTION_SCOPE_MISMATCH')
    engine=target['kubernetes']['engine']
    if (engine.get('namespace')!='serving-lab' or engine.get('pod')!=scope['variant_id']
            or any(engine.get(k)!=generation[k] for k in ('pod_uid','container_id'))
            or engine.get('image_id')!=generation['engine_image_id']
            or 'node_name' in generation and engine.get('node')!=generation['node_name']
            or values['stored_target_sha256']!=target_sha
            or any(values.get('stored_'+k+'_source_sha256')!=v for k,v in reviewed_sources(env).items())):
        raise ValueError('C_STORED_STAGE_DEDICATED_TARGET_REQUIRED')
    if [sha256_hex(original(capture[k],128*1024)) for k in ('create_body','get_body')]!=proof['pair']['original_sha256']:
        raise ValueError('C_STORED_STAGE_HTTP_ORIGINAL_MISMATCH')
    post=review_post_cleanup(raw['post_cleanup'],proof_raw,read_original=original) if not incomplete else None
    source=review_post_cleanup_source(raw['post_cleanup_source'],raw['post_cleanup'],proof_raw,read_original=original) if not incomplete else None
    receipt_review=review_http_capture_receipt(receipt_raw,proof_raw,
        original_refs={k:capture[k] for k in ('create_body','get_body')},post_raw=raw.get('post_cleanup'))
    pre_process=None
    if 'pre_cleanup_process' in inputs:
        pre_process=review_pre_cleanup_process(original(inputs['pre_cleanup_process']),proof_raw,read_original=original)
        if source is not None and pre_process['process_original_sha256']!=source['nested_originals_sha256']['process_identity_before']:
            raise ValueError('STORED_PRE_PROCESS_POST_PAIR_MISMATCH')
    policy=strict_json(raw['trial_policy'],limit=128*1024)
    if (policy.get('schema')!='byul-owned-environment-s-operating-policy/1'
            or policy['scope']['versions'][inputs['side']]!=env.engine.version
            or policy['scope']['environment_refs'][inputs['side']]!=env.ref().model_dump(mode='json')
            or sha256_hex(raw['trial_policy'])!=scope['decision_sha256']):
        raise ValueError('C_STORED_STAGE_TRIAL_POLICY_MISMATCH')
    if inputs['gpu_state'] is not None:original(inputs['gpu_state'],16384)
    try:
        # Reuse the real product's local policy and target/model validation.
        # This constructor reads pinned local probe sources, but no transport
        # method is called: it neither checks a live Pod nor sends a request.
        check=load_pack(Path(__file__).resolve().parents[1]/'packs/PACK-BASELINE').checks['REQ-06']
        settings={'stored_source_metadata_only':True,'target':inputs['target']['path'],
                  'prepared':inputs['prepared']['path']}
        KubernetesStoredResponseSourceExecutor(settings,expected_target_sha256=target_sha).validate_policy(check,values)
        binding=KubernetesHTTP(target,env,duration=30,profile=REQUEST_BINDING_PROFILE)
        if sha256_hex(binding.api_model.encode())!=scope['api_model_sha256']:
            raise ValueError
    except (KeyError, OSError, RuntimeError, TypeError, ValueError):
        raise ValueError('C_STORED_STAGE_PRODUCT_BINDING_UNVERIFIED') from None
    directory=Path(output_dir).absolute()
    if not directory.parent.is_dir() or any(p.is_symlink() for p in (directory,*directory.parents)):
        raise ValueError('C_STORED_STAGE_NEW_DIRECTORY_REQUIRED')
    directory.mkdir(mode=0o700)
    def write(name,value):
        encoded=canonical_json(value);path=directory/name
        fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        with os.fdopen(fd,'wb') as stream:
            stream.write(encoded);stream.flush();os.fsync(stream.fileno())
        return {'path':str(path),'sha256':sha256_hex(encoded)}
    # These are saved-original shape summaries, not authenticated cleanup facts.
    post_doc=strict_json(raw['post_cleanup'],limit=65536) if not incomplete else None
    batch={'stored_owner_trials':[{'side':inputs['side'],'version':env.engine.version,
        'proof_sha256':capture['proof']['sha256'],'own_create_and_get_observed':True,
        'whole_scope_verified':False,'dedicated_pod_uid':generation['pod_uid'],
        'pod_absent_after':post['pod_uid_absent_in_saved_list'] if post is not None else None,
        'gpu_idle_after':post['saved_selected_GPU_process_count']==0 if post is not None else None,
        'recorded_at':post_doc['observed_at'] if post_doc is not None else proof['history'][-1]['at'],
        'summary_kind':'saved-incomplete-normal-shape-only' if incomplete else 'saved-original-shape-only'}]}
    bundle={'schema':'guard-owned-stored-normal-originals/1','side':inputs['side'],
        'trial_policy':inputs['trial_policy'],'proof':capture['proof'],'batch':write('batch.json',batch),
        'gpu_state':inputs['gpu_state'],**{k:capture[k] for k in ('create_body','get_body')},
        'post_cleanup':inputs['post_cleanup'],'post_cleanup_source':inputs['post_cleanup_source']}
    bundle['http_capture_receipt']=capture['receipt']
    if saved_source:
        bundle.update(installed_source_before_get=inputs['installed_source_before_get'],source_target=inputs['target'])
    if pre_process is not None:
        bundle['pre_cleanup_process']=inputs['pre_cleanup_process']
    if 'native_observer' in inputs:
        original(inputs['native_observer'],65536)
        bundle['native_observer']=inputs['native_observer']
    ref=write('normal-originals.json',bundle)
    review=read_product_normal(ref['path'],ref['sha256'],env=env,values=values,target_sha256=target_sha,
        read_original=original if read_original is not None else None)
    settings={'stored_source_metadata_only':True,'target':inputs['target']['path'],
        'prepared':inputs['prepared']['path'],'owned_normal_originals':ref['path'],
        'owned_normal_originals_sha256':ref['sha256']}
    if saved_source:
        settings['owned_normal_originals_snapshot_only']=True
    if incomplete:
        settings['owned_normal_capture_incomplete']=True
    settings_ref=write('executor-settings.json',settings)
    result={'schema':'guard-owned-stored-product-stage-receipt/1','side':inputs['side'],
        'version':env.engine.version,'environment_sha256':env.ref().sha256,'target_sha256':target_sha,
        'session':scope['session'],'proof_sha256':capture['proof']['sha256'],
        'capture_manifest_sha256':inputs['capture']['sha256'],
        'post_cleanup_manifest_sha256':inputs['post_cleanup']['sha256'] if not incomplete else None,
        'post_cleanup_source_sha256':inputs['post_cleanup_source']['sha256'] if not incomplete else None,
        'values_sha256':inputs['values']['sha256'],'prepared_sha256':inputs['prepared']['sha256'],
        'normal_originals':ref,'executor_settings':settings_ref,
        'original_HTTP_bytes_reverified':review['original_HTTP_bytes_reverified'],
        'HTTP_capture_receipt_original_sha256':receipt_review['receipt_original_sha256'],
        'HTTP_capture_receipt_same_session_references_verified':True,
        'post_cleanup_source_original_bytes_reverified':source['same_proof_generation_and_device_references'] if source is not None else None,
        'pre_cleanup_snapshot_preserved':inputs['gpu_state'] is not None,
        'product_static_binding_checked':True,'api_model_reference_matches_capture':True,
        'saved_installed_assessment_linked':saved_source,
        **({'pre_cleanup_process_original_bytes_reverified':True} if pre_process is not None else {}),
        **({'capture_incomplete':True,'expected_execution_status':'ABORTED'} if incomplete else {}),
        'HTTP_principal_authenticated':False,'store_worker_verified':False,
        **({'native_observer_originals_reverified':True} if 'native_store_observer_review' in review else {}),
        'actual_cleanup_verified':False,'whole_scope_complete':False}
    write('stage-receipt.json',result)
    return result


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--inputs',required=True)
    parser.add_argument('--inputs-sha256',required=True)
    parser.add_argument('--out-dir',required=True)
    args=parser.parse_args(argv)
    raw=_read({'path':args.inputs,'sha256':args.inputs_sha256})
    return stage(strict_json(raw,limit=65536),output_dir=args.out_dir)


if __name__=='__main__':
    result=main()
    print(canonical_json({'schema':result['schema'],'version':result['version'],
        'normal_originals_sha256':result['normal_originals']['sha256'],'whole_scope_complete':False}).decode())
