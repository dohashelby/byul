"""Read saved trace/socket metadata without treating it as a usage report."""
import re
from guard.adapters.vllm_file_read_sensor import dependency
from guard.models import sha256_hex
from guard.runtime.bounded import strict_json
from .sglang_usage_network_collection import parse_packet


def review_saved_usage(prepared_path,prepared_sha256,packet_path,packet_sha256,*,env,slot):
    if any(type(pin) is not str or re.fullmatch('[0-9a-f]{64}',pin) is None
            for pin in (prepared_sha256,packet_sha256)):
        raise ValueError('SGLANG_SAVED_USAGE_ORIGINAL_PIN_REQUIRED')
    if (env.engine.name!='sglang' or env.engine.version not in ('0.5.22','0.5.23')
            or not env.hash_ok()):
        raise ValueError('SGLANG_SAVED_USAGE_ENVIRONMENT_INVALID')
    prepared_raw=dependency(prepared_path,prepared_sha256)
    packet_raw=dependency(packet_path,packet_sha256)
    prepared=strict_json(prepared_raw,limit=262144)
    packet=strict_json(packet_raw,limit=8*1024**2)
    if type(prepared) is not dict or prepared.get('version')!=env.engine.version:
        raise ValueError('SGLANG_SAVED_USAGE_VERSION_MISMATCH')
    report=parse_packet(packet,prepared,slot=slot,action='seal')
    # The fixed sensor observes tracing calls/socket attempts, not report payload,
    # completed network delivery, effective usage settings or independent arrival.
    missing={'usage_effective_settings','usage_settings_fresh_process','usage_new_local_reports',
        'usage_sink_receipts','usage_fields_seen','usage_sinks_seen','usage_report_observed',
        'egress_trials','egress_scope_complete','forbidden_egress_successes'}
    return {'schema':'guard-sglang-saved-usage-metadata-review/1','version':env.engine.version,'slot':slot,
        'environment_ref':env.ref().model_dump(mode='json'),
        'prepared_sha256':sha256_hex(prepared_raw),'packet_sha256':sha256_hex(packet_raw),
        'collection':report,'observations':{**{k:{'value':None,'collected':False} for k in sorted(missing)},
            'usage_send_sensor_available':{'value':False,'collected':True}},
        'fresh_process_setting_effect_verified':False,'actual_sender_verified':False,
        'independent_sink_receipt_verified':False,'target_generation_binding_verified':False,
        'producer_authenticated':False,'whole_check_verified':False,'new_network_operation':False}


class SavedUsageExecutor:
    """Explicit retrospective metadata route, never a live usage executor."""
    name='boundary_egress'
    version='0.1.0+sglang-saved-usage-metadata'
    profile='sglang-saved-usage-metadata/1'
    slots={'OBS-04':'obs04','OBS-05':'obs05','PLT-07':'plt07'}

    def __init__(self,config):self.config=config

    def prepare(self,check,env,values):
        cfg=self.config
        if (check.id not in self.slots or check.executor!=self.name or type(cfg) is not dict
                or set(cfg)!={'profile','prepared','prepared_sha256','packet','packet_sha256','slot'}
                or cfg['profile']!=self.profile or cfg['slot']!=self.slots[check.id]
                or any(type(v) is not str or not v for v in cfg.values())
                or type(values) is not dict):
            raise ValueError('SGLANG_SAVED_USAGE_SELECTION_INVALID')
        report=review_saved_usage(cfg['prepared'],cfg['prepared_sha256'],cfg['packet'],cfg['packet_sha256'],
            env=env,slot=cfg['slot'])
        if check.id in {'OBS-04','OBS-05'}:
            if type(values.get('usage_allowed')) is not bool:
                raise ValueError('SGLANG_SAVED_USAGE_POLICY_INPUT_REQUIRED')
            # This is a supplied policy value, not an observed effective setting.
            report['observations']['usage_policy_forbidden']={
                'value':not values['usage_allowed'],'collected':True}
        return report

    def run(self,check,env,values,adapter,workdir):
        from pathlib import Path
        import os
        from guard.executors.base import EvidenceDraft,DraftArtifact
        from guard.models import ExecStatus,DataOrigin,canonical_json,utcnow
        from .sglang_audit_auth_saved_store_executor import retain_originals
        from .sglang_audit_auth_platform_rules import normal_projection
        started=utcnow();report=self.prepare(check,env,values);refs=[]
        for name in ('prepared','packet'):
            path=self.config[name];pin=self.config[name+'_sha256'];raw=dependency(path,pin)
            refs.append({'name':'usage-'+name+'.json','path':path,'sha256':pin,'bytes':len(raw)})
        artifacts=retain_originals(refs,workdir)
        path=Path(workdir)/'usage-metadata-review.json'
        fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,'O_NOFOLLOW',0),0o600)
        with os.fdopen(fd,'wb') as stream:stream.write(canonical_json(report))
        artifacts.append(DraftArtifact(name=path.name,path=path,collector=self.name+'/'+self.version))
        observed={**report['observations'],**normal_projection({'attempted':False,'succeeded':None})}
        return EvidenceDraft(status=ExecStatus.COMPLETED,data_origin=DataOrigin.EXAMPLE,
            normal_control={'attempted':False,'succeeded':None},
            challenges=[{'step':step,'attempted':False} for step in check.challenge_steps],
            observations={o.key:observed.get(o.key,{'value':None,'collected':False})
                for o in check.required_observations},artifacts=artifacts,
            started_at=started,finished_at=utcnow(),
            config={'profile':self.profile,'assessment_kind':'preserved-metadata-review',
                'new_network_operation':False,'source_target_binding_verified':False,
                'actual_usage_sender_verified':False,'independent_receipt_verified':False})


def usage_factory(config):
    if type(config) is not dict or config.get('lab_activation') or config.get('record_attestation'):
        raise ValueError('SGLANG_SAVED_USAGE_SELECTION_INVALID')
    return SavedUsageExecutor(config.get('usage_recordings'))
