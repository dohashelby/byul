"""SGLang-only retrospective store consumer over unchanged upstream APIs.

No live request, deployment, source observation or expired fixture dispatch.
Historical source times remain in the originals; this run is a new assessment.
"""
from pathlib import Path
import os
import re

from guard.adapters.vllm_file_read_sensor import dependency,MAX_SCOPE_BYTES
from guard.executors.base import DraftArtifact,EvidenceDraft
from guard.models import DataOrigin,ExecStatus,canonical_json,sha256_hex,utcnow
from guard.runtime.bounded import strict_json
from guard.runtime.kubernetes_http import _validate as validate_owned_target
from .sglang_audit_auth_stored_originals import read_product_normal

PROFILE='sglang-owned-stored-originals/1'


def retain_originals(refs,workdir,*,read_original=None):
    """Private SGLang retention; no post-fork common executor hook required."""
    if type(refs) is not list or len(refs)>24:raise ValueError('SGLANG_STORED_ARTIFACT_REFS_INVALID')
    if not refs:return []
    names=set();raws=[]
    for ref in refs:
        if (type(ref) is not dict or set(ref)!={'name','path','sha256','bytes'}
                or type(ref['name']) is not str or re.fullmatch('[A-Za-z0-9_.-]{1,128}',ref['name']) is None
                or ref['name'] in {'.','..'} or ref['name'] in names
                or type(ref['path']) is not str or not ref['path']
                or type(ref['sha256']) is not str or re.fullmatch('[0-9a-f]{64}',ref['sha256']) is None
                or type(ref['bytes']) is not int or not 0<ref['bytes']<=MAX_SCOPE_BYTES):
            raise ValueError('SGLANG_STORED_ARTIFACT_REFS_INVALID')
        names.add(ref['name'])
        raw=(dependency(ref['path'],ref['sha256']) if read_original is None else
            read_original({'path':ref['path'],'sha256':ref['sha256']},MAX_SCOPE_BYTES))
        if type(raw) is not bytes or len(raw)!=ref['bytes'] or sha256_hex(raw)!=ref['sha256']:
            raise ValueError('SGLANG_STORED_ARTIFACT_BYTES_INVALID')
        raws.append((ref['name'],raw))
    directory=Path(workdir)/'source-originals'
    if any(p.is_symlink() for p in (directory,*directory.parents)):
        raise ValueError('SGLANG_STORED_ARTIFACT_DIRECTORY_INVALID')
    directory.parent.mkdir(parents=True,exist_ok=True);directory.mkdir(mode=0o700)
    result=[]
    for name,raw in raws:
        path=directory/name
        fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,'O_NOFOLLOW',0),0o600)
        with os.fdopen(fd,'wb') as stream:stream.write(raw);stream.flush();os.fsync(stream.fileno())
        result.append(DraftArtifact(name=name,path=path,collector='sglang-stored-originals/1'))
    return result


class SavedStoredExecutor:
    name='stored_responses'
    version='0.1.0+sglang-retrospective-originals'

    def __init__(self,config,*,read_original=None):
        if read_original is not None and not callable(read_original):
            raise ValueError('SGLANG_STORED_ARCHIVE_READER_INVALID')
        self.config,self.read_original=config,read_original

    def prepare(self,check,env,values):
        cfg=self.config
        if (check.id!='REQ-06' or check.executor!=self.name or env.engine.name!='sglang'
                or env.engine.version not in ('0.5.22','0.5.23') or not env.hash_ok()
                or type(cfg) is not dict or set(cfg)!={'profile','target','target_sha256','bundle','bundle_sha256','scope_values','scope_values_sha256'}
                or cfg['profile']!=PROFILE or any(type(v) is not str or not v for v in cfg.values())
                or any(re.fullmatch('[0-9a-f]{64}',cfg[k]) is None for k in ('target_sha256','bundle_sha256','scope_values_sha256'))
                or type(values) is not dict or set(values)!={'stored_origins','stored_operations','stored_retention'}):
            raise ValueError('SGLANG_STORED_REASSESSMENT_CONFIGURATION_INVALID')
        try:
            target=strict_json(dependency(cfg['target'],None),limit=65536)
            if target.get('lab') is not False or sha256_hex(canonical_json(target))!=cfg['target_sha256']:
                raise ValueError
            validate_owned_target(target,env)
            # Archive binding metadata is input data, not extra policy knobs.
            saved_values=strict_json(dependency(cfg['scope_values'],cfg['scope_values_sha256']),limit=65536)
            if type(saved_values) is not dict or any(saved_values.get(k)!=v for k,v in values.items()):raise ValueError
            report=read_product_normal(cfg['bundle'],cfg['bundle_sha256'],env=env,values=saved_values,
                target_sha256=cfg['target_sha256'],read_original=self.read_original)
            if (report.get('original_HTTP_bytes_reverified') is not True
                    or report.get('saved_installed_source_assessment',{}).get('same_declaration_and_generation_references') is not True):
                raise ValueError
        except (AttributeError,KeyError,OSError,TypeError,ValueError,RuntimeError):
            raise ValueError('SGLANG_STORED_REASSESSMENT_ORIGINALS_UNVERIFIED') from None
        return report

    def run(self,check,env,values,adapter,workdir):
        started=utcnow();report=self.prepare(check,env,values)
        artifacts=retain_originals(report.get('source_original_artifacts',[]),workdir,read_original=self.read_original)
        path=Path(workdir)/'stored-response-originals.json';path.parent.mkdir(parents=True,exist_ok=True)
        with path.open('xb') as stream:stream.write(canonical_json(report))
        artifacts.append(DraftArtifact(name=path.name,path=path,collector=self.name+'/'+self.version))
        incomplete=report.get('capture_incomplete') is True
        return EvidenceDraft(status=ExecStatus.ABORTED if incomplete else ExecStatus.COMPLETED,
            data_origin=DataOrigin.EXAMPLE,normal_control={'attempted':False,'succeeded':None},
            challenges=[{'step':step,'attempted':False} for step in check.challenge_steps],
            observations={k:{'value':v,'collected':True} for k,v in report['observations'].items()},
            artifacts=artifacts,started_at=started,finished_at=utcnow(),
            abort_reason='SGLANG_STORED_SOURCE_CAPTURE_INCOMPLETE' if incomplete else None,
            config={'profile':PROFILE,'assessment_kind':'preserved-original-reassessment',
                'target_sha256':self.config['target_sha256'],'bundle_sha256':self.config['bundle_sha256'],
                'scope_values_sha256':self.config['scope_values_sha256'],'current_live_source_observed':False,
                'historical_execution_window_extended':False,'new_HTTP_dispatched':False})
