"""Bind per-check lab/route overlays to the campaign's exact owned workload."""
from pathlib import Path

from guard.collectors.file import load_bounded_json
from guard.configuration import for_check
from guard.models import canonical_json,sha256_hex
from guard.runtime.bounded import strict_json
from .kubernetes_http import _validate

_EXTENSIONS={'lab','gateway','direct_targets','gateway_known_routes','kubernetes_routes','origins'}


class CampaignTargetBindings:
    def __init__(self,envs,side_configs,selected,*,candidate_binding):
        if candidate_binding not in {'prebound','after_baseline'}:raise ValueError('CAMPAIGN_TARGET_BINDING_INVALID')
        self.envs=dict(zip(('baseline','candidate'),envs,strict=True));self.entries={s:{} for s in self.envs}
        for side,raw in side_configs.items():
            for cid,executor in selected.items():
                if raw.get('executors',{}).get(executor)!='kubernetes':continue
                common=raw.get(executor,{});settings=for_check(raw,executor,cid).get(executor,{})
                base,target=common.get('target'),settings.get('target')
                if not all(type(p) is str and p for p in (base,target)) or Path(base)==Path(target):continue
                base_path, target_path = Path(base), Path(target)
                self.entries[side][cid]=(base_path,target_path)
                if side=='candidate' and candidate_binding=='after_baseline' and (target_path.exists() or target_path.is_symlink()):
                    raise ValueError('KUBERNETES_CANDIDATE_BINDING_MUST_BE_FRESH')

    def paths(self,side):
        return {path for pair in self.entries[side].values() for path in pair}

    def bind(self,side,*,snapshots=None,expected_common_sha256=None):
        def read(path):
            if snapshots is not None:
                raw=snapshots.get(path)
                if type(raw) is not bytes:raise ValueError('CAMPAIGN_TARGET_SNAPSHOT_UNAVAILABLE')
                return strict_json(raw,limit=65536)
            return load_bounded_json(path)
        pins={}
        for cid,(base_path,target_path) in self.entries[side].items():
            base,target=read(base_path),read(target_path)
            if (type(base) is not dict or type(target) is not dict or base.get('lab') is not False
                    or type(target.get('lab')) is not bool or base.get('environment_ref')!=self.envs[side].ref().model_dump(mode='json')
                    or target.get('environment_ref')!=base['environment_ref']):raise ValueError('CAMPAIGN_TARGET_GENERATION_UNVERIFIED')
            common_sha=sha256_hex(canonical_json(base))
            if expected_common_sha256 is not None and common_sha!=expected_common_sha256:
                raise ValueError('CAMPAIGN_TARGET_COMMON_CHANGED')
            if any(base.get(k)!=target.get(k) or (k in base)!=(k in target) for k in (base.keys()|target.keys())-_EXTENSIONS):
                raise ValueError('CAMPAIGN_TARGET_WORKLOAD_CHANGED')
            origins=target.get('origins');original=base.get('origins')
            if (type(origins) is not dict or type(original) is not dict or set(origins)-set(original)-{'external'}
                    or any(origins.get(k)!=v for k,v in original.items())):raise ValueError('CAMPAIGN_TARGET_ORIGINS_CHANGED')
            original_binding,_=_validate(base,self.envs[side]);binding,_=_validate(target,self.envs[side])
            if binding!=original_binding:raise ValueError('CAMPAIGN_TARGET_GENERATION_UNVERIFIED')
            pins[cid]=sha256_hex(canonical_json(target))
        return pins
