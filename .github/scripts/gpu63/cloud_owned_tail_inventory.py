"""Inspect the last two frozen check definitions without running them."""
import hashlib
import json
import os
from pathlib import Path

from guard.models import load_pack, utcnow
import stock_capture as stock


stage=Path(os.environ['BYUL_STAGE'])
approved,releases=stock.preflight(stage/'model-reference.json')
pack=load_pack(stock.UPDATE/'packs/PACK-BASELINE')
version=releases[os.environ['BYUL_SIDE']]['version']
rank=OWNED_TAIL_RANK
if rank not in (53,54):
    raise ValueError('unsupported tail rank')
check_id={53:'PLT-09',54:'SUP-13'}[rank]
check=pack.checks[check_id]
profile=getattr(check,'collection_profile',None)
sources=[]
for folder in ('executors','collectors'):
    for path in sorted((stock.UPDATE/'src/guard'/folder).rglob('*.py')):
        raw=path.read_bytes()
        if profile is not None and profile.encode() in raw:
            sources.append({'path':str(path.relative_to(stock.UPDATE)),'sha256':hashlib.sha256(raw).hexdigest()})
print(json.dumps({'rank':rank,'check':check_id,'utc':utcnow().isoformat(),'version':version,
                  'build':OWNED_SOURCE_SHA256,'checkdef_revision':check.revision,'executor':check.executor,'collection_profile':profile,
                  'registered_normal_mode':stock.NORMAL_CHECKS.get(check_id),
                  'source_files_containing_profile_name':sources,'new_probe_executed':False}))
