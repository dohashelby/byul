"""Check the LAB Gateway manifest without requiring a root-owned feed."""
import hashlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def test_gateway_template_pins_existing_host_producer_and_reads_observation_mount():
    import yaml
    spec=yaml.safe_load((ROOT/'runtime/lab/gpu-lab/gateway.yaml').read_text())['spec']['template']['spec']
    gateway=next(c for c in spec['containers']if c['name']=='gateway');args=gateway['args']
    assert args[args.index('--native-receipt-producer-sha256')+1]==hashlib.sha256((ROOT / 'runtime/tools/update_engine_link.py').read_bytes()).hexdigest()
    assert args[args.index('--native-receipt-feed')+1]=='/srv/serving/observation/native/receipts.json'
    assert next(m for m in gateway['volumeMounts']if m['name']=='observation')['readOnly']is True
    assert gateway['securityContext']['readOnlyRootFilesystem']is True
