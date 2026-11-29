"""Compile and stage the versioned B-only capacity observer on the owned GPU."""

import hashlib
from pathlib import Path


def main():
    root = Path(__file__).resolve().parent
    names = ('cloud_owned_budget_audit.py', 'owned_budget_metrics_probe.py', 'cloud_owned_stream_lifetime.py',
             'owned_stream_poll.py', 'owned_tcp_diag.py', 'owned_stream_observer.py', 'owned_stream_result.py',
             'owned_lifetime_assessment.py', 'owned_budget_projector.py', 'owned_budget_request_sensor.py',
             'owned_budget_image_inputs.json', 'owned_observer_keys.py')
    sources = {name: (root/name).read_bytes() for name in names}
    for name, source in sources.items():
        if name.endswith('.py'):
            compile(source, name, 'exec')
    print('SOURCES =', repr(sources))
    print('SOURCE_SHA256 =', repr({name: hashlib.sha256(source).hexdigest() for name, source in sources.items()}))
    print('''import hashlib, runpy, sys, tempfile
from pathlib import Path
with tempfile.TemporaryDirectory(prefix='byul-owned-budget-source-') as directory:
    root = Path(directory)
    for name, content in SOURCES.items():
        path = root / name
        path.write_bytes(content)
        if hashlib.sha256(path.read_bytes()).hexdigest() != SOURCE_SHA256[name]:
            raise ValueError('staged budget observer source differs')
    sys.path.insert(0, str(root))
    runpy.run_module('cloud_owned_budget_audit', init_globals={'OWNED_SOURCE_SHA256': SOURCE_SHA256}, run_name='__main__')
''')


if __name__ == '__main__':
    main()
