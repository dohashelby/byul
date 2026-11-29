"""Prepare a sealed source build for one bounded owned QA check or group."""

import argparse
import hashlib
from pathlib import Path


RUNNERS = {
    'LIF-10': ('cloud_owned_cancel_audit', 'owned_cancel_id_sensor.py', 'owned_cancel_probe.py',
               'read_owned_cancel_prefix.py', 'owned_observer_keys.py'),
    'LIF-10-stock': ('cloud_owned_lifecycle_controls', 'owned_termination_update.py', 'owned_lifecycle_controls_probe.py', 'owned_stream_result.py',
               'owned_stream_observer.py', 'owned_stream_poll.py', 'owned_tcp_diag.py', 'owned_lifetime_assessment.py'),
    'REQ-12': ('cloud_owned_lifecycle_controls', 'owned_lifecycle_controls_probe.py', 'owned_stream_result.py',
               'owned_stream_observer.py', 'owned_stream_poll.py', 'owned_tcp_diag.py', 'owned_lifetime_assessment.py'),
    'LIF-14': ('cloud_owned_lifecycle_controls', 'owned_profiler_projection.py', 'owned_lifecycle_controls_probe.py', 'owned_stream_result.py',
               'owned_stream_observer.py', 'owned_stream_poll.py', 'owned_tcp_diag.py', 'owned_lifetime_assessment.py'),
    'OBS-04-stock': ('cloud_owned_usage_report', 'owned_rank_product_scope.py', 'owned_termination_update.py'),
    'REQ-07-normal': ('cloud_owned_usage_report', 'owned_rank_product_scope.py', 'owned_termination_update.py',
                      'owned_req07_template_scope.py'),
    'PLT-07-passive': ('cloud_owned_usage_report', 'owned_rank_product_scope.py', 'owned_termination_update.py',
                       'owned_cilium_endpoint_status.py'),
    '19-35': ('cloud_owned_rank_group', 'owned_rank_group_probe.py', 'owned_rank_group_route_sensor.py', 'owned_rank_group_debug_read.py',
              'owned_rank_copy_probe.py','owned_rank_policy_inputs.py','owned_rank_product_scope.py','owned_termination_update.py'),
    '36-52': ('cloud_owned_rank_group', 'owned_rank_group_probe.py', 'owned_rank_group_route_sensor.py', 'owned_rank_group_debug_read.py',
              'owned_rank_copy_probe.py','owned_rank_policy_inputs.py','owned_rank_product_scope.py','owned_termination_update.py'),
    '53': ('cloud_owned_tail_inventory',),
    '54': ('cloud_owned_tail_inventory',),
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('check', choices=RUNNERS)
    args = parser.parse_args()
    root = Path(__file__).resolve().parent
    module, *inputs = RUNNERS[args.check]
    sources = {name: (root/name).read_bytes() for name in (module+'.py', *inputs)}
    for name, raw in sources.items():
        compile(raw, name, 'exec')
    print(f'MODULE = {module!r}')
    print('SOURCES =', repr(sources))
    print('SOURCE_SHA256 =', repr({name: hashlib.sha256(raw).hexdigest() for name, raw in sources.items()}))
    bindings = {'OWNED_GROUP': args.check} if args.check in ('19-35','36-52') else {}
    if args.check == 'REQ-07-normal':
        bindings['OWNED_STOCK_CHECK'] = 'REQ-07'
    if args.check == 'PLT-07-passive':
        bindings['OWNED_STOCK_CHECK'] = 'PLT-07'
    if args.check in ('53','54'):
        bindings['OWNED_TAIL_RANK'] = int(args.check)
    print('BINDINGS =', repr(bindings))
    print('''import hashlib, runpy, sys, tempfile
from pathlib import Path
with tempfile.TemporaryDirectory(prefix='byul-owned-qa-source-') as scratch:
    directory = Path(scratch)
    for name, raw in SOURCES.items():
        path = directory/name
        path.write_bytes(raw)
        if hashlib.sha256(path.read_bytes()).hexdigest() != SOURCE_SHA256[name]:
            raise ValueError('staged QA source differs from reviewed bytes')
    sys.path.insert(0, str(directory))
    runpy.run_module(MODULE, init_globals={'OWNED_SOURCE_SHA256': SOURCE_SHA256, **BINDINGS}, run_name='__main__')
''')


if __name__ == '__main__':
    main()
