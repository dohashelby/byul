"""Source-bound normal target/decode capture reports, never graph lifetime proof."""
from decimal import Decimal
from pathlib import PurePosixPath
import re

from guard.models import sha256_hex
from .sglang_serving_sources import source_profile, assess_inventory

_LOGGER = rb"\[[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}(?: TP0)?\] "
_NUMBER = rb"[0-9]{1,6}\.[0-9]{2}"
_BEGIN = re.compile(_LOGGER + rb"Capture target decode CUDA graph begin\. backend=full, num_tokens_per_req=1, avail mem=(" + _NUMBER + rb") GB")
_END = re.compile(_LOGGER + rb"Capture target decode CUDA graph end\. bs=\[(?P<sizes>[0-9, ]{1,1024})\], elapsed=(?P<elapsed>" + _NUMBER + rb") s, mem usage=(?P<memory>-?" + _NUMBER + rb") GB, avail mem=(?P<available>" + _NUMBER + rb") GB\.")
_MARKER = b"Capture target decode CUDA graph "
_FORBIDDEN = frozenset({'--disable-cuda-graph', '--disable-cuda-graph-padding', '--cuda-graph-config',
    '--enable-torch-compile', '--speculative-algorithm', '--disaggregation-mode', '--model-impl',
    '--python-chat-template', '--trust-remote-code'})
_ENV = frozenset({'PATH', 'PYTHONHOME', 'PYTHONPATH', 'LD_PRELOAD', 'SGLANG_LOGGING_CONFIG_PATH', 'SGLANG_LOG_MS'})


def verify_launch(target, container, *, version=None, declaration_only=False, candidate_command=None):
    # Isolated module launch avoids current-directory/PYTHONPATH shadowing.
    # Bootstrap launchers need their own reviewed asset proof before admission.
    candidate = container.get('command') == (candidate_command or ['python3', '/guard-lifecycle/launch.py'])
    if ((container.get('command') != ['python3', '-I', '-m', 'sglang.launch_server'] and not (candidate and version))
            or container.get('command') != target['engine'].get('command')
            or container.get('args') != target['comparison_config']['launch']['argv']
            or type(container.get('args')) is not list or container.get('envFrom')
            or container.get('tty', False) is not False):
        raise ValueError('GRAPH_REPORT_LAUNCH_UNVERIFIED')
    for arg in container['args']:
        if type(arg) is not str or arg.partition('=')[0].replace('_', '-') in _FORBIDDEN:
            raise ValueError('GRAPH_REPORT_LAUNCH_UNVERIFIED')
    child_env = []
    for row in container.get('env', []):
        if candidate and row == {'name': 'PYTHONPATH', 'value': '/guard-lifecycle'}:
            child_env.append(row)
        elif row.get('name') in _ENV:
            raise ValueError('GRAPH_REPORT_LAUNCH_UNVERIFIED')
    if candidate and not declaration_only:
        root_mounts = [row for row in container.get('volumeMounts', []) if row.get('mountPath') == '/guard-lifecycle']
        if (len(child_env) != 1 or len(root_mounts) != 1 or root_mounts[0].get('readOnly') is not True
                or any(key in root_mounts[0] for key in ('subPath', 'subPathExpr'))):
            raise ValueError('GRAPH_REPORT_LAUNCH_UNVERIFIED')
    protected = tuple(PurePosixPath(path) for path in (
        '/usr/local/lib', '/usr/local/bin', '/usr/bin', '/bin', '/opt/venv', '/sgl-workspace'))
    for mount in container.get('volumeMounts', []):
        path = PurePosixPath(mount['mountPath'])
        if any(path.is_relative_to(root) or root.is_relative_to(path) for root in protected):
            raise ValueError('GRAPH_REPORT_LAUNCH_UNVERIFIED')


def project(raw, window):
    from guard.executors.kubernetes_normal_startup_load import _window_stamp
    started, ready = (_window_stamp(window[key]) for key in ('container_started_at', 'ready_at'))
    begin = end = None
    for line in raw.split(b'\n')[:-1]:
        if _MARKER not in line:
            continue
        stamp, _, message = line.partition(b' ')
        at = _window_stamp(stamp.decode('ascii'))
        if not started <= at <= ready or end is not None:
            raise ValueError('GRAPH_REPORT_SEQUENCE_UNVERIFIED')
        if begin is None:
            if _BEGIN.fullmatch(message) is None:
                raise ValueError('GRAPH_REPORT_BEGIN_UNVERIFIED')
            begin = at
            continue
        matched = _END.fullmatch(message)
        if matched is None or at < begin:
            raise ValueError('GRAPH_REPORT_END_UNVERIFIED')
        sizes = matched['sizes'].decode().split(',')
        if (not 1 <= len(sizes) <= 128 or any(re.fullmatch(r' *[1-9][0-9]{0,4} *', item) is None for item in sizes)):
            raise ValueError('GRAPH_REPORT_SHAPES_UNVERIFIED')
        sizes = [int(item) for item in sizes]
        if sizes != sorted(set(sizes)) or max(sizes) > 65536:
            raise ValueError('GRAPH_REPORT_SHAPES_UNVERIFIED')
        end = {'mode': 'target_decode_full', 'reported_capture_batch_sizes': sizes,
            'reported_elapsed_us': int(Decimal(matched['elapsed'].decode()) * 1000000),
            'reported_allocator_delta_centi_gb': int(Decimal(matched['memory'].decode()) * 100),
            'return_log_line_sha256': sha256_hex(line), 'capture_report_observed': True,
            'actual_gpu_capture_verified': False, 'replay_or_buffer_lifetime_verified': False}
    if end is None:
        raise ValueError('GRAPH_REPORT_PAIR_UNAVAILABLE')
    return end


def contract(env, prepared=None):
    from .sglang_profiler_preparation import asset_inventory_profile
    command = None
    if prepared is not None:
        from .sglang_combined_preparation import validate_session, asset_inventory_profile as combined_assets
        validate_session(prepared)
        if env.engine.name != 'sglang' or env.engine.version != prepared['version']:
            raise ValueError('SGLANG_COMBINED_GRAPH_SCOPE_INVALID')
        bootstrap = combined_assets(prepared)
        command = prepared['launch_command']
        bootstrap['required'] = lambda target: True
    else:
        bootstrap = asset_inventory_profile(env.engine.version)
        bootstrap['required'] = lambda target: target['engine'].get('command') == ['python3', '/guard-lifecycle/launch.py']

    def launch(target, container, *, declaration_only=False):
        if command is not None and container.get('command') != command:
            raise ValueError('SGLANG_COMBINED_GRAPH_SCOPE_INVALID')
        verify_launch(target, container, version=env.engine.version, declaration_only=declaration_only, candidate_command=command)

    sources = source_profile(env.engine.version)
    if prepared is not None:
        sources['groups']['normal_graph_capture'] = sorted(set(sources['groups']['normal_graph_capture']) |
            set(sources['groups']['profiler_control']) | {'sglang/launch_server.py', 'sglang/srt/server_args.py',
                'sglang/srt/entrypoints/engine.py', 'sglang/srt/managers/tokenizer_manager.py',
                'sglang/srt/managers/io_struct.py'})
        if 'log_integrity' in prepared:
            sources['groups']['normal_graph_capture'] = sorted(set(sources['groups']['normal_graph_capture']) | {
                'sglang/srt/utils/log_utils.py', 'sglang/srt/utils/request_logger.py'})
        if 'initialization' in prepared:
            sources['groups']['normal_graph_capture'] = sorted(set(sources['groups']['normal_graph_capture']) |
                set(sources['groups']['initialization']))
    return {'source_profile': sources, 'source_group': 'normal_graph_capture',
            'assess_inventory': assess_inventory, 'verify_launch': launch, 'project': project,
            'bootstrap_assets': bootstrap,
            'profile': 'sglang-normal-cuda-graph-report/1'}
