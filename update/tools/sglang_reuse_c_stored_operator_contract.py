"""Read pinned operator source to check the existing REQ-06 snapshot wiring.

This is a local source-contract check, not an execution or policy approval.
It never imports the supplied operator modules or calls their callbacks.
"""
import argparse
import ast
from pathlib import Path
import re

from guard.models import canonical_json, sha256_hex
from guard.runtime.bounded import strict_json
from tools.sglang_reuse_c_stored_stage import _read


def _same(node, expression):
    return ast.dump(node, include_attributes=False) == ast.dump(
        ast.parse(expression, mode='eval').body, include_attributes=False)


def _function(tree, name):
    matches = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == name]
    return matches[0] if len(matches) == 1 else None


def _calls(node, name):
    return [n for n in ast.walk(node) if isinstance(n, ast.Call)
            and ((isinstance(n.func, ast.Name) and n.func.id == name)
                 or isinstance(n.func, ast.Attribute) and n.func.attr == name)] if node else []


def _keyword(call, name):
    return next((n.value for n in call.keywords if n.arg == name), None)


def _selector_preservation(read):
    """Recognize the reviewed declaration, without executing operator source."""
    branches=[n for n in ast.walk(read) if isinstance(n,ast.If) and _same(n.test,
        'len(args) == 6 and args[1:3] == ("pods", "-l") and args[4:] == ("-o", "json")')] if read else []
    raw=False;fallback=False
    for branch in branches:
        selector=any(isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='selector' for t in n.targets)
            and _same(n.value,'args[3]') for n in branch.body)
        generation=any(isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='generation' for t in n.targets)
            and _same(n.value,r'r"guard\.run=sglang-store-r[0-9]{1,5}-(candidate|baseline)"') for n in branch.body)
        for inner in (n for n in branch.body if isinstance(n,ast.If)):
            owned=selector and generation and _same(inner.test,
                're.fullmatch("app=byul-owned-stored-response-trial," + generation, selector)')
            raw=raw or owned and any(isinstance(n,ast.Assign)
                and any(isinstance(t,ast.Name) and t.id=='args' for t in n.targets)
                and _same(n.value,'("get", "--raw", "/api/v1/namespaces/serving-lab/pods?" + urlencode({"labelSelector": selector}))')
                for n in inner.body)
            fallback=fallback or owned and any(c.args and _same(c.args[0],
                'selector == "app=serving-engine" or re.fullmatch(generation, selector)')
                for node in inner.orelse for c in _calls(node,'require'))
    return {'owned_cleanup_raw_PodList_declared':bool(raw),
        'ordinary_startup_selector_preserved_declared':bool(fallback),
        'owned_generation_selector_preserved_declared':bool(fallback)}


def review(inputs):
    """Report exact supported AST observations; retain missing live prerequisites."""
    required={'schema', 'cycle_id', 'bridge', 'driver'}
    if (type(inputs) is not dict or set(inputs) not in (required,required|{'require_selector_preservation'})
            or inputs['schema'] != 'guard-owned-stored-operator-contract-input/1'
            or type(inputs['cycle_id']) is not str or not re.fullmatch(r'R[0-9]{1,4}(?:-scope-dev)?', inputs['cycle_id'])
            or 'require_selector_preservation' in inputs and inputs['require_selector_preservation'] is not True):
        raise ValueError('C_STORED_OPERATOR_INPUT_INVALID')
    raw = {k: _read(inputs[k], 256*1024) for k in ('bridge', 'driver')}
    try:
        trees = {k: ast.parse(v) for k, v in raw.items()}
    except (SyntaxError, ValueError, UnicodeError):
        raise ValueError('C_STORED_OPERATOR_SOURCE_INVALID') from None
    capture = _function(trees['bridge'], 'capture_trial')
    start = _function(trees['bridge'], 'start_fixture')
    read = _function(trees['driver'], 'read_owned_kube')
    run = _function(trees['driver'], 'run_owned_side')
    inputs_dicts = [n.value for n in ast.walk(capture) if isinstance(n, ast.Assign)
                    and any(isinstance(t, ast.Name) and t.id == 'inputs' for t in n.targets)
                    and isinstance(n.value, ast.Dict)] if capture else []
    snapshot_ref = len(inputs_dicts) == 1 and any(
        isinstance(k, ast.Constant) and k.value == 'installed_source_before_get'
        and _same(v, 'file_ref(directory / "installed-sources-before-get.json")')
        for k, v in zip(inputs_dicts[0].keys, inputs_dicts[0].values))
    saved_write = any(len(c.args) == 3 and _same(c.args[0], 'directory')
                      and _same(c.args[1], '"installed-sources-before-get.json"')
                      and _same(c.args[2], 'installed') for c in _calls(capture, 'write'))
    declaration = any(isinstance(n, ast.Dict) and any(
        isinstance(k, ast.Constant) and k.value == 'declaration_capture_sha256'
        and _same(v, 'sha256_hex(canonical_json(installed))') for k, v in zip(n.keys, n.values))
        for n in ast.walk(start)) if start else False
    stage_input = any(c.args and _same(c.args[0], 'inputs') for c in _calls(capture, 'stage'))
    reads = _calls(read, 'capture_pipes')
    bounded = len(reads) == 1 and all(
        _keyword(reads[0], k) is not None and _same(_keyword(reads[0], k), expr)
        for k, expr in {'timeout': '24', 'max_stdout_bytes': '2 * 1024**2',
                        'max_stderr_bytes': '4096', 'env_extra': '{"KUBECONFIG": str(kubeconfig)}'}.items())
    complete = any(isinstance(n, ast.If) and _same(n.test,
        'result["returncode"] != 0 or result.get("capture", {}).get("complete") is not True')
        and any(isinstance(s, ast.Raise) for s in n.body) for n in ast.walk(read)) if read else False
    raw_return = any(isinstance(n, ast.Return) and n.value is not None
                     and _same(n.value, 'result["stdout_bytes"]') for n in ast.walk(read)) if read else False
    read_scope = any(c.args and _same(c.args[0],
        'len(args) >= 2 and args[0] == "get" and args[1] in '
        '{"deployment", "pod", "pods", "namespace", "networkpolicy"}') for c in _calls(read, 'require'))
    callback = any(_keyword(c, 'kube') is not None and _same(_keyword(c, 'kube'), 'local_read')
                   for c in _calls(run, 'capture_trial'))
    local = [n for n in ast.walk(run) if isinstance(n, ast.FunctionDef) and n.name == 'local_read'] if run else []
    local_call = len(local) == 1 and any(_same(c, 'read_owned_kube(prefix, args, kubeconfig)')
                                       for c in _calls(local[0], 'read_owned_kube'))
    observed = {'saved_assessment_write_declared': saved_write,
        'canonical_assessment_fixture_digest_declared': declaration,
        'saved_assessment_reference_passed_to_stage': snapshot_ref,
        'existing_stage_input_call_declared': stage_input,
        'local_read_limits_and_kubeconfig_declared': bounded,
        'local_read_incomplete_capture_rejected_declared': complete,
        'local_read_raw_stdout_return_declared': raw_return,
        'local_read_existing_get_scope_declared': read_scope,
        'capture_trial_uses_local_read_callback': callback and local_call}
    if inputs.get('require_selector_preservation') is True:
        observed.update(_selector_preservation(read))
    return {'schema': 'guard-owned-stored-operator-contract-review/1', 'cycle_id': inputs['cycle_id'],
        'sources': {k: {'sha256': sha256_hex(v), 'bytes': len(v)} for k, v in raw.items()},
        'source_functions': {'bridge.capture_trial': capture.lineno if capture else None,
            'bridge.start_fixture': start.lineno if start else None,
            'driver.read_owned_kube': read.lineno if read else None},
        'ast_observations': observed,
        'local_source_contract_complete': all(observed.values()),
        'gaps': sorted(k for k, value in observed.items() if not value),
        'classification': 'STATIC_SOURCE_ONLY', 'operator_modules_executed': False,
        'live_read_capture_verified': False, 'operational_execution_ready': False,
        'producer_authenticated': False, 'whole_scope_complete': False,
        'remaining_operational_inputs': ['prior_owned_Pod_and_isolation_absence_and_GPU_precheck',
            'fresh_dedicated_generation_and_installed_sources', 'normal_same_owner_CREATE_GET_originals',
            'post_GET_cleanup_sources_and_clock_authority', 'formal_product_EVD_RES_binding']}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--inputs', required=True)
    parser.add_argument('--inputs-sha256', required=True)
    parser.add_argument('--output', required=True)
    args = parser.parse_args(argv)
    result = review(strict_json(_read({'path': args.inputs, 'sha256': args.inputs_sha256}), limit=65536))
    # Same local output semantics as the existing stage tool; never overwrite.
    path = Path(args.output).absolute()
    if any(p.is_symlink() for p in (path, *path.parents)):
        raise ValueError('C_STORED_OPERATOR_NEW_OUTPUT_REQUIRED')
    with path.open('xb') as stream:
        stream.write(canonical_json(result))
    return result


if __name__ == '__main__':
    result = main()
    print(canonical_json({'cycle_id': result['cycle_id'], 'gaps': result['gaps'],
        'classification': result['classification'], 'operational_execution_ready': False}).decode())
