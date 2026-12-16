"""Create the customer runtime source tree from the shared development tree."""

import argparse
import ast
from pathlib import Path
import shutil
import textwrap


def _remove_fixture_hook(path):
    source = path.read_text()
    tree = ast.parse(source)
    adapter_imports = [
        node for node in tree.body
        if isinstance(node, ast.ImportFrom) and node.module == "serving_runtime.audit_plugin.lab_adapter"
    ]
    hooks = [
        node for node in ast.walk(tree)
        if isinstance(node, ast.If) and isinstance(node.test, ast.Call)
        and isinstance(node.test.func, ast.Name) and node.test.func.id == "is_lab_inject_enabled"
    ]
    if len(adapter_imports) != 1 or len(hooks) != 2 or any(node.orelse for node in hooks):
        raise ValueError("audit plugin fixture shape changed")
    lines = source.splitlines(keepends=True)
    for node in sorted([*adapter_imports, *hooks], key=lambda node: node.lineno, reverse=True):
        del lines[node.lineno - 1:node.end_lineno]
    clean = "".join(lines)
    ast.parse(clean)
    path.write_text(clean)


def _rewrite(path, replacements):
    lines = path.read_text().splitlines(keepends=True)
    for first, last, content in sorted(replacements, reverse=True):
        lines[first - 1:last] = [content]
    clean = "".join(lines)
    ast.parse(clean)
    path.write_text(clean)


def _remove_gateway_devtools(path):
    tree = ast.parse(path.read_text())
    init_queries = next(node for node in ast.walk(tree)
                        if isinstance(node, ast.FunctionDef) and node.name == "_init_queries")
    report_import, report_config = init_queries.body[:2]
    if (not isinstance(report_import, ast.ImportFrom)
            or report_import.module != "serving_runtime.devtools.lab_report"
            or not isinstance(report_config, ast.Assign)):
        raise ValueError("Gateway report source shape changed")
    run = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == "run")
    mock_branch = next(node for node in ast.walk(run) if isinstance(node, ast.If)
                       and ast.unparse(node.test) == "config.backend == 'mock'")
    if not mock_branch.orelse:
        raise ValueError("Gateway backend dispatch shape changed")
    source_lines = path.read_text().splitlines(keepends=True)
    product = source_lines[mock_branch.orelse[0].lineno - 1:mock_branch.end_lineno]
    _rewrite(path, [
        (report_import.lineno, report_config.end_lineno,
         '        self._lab_report = lambda: {"state": "not_configured", "configured_path": None, '
         '"path": None, "error": None, "report": None, "generated_at": _utc_now()}\n'),
        (mock_branch.lineno, mock_branch.end_lineno,
         '        if config.backend == "mock":\n'
         '            raise ValueError("mock backend is unavailable in the customer build")\n'
         + textwrap.indent(textwrap.dedent("".join(product)), "        ")),
    ])
    updated = path.read_text().replace("lab_report=self._lab_report.read,", "lab_report=self._lab_report,")
    updated = updated.replace("    engine: MockEngine | None = None\n", "    engine = None\n")
    path.write_text(updated)


def _disable_demo_cli(path):
    tree = ast.parse(path.read_text())
    run = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == "run")
    _rewrite(path, [(run.body[0].lineno, run.end_lineno,
                     '    parser.error("development commands are unavailable in the customer build")\n')])


def _disable_unbundled_gateway(path):
    source = path.read_text()
    signature = "def _check_conflicts(args, parser):\n"
    if source.count(signature) != 1:
        raise ValueError("Gateway CLI configuration check changed")
    source = source.replace(signature, signature +
                            '    if args.command == "mvp":\n'
                            '        parser.error("development Gateway command is unavailable in the customer build")\n')
    ast.parse(source)
    path.write_text(source)


def _check_product_imports(output):
    for path in output.rglob("*.py"):
        tree = ast.parse(path.read_text())
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                names = [node.module or "", *(item.name for item in node.names)]
            elif isinstance(node, ast.Import):
                names = [item.name for item in node.names]
            else:
                continue
            if any({"devtools", "labtools", "lab_adapter"}.intersection(name.split(".")) for name in names):
                raise ValueError("customer source still imports a development tool")


def stage(source: Path, output: Path):
    shutil.copytree(source, output, ignore=shutil.ignore_patterns(
        "__pycache__", "*.pyc", "lab_adapter.py", "lab_profile.py", "devtools",
    ))
    _remove_fixture_hook(output / "audit_plugin/plugin.py")
    _remove_gateway_devtools(output / "gateway/app.py")
    _disable_demo_cli(output / "cli/demo.py")
    _disable_unbundled_gateway(output / "cli/mvp.py")
    _check_product_imports(output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    stage(args.source, args.output)


if __name__ == "__main__":
    main()
