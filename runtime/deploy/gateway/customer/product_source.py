"""Create the customer runtime source tree from the shared development tree."""

import argparse
import ast
from pathlib import Path
import shutil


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
    (output / "cli/demo.py").unlink(missing_ok=True)
    (output / "gateway/development.py").unlink(missing_ok=True)
    _check_product_imports(output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    stage(args.source, args.output)


if __name__ == "__main__":
    main()
