"""Launch argument spellings matched against a closed option-name list (SUP-03, SUP-04).

An engine's argument parser may accept more spellings of one option than its canonical
`--name`: underscores in the name, a dotted JSON key (`--name.key value`), a registered short
alias, an argument file that inserts options never seen in argv, and argparse prefix
abbreviation. Which of these a release accepts is adapter data (the `launch_arg_forms` of the
code-selection surface row, `adapters.code_selection_surface.arg_forms`); this module holds no
engine or version string.

Only spellings the data names are folded onto a listed name. An argument file and an
abbreviation of a listed name are never interpreted: they are returned as unresolved so the
caller keeps its scope incomplete (fail-closed). Nothing here widens what counts as a
violation; a folded spelling only joins the list when it names exactly a listed option.
"""
from __future__ import annotations

import re

KEYS = frozenset({"underscore_to_dash", "dotted_keys", "short_aliases", "argument_files", "prefix_abbreviation"})
_LONG = re.compile(r"--[a-z0-9][a-z0-9-]*")
_SHORT = re.compile(r"-[A-Za-z][A-Za-z0-9]*")


def validate(forms):
    """The forms document when it is well formed, else None (the caller then reports it missing)."""
    if (type(forms) is not dict or set(forms) != KEYS
            or any(type(forms[key]) is not bool for key in ("underscore_to_dash", "dotted_keys", "prefix_abbreviation"))
            or type(forms["short_aliases"]) is not dict or type(forms["argument_files"]) is not list):
        return None
    if any(type(alias) is not str or _SHORT.fullmatch(alias) is None or type(name) is not str
           or _LONG.fullmatch(name) is None for alias, name in forms["short_aliases"].items()):
        return None
    if any(type(name) is not str or _LONG.fullmatch(name) is None for name in forms["argument_files"]) \
            or len(set(forms["argument_files"])) != len(forms["argument_files"]):
        return None
    return forms


def option_name(arg, forms):
    """The option `arg` spells under `forms` (`--name`), or None when it is not an option item.

    A value item, a bare `--` and an unknown short option give None; a short option is only
    known through the release's registered aliases.
    """
    if type(arg) is not str:
        return None
    key = arg.partition("=")[0]
    if key.startswith("--"):
        if forms["dotted_keys"]:
            key = key.partition(".")[0]
        if forms["underscore_to_dash"]:
            key = "--" + key[2:].replace("_", "-")
        return key if len(key) > 2 else None
    if key.startswith("-") and len(key) > 1 and key[1].isalpha():
        if forms["dotted_keys"]:
            key = key.partition(".")[0]
        return forms["short_aliases"].get(key)
    return None


def _short_key(arg, forms):
    key = arg.partition("=")[0]
    return key.partition(".")[0] if forms["dotted_keys"] else key


def match(args, names, forms):
    """(selections, unresolved) of one argv-like list against the closed `names`.

    `selections` is [(index, listed name)] for each item that spells a listed option.
    `unresolved` lists the items the forms say cannot be read from argv alone, as
    `argument_file:<name>` or `prefix_abbreviation:<name>` (option names only, never values).
    """
    names = set(names)
    files = set(forms["argument_files"])
    long_names = names | files
    listed_aliases = {alias for alias, name in forms["short_aliases"].items() if name in long_names}
    selections, unresolved = [], []
    for index, arg in enumerate(args):
        name = option_name(arg, forms)
        if name in names:
            selections.append((index, name))
        if name in files:
            unresolved.append(f"argument_file:{name}")
            continue
        if not forms["prefix_abbreviation"] or type(arg) is not str:
            continue
        # A registered short alias is an exact spelling (folded above), never an abbreviation of
        # its long name, so only a long item is tested as a long-name prefix.
        if arg.startswith("--"):
            if name is not None and name not in names and any(other.startswith(name) for other in long_names):
                unresolved.append(f"prefix_abbreviation:{name}")
        elif arg.startswith("-") and len(arg) > 1 and arg[1].isalpha():
            key = _short_key(arg, forms)
            if key not in forms["short_aliases"] and any(alias.startswith(key) for alias in listed_aliases):
                unresolved.append(f"prefix_abbreviation:{key}")
    return selections, sorted(set(unresolved))
