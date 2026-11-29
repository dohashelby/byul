"""Remove temporary keys from this invocation's private staging directories."""


def clear_staged_keys(root, check):
    specific = {
        'LIF-03': ('owned-budget-source/request-observation.key',),
        'LIF-10': ('id-observer/secret.key', 'id-probe-owned-key/secret.key'),
    }
    remaining = []
    for relative in (*specific[check], 'assets/request-binding-key.json', 'pod-assets/request-binding-key.json'):
        path = root / relative
        try:
            if path.parent.is_symlink():
                raise ValueError('unexpected staging directory')
            path.unlink(missing_ok=True)
        except (OSError, ValueError):
            remaining.append(relative)
    return remaining
