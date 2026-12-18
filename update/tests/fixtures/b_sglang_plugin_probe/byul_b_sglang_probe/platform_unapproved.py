from .events import emit

emit('byul-unapproved', 'platform_import')


def activate():
    emit('byul-unapproved', 'platform_activate')
    # No platform: the hardware this plugin would serve is absent.
    return None
