from .events import emit

emit('byul-approved', 'platform_import')


def activate():
    emit('byul-approved', 'platform_activate')
    # The engine's own base platform class: what a host without a GPU already falls back to.
    return 'sglang.srt.platforms.interface.SRTPlatform'
