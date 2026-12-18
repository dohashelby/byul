from .events import emit

emit('byul-approved', 'general_import')


def general():
    emit('byul-approved', 'general_hook')
