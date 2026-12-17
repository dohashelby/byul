from .events import emit

emit('byul-unapproved', 'general_import')


def general():
    emit('byul-unapproved', 'general_hook')
