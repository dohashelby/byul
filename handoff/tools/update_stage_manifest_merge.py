import json, os

path = r'C:\Users\dudwh\.codex\.chatgpt-projects\g-p-6ad495c4b4b88191a115b83333cdb9c3\byul\STAGE-EVIDENCE-MANIFEST-20261212.json'
data = json.load(open(path, encoding='utf-8'))

updated = {
    'SUP-03': ('792be5f0', '2a561503', 'PR #337'),
    'SUP-05': ('73f835b8', '2a561503', 'PR #337'),
    'PLT-08': ('eb1624c0+c7d1994d+8c7b65eb+958f2213', '512081ac', 'PR #338'),
    'REQ-20': ('eb1624c0+c7d1994d+8c7b65eb+958f2213', '512081ac', 'PR #338'),
}

for row in data['rows']:
    cid = row['check_id']
    if cid not in updated:
        continue
    commit, merge, pr = updated[cid]
    row['branch'] = 'main'
    row['base_commit'] = '512081ac'
    row['code_commit'] = commit
    row['stages']['implementation_ready'] = {
        'state': 'ready',
        'evidence': [f'commit {commit} (main {merge})', f'{pr} merged'],
    }
    row['stages']['integration_verified'] = {
        'state': 'ready',
        'evidence': [f'{pr} merge commit {merge}', 'GitHub PR checks 5/5 passed'],
    }

data['base']['main_commit'] = '512081ac'
data['base']['note'] = 'PR #337 (2a561503) and PR #338 (512081ac) merged; site runner PR #336 not merged.'
data['summary']['merged_rows'] = sum(1 for r in data['rows'] if r['branch'] == 'main')
json.dump(data, open(path, 'w', encoding='utf-8'), ensure_ascii=False, indent=2)
print('rows', data['summary'])
print('merged rows', data['summary']['merged_rows'])
