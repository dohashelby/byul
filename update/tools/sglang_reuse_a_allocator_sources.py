"""Read only local SGLang Git blobs and optional preserved installation files.

This audit never imports SGLang/torch, fetches sources, launches an engine or
qualifies a runtime image. Tag matches remain source candidates.
"""
import argparse
import ast
import hashlib
import json
from pathlib import Path
import subprocess

from guard.adapters.sglang_scheduler_flow_sources import release


PATHS = ('managers/utils.py', 'managers/async_d2h_copy_worker.py',
    'mem_cache/allocator/base.py', 'mem_cache/allocator/token.py',
    'mem_cache/allocator/paged.py', 'mem_cache/base_prefix_cache.py',
    'mem_cache/radix_cache.py', 'mem_cache/memory_pool.py')
METHODS = frozenset({'copy_to_cpu', '_async_d2h', '__init__', 'record', 'set_done',
    'query', 'synchronize', 'submit', '_loop', 'free', 'free_page_ids',
    '_release_page_ids', 'free_group_begin', 'free_group_end', 'free_segment',
    'free_kv_row', '_copy_for_free_group'})


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def method_inventory(raw):
    """Include decorators/arguments in AST hashes; never execute vendor code."""
    result = []
    def visit(nodes, prefix=''):
        for node in nodes:
            if isinstance(node, ast.ClassDef): visit(node.body, prefix+node.name+'.')
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name in METHODS:
                result.append({'point':prefix+node.name, 'line':node.lineno, 'end_line':node.end_lineno,
                    'ast_sha256':digest(ast.dump(node,include_attributes=False).encode()),
                    'arguments':[a.arg for a in (*node.args.posonlyargs,*node.args.args,*node.args.kwonlyargs)]})
    visit(ast.parse(raw).body)
    return result


def installation_comparison(root, relative, expected):
    if root is None: return {'status':'PRESERVED_INSTALLATION_NOT_SUPPLIED'}
    path = root/relative
    # Only explicitly supplied preserved files; no imports or filesystem search.
    if any(p.is_symlink() for p in (path,*path.parents)):
        return {'status':'PRESERVED_PATH_SYMLINK_UNSUPPORTED'}
    if not path.is_file(): return {'status':'PRESERVED_FILE_ABSENT','path':str(path)}
    if path.stat().st_size > 1_048_576: return {'status':'PRESERVED_FILE_TOO_LARGE','path':str(path)}
    raw = path.read_bytes()
    return {'status':'PRESERVED_BYTES_COMPARED', 'path':str(path), 'bytes':len(raw),
        'sha256':digest(raw),'matches_tag_candidate':digest(raw)==expected,
        'runtime_image_binding_verified':False}


def audit(git_dir, installed_roots=None):
    installed_roots = installed_roots or {}
    rows = []
    for version in ('0.5.22','0.5.23'):
        profile = release(version)
        for suffix in PATHS:
            relative = 'sglang/srt/'+suffix
            proc = subprocess.run(['git','--git-dir',str(git_dir),'show',
                profile['source_commit']+':python/'+relative],capture_output=True,check=False)
            row = {'version':version,'commit':profile['source_commit'],'path':relative}
            if proc.returncode:
                # The host worker was introduced after 0.5.22. All other missing
                # blobs are audit failures, rather than silently skipped pins.
                if version!='0.5.22' or suffix!='managers/async_d2h_copy_worker.py':
                    raise ValueError('LOCAL_SOURCE_BLOB_UNAVAILABLE:'+version+':'+relative)
                row['status']='ABSENT_IN_FIXED_TAG'
            else:
                raw = proc.stdout
                metadata = profile['sources'].get(relative)
                if metadata is not None and (digest(raw)!=metadata['sha256'] or len(raw)!=metadata['size']):
                    raise ValueError('LOCAL_SOURCE_CATALOG_MISMATCH:'+version+':'+relative)
                row.update(status='LOCAL_TAG_SOURCE_CANDIDATE',bytes=len(raw),sha256=digest(raw),
                    observer_catalog_pinned=metadata is not None,methods=method_inventory(raw),
                    preserved_installation=installation_comparison(installed_roots.get(version),relative,digest(raw)))
            rows.append(row)
    comparisons=[]
    for suffix in PATHS:
        pair=[r for r in rows if r['path']=='sglang/srt/'+suffix and 'methods' in r]
        if len(pair)!=2: continue
        left,right=({m['point']:m['ast_sha256'] for m in r['methods']} for r in pair)
        comparisons.extend({'path':'sglang/srt/'+suffix,'point':point,'same_ast':left[point]==right[point]}
            for point in sorted(left.keys() & right.keys()))
    return {'schema':'sglang-reuse-a-local-source-audit/1','network_used':False,
        'engine_imported':False,'runtime_image_qualified':False,'git_dir':str(git_dir),
        'rows':rows,'cross_version_method_comparisons':comparisons}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--local-git-dir',type=Path,required=True)
    parser.add_argument('--installed-root',action='append',default=[],metavar='VERSION=PATH',
        help='Optional already preserved site-packages root, never a live target')
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    roots={}
    for value in args.installed_root:
        version,separator,path=value.partition('=')
        if not separator or version not in ('0.5.22','0.5.23') or version in roots:
            parser.error('installed-root requires unique 0.5.22/0.5.23=PATH')
        roots[version]=Path(path).resolve(strict=True)
    result=audit(args.local_git_dir.resolve(strict=True),roots)
    args.output.write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8')
    print(json.dumps({'rows':len(result['rows']),'runtime_image_qualified':False}))


if __name__=='__main__': main()
