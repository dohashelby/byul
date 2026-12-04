"""Actual own protected file -> production read/compile probe, no renderer call."""
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import types

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'src'))
from guard_sglang.native_b import renderer_provenance as probe,process_observation

def main(output):
    root=Path(tempfile.mkdtemp(prefix='owned-native-b-renderer-'));filename=root/'tokenization_utils_base.py'
    raw=b"class PreTrainedTokenizerBase:\n    def apply_chat_template(self, value):\n        raise RuntimeError('EXAMPLE-renderer-must-not-run')\n"
    filename.write_bytes(raw)
    module=types.ModuleType(probe.SELECTED_MODULE);module.__file__=str(filename)
    exec(compile(raw,str(filename),'exec',dont_inherit=True,optimize=sys.flags.optimize),vars(module))
    # Use the exact unchanged lifecycle helper bytes without importing Guard or
    # installing any observer in this stdlib-only Linux virtual environment.
    helper_path=Path(__file__).resolve().parents[2]/'src/guard/adapters/vllm_lifecycle_sensor.py'
    helper=helper_path.read_bytes();assert hashlib.sha256(helper).hexdigest()=='e537d1d1b19813f171aa30b9344c1dbb49139eed3dea60bfa6dc71744d0d4f39'
    base=types.ModuleType('_EXAMPLE_exact_digest_helper');exec(compile(helper,str(helper_path),'exec'),vars(base))
    def current():return process_observation.inspect_process(os.getpid())['source_process_context']
    result=probe.inspect_selected_renderer(module.PreTrainedTokenizerBase.apply_chat_template,
        expected_source_sha256=hashlib.sha256(raw).hexdigest(),code_digest=base.code_digest,context_reader=current,
        module_table={probe.SELECTED_MODULE:module})
    assert result['source_and_compiled_body_match'] and not result['gap'] and result['same_context']
    assert result['module_table_scope']=='EXAMPLE_explicit_module_table' and filename.read_bytes()==raw
    assert 'EXAMPLE-renderer-must-not-run' not in repr(result)
    report={'schema':'byul-native-b-renderer-provenance-linux-direct/1','runtime':sys.version.split()[0],
        'exact_probe_source_sha256':hashlib.sha256(Path(probe.__file__).read_bytes()).hexdigest(),
        'real_private_file_and_current_process_observed':True,'approved_bytes_compile_matches_selected_function':True,
        'renderer_invoked':False,'actual_Transformers_source_or_policy_qualified':False,'engine_or_GPU_executed':False,
        'fixture_directory':str(root)}
    Path(output).write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))

if __name__=='__main__':main(sys.argv[1])
