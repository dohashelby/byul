"""Native count format at every byte split; no token integers constructed."""
from dataclasses import asdict
import hashlib,json,subprocess,sys
from pathlib import Path
import pytest
from guard_sglang.native_a.sglang_reuse_a_tokenize_count_stream import project_tokenize_count


@pytest.mark.parametrize('raw',[
    b'{"tokens":[0,9876543210987654321],"count":2,"max_model_len":4096}',
    b' { "count" : 2 , "max_model_len" : 4096 , "tokens" : [ 123 , 456 ] }\r\n',
])
def test_each_byte_boundary_preserves_exact_original_hash_and_only_lengths(raw):
    for cut in range(len(raw)+1):
        result=project_tokenize_count([raw[:cut],raw[cut:]])
        assert result.response_body_sha256==hashlib.sha256(raw).hexdigest()
        assert result.response_body_bytes==len(raw) and result.count==result.token_count==2
        assert result.max_model_len==4096
        assert result.token_values_decoded is result.response_body_retained is False
        assert b'9876543210987654321' not in json.dumps(asdict(result)).encode()
    assert project_tokenize_count(bytes([b]) for b in raw)==result


@pytest.mark.parametrize('raw',[
    b'{"tokens":[1],"count":2,"max_model_len":4096}',
    b'{"tokens":[1],"count":1,"count":1,"max_model_len":4096}',
    b'{"tokens":[1,],"count":1,"max_model_len":4096}',
    b'{"tokens":[01],"count":1,"max_model_len":4096}',
    b'{"tokens":[-1],"count":1,"max_model_len":4096}',
    b'{"tokens":[[1]],"count":1,"max_model_len":4096}',
    b'{"tokens":["PRIVATE"],"count":1,"max_model_len":4096}',
    b'{"tokens":[1.0],"count":1,"max_model_len":4096}',
    b'{"tokens":[1],"count":true,"max_model_len":4096}',
    b'{"tokens":[1],"count":1,"max_model_len":-1}',
    b'{"tokens":[1],"count":1,"max_model_len":4096,"raw":"PRIVATE"}',
    b'{"tokens":[1],"count":1,"max_model_len":4096} trailing-private',
    b'{"tokens":[],"count":0,"max_model_len":4096}',b'{}',b'null',b'',
])
def test_wrong_profile_duplicate_non_integer_nested_trailing_or_unknown_values_fail_without_private_text(raw):
    with pytest.raises(ValueError,match='SGLANG_TEMPLATE_COUNT_STREAM_INVALID') as error:
        project_tokenize_count([raw])
    assert 'PRIVATE' not in str(error.value)


def test_bytes_and_chunk_resource_bounds_and_callback_error_are_bounded():
    with pytest.raises(ValueError,match='STREAM_INVALID'):project_tokenize_count([b' '*65537])
    with pytest.raises(ValueError,match='STREAM_INVALID'):project_tokenize_count([b'']*8193)
    def private_failure():raise RuntimeError('PRIVATE-DO-NOT-EXPORT');yield b''
    with pytest.raises(ValueError,match='STREAM_INVALID') as error:project_tokenize_count(private_failure())
    assert 'PRIVATE' not in str(error.value)


def test_projector_standalone_import_does_not_require_guard_or_engine():
    import guard_sglang.native_a.sglang_reuse_a_tokenize_count_stream as module
    code="import sys;sys.path.insert(0,sys.argv[1]);from sglang_reuse_a_tokenize_count_stream import project_tokenize_count;" \
         "r=project_tokenize_count([b'{\"tokens\":[123],\"count\":1,\"max_model_len\":4096}']);" \
         "assert r.count==1 and not r.token_values_decoded;assert not any(n in sys.modules for n in ['guard','torch','sglang','vllm'])"
    subprocess.run([sys.executable,'-I','-c',code,str(Path(module.__file__).parent)],check=True,capture_output=True)
