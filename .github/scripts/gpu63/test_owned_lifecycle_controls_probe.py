import pytest

from owned_cancel_probe import owned_target
from owned_lifecycle_controls_probe import capture


@pytest.mark.parametrize('url', ['http://10.0.0.11:8000', 'http://10.0.0.10:8001',
                                  'http://10.0.0.10:8000/?test=1', 'https://10.0.0.10:8000'])
def test_only_the_exact_owned_engine_target_is_allowed(url):
    assert owned_target('http://10.0.0.10:8000', '10.0.0.10')
    assert not owned_target(url, '10.0.0.10')
    with pytest.raises(ValueError, match='differs'):
        capture(url, '10.0.0.10', 'test-model')
