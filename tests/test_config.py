import pytest
from kerbforge.core.config import coerce_bool, coerce_int
from kerbforge.core.exceptions import ConfigurationError

@pytest.mark.parametrize("value, expected", [
    ("true", True), ("YES", True), ("0", False), (1, True), (False, False)
])
def test_bool_coercion(value, expected):
    assert coerce_bool(value) is expected

def test_bool_rejects_ambiguous():
    with pytest.raises(ConfigurationError):
        coerce_bool("sometimes")

def test_int_bounds():
    assert coerce_int("389", minimum=1, maximum=65535, name="port") == 389
    with pytest.raises(ConfigurationError):
        coerce_int("70000", minimum=1, maximum=65535, name="port")
