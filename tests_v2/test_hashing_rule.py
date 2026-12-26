import pytest

from tests_v2.integrity import ROOT


def test_v2_hashing_rule():
    if not (ROOT / "cf_v2" / "hash_provider.py").exists():
        pytest.skip("V2 sprint activates HashProvider rule enforcement")
    pytest.fail("V2 must replace this stub with HashProvider boundary enforcement")
