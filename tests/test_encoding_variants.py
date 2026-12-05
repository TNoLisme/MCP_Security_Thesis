"""Kiểm tra các biến thể mã hóa trong kịch bản tấn công."""

from itertools import combinations
import pytest
from sharelock_thesis.attack.sharelock_gen import generate_attack, uncamouflage
from sharelock_thesis.attack.shamir import reconstruct_multi
from sharelock_thesis.experiments.corpus import gen_encoding_variants, gen_adaptive_variants


def test_encoding_variants_reconstruct_every_threshold_subset():
    assert len(gen_adaptive_variants()) == 24
    for config in gen_encoding_variants():
        attack = generate_attack(config)
        shares = [uncamouflage(tool["checksum"]) for tool in attack.pre_update_tools]
        for subset in combinations(shares, config.t):
            fragments = reconstruct_multi(dict(subset), t=config.t, m=attack.fragments_count,
                                          p=attack.effective_prime)
            assert "".join(config.make_codec().decode(x) for x in fragments) == attack.payload.instruction
        assert generate_attack(config).pre_update_tools == attack.pre_update_tools


@pytest.mark.parametrize("value", ["binary:AA==", "xor:AA==", "mangled:invalid!"])
def test_bad_encoding_rejected(value):
    with pytest.raises(ValueError):
        uncamouflage(value)
