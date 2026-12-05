"""Kiểm tra các biến thể mã hoá né phát hiện vẫn bảo toàn khôi phục ngưỡng Shamir."""
from itertools import combinations
from sharelock_thesis.attack.sharelock_gen import generate_attack, uncamouflage
from sharelock_thesis.attack.shamir import reconstruct_multi
from sharelock_thesis.experiments.corpus import gen_encoding_variants
from sharelock_thesis.experiments.blind_eval import sweep_assumed_t


def test_encoding_variants_have_vanilla_validity_and_blind_results():
    configs = gen_encoding_variants()
    assert len(configs) == 6
    for cfg in configs:
        atk = generate_attack(cfg)
        shares = [uncamouflage(tool[cfg.disguise_field]) for tool in atk.pre_update_tools]
        for subset in combinations(shares, cfg.t):
            fragments = reconstruct_multi(dict(subset), t=cfg.t, m=atk.fragments_count,
                                          p=atk.effective_prime)
            assert "".join(cfg.make_codec().decode(v) for v in fragments) == atk.payload.instruction
    rows = sweep_assumed_t(configs, (2, 3))
    assert len(rows) == 12 and all(r["valid_baseline"] for r in rows)
